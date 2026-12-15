package app.localgatekeys.core.engine

import app.localgatekeys.core.json.JsonValue

/** Exact, process-local evidence for a live/live clash. Never serialized. */
internal data class StateKey(
    val id: String,
    val vv: Map<String, Long>,
    val deleted: Boolean,
    val deletedAt: Long?,
    val digest: String?,
) {
    companion object {
        fun of(state: ItemState) = StateKey(
            state.itemId, state.vv.toMap(), state.deleted, state.deletedAt,
            state.item?.let(Engine::sha256Hex),
        )
    }
}

internal class ClashEvidence(
    private val projection: StateKey,
    val winner: ItemState,
    val loser: ItemState,
) {
    private val winnerKey = StateKey.of(winner)
    private val loserKey = StateKey.of(loser)

    fun matches(state: ItemState): Boolean = projection == StateKey.of(state) &&
        winnerKey == StateKey.of(winner) && loserKey == StateKey.of(loser) &&
        state.itemId == winner.itemId && state.itemId == loser.itemId &&
        state.item == winner.item && state.vv == VersionVector.max(winner.vv, loser.vv) &&
        VersionVector.compare(winner.vv, loser.vv) == VersionVector.Relation.CONCURRENT

    val copyId: String get() = ConflictCopy.id(loser.itemId, ConflictCopy.contentDigest(loser.item!!))

    fun matchingCopy(state: ItemState): Boolean {
        if (state.generatedCopyFor != winner.itemId || loserKey != StateKey.of(loser)) return false
        val cid = copyId
        val body = loser.item as JsonValue.Obj
        val expected = ItemState(cid, loser.vv, false, null,
            JsonValue.Obj(body.fields + ("id" to JsonValue.Str(cid))))
        return state == expected
    }
}
