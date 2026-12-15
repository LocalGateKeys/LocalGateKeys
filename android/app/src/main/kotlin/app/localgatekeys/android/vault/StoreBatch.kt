package app.localgatekeys.android.vault

import app.localgatekeys.core.sync.ItemStore
import app.localgatekeys.core.sync.StoreChange
import app.localgatekeys.core.sync.StoreSnapshot

/**
 * Runs many single-item store writes as ONE store commit (the iPhone's batched `VaultListModel.moveToCollection`).
 *
 * The block gets an in-memory [ItemStore] that starts from the real store's snapshot and applies each commit in
 * memory exactly as `LocalStore` would (a stale base is refused, share groups and the collections marker kept unless
 * a commit sets them). So every per-item rule of the single path runs unchanged against the state the earlier items
 * left. When the block returns, everything is written to [base] in one commit, based on the revision read at the
 * start: all or nothing. Commit wrappers (history, Recently deleted rows of share removals) see that one commit as
 * the before/after of the whole selection.
 */
class StoreBatch private constructor(private val start: StoreSnapshot) : ItemStore {
    private var state = start
    private var changed = false
    private var sharesReplaced = false
    private var migrated: Boolean? = null
    private var basesReplaced: StoreChange.Bases.Replace? = null
    private var siblingsReplaced: StoreChange.Siblings.Replace? = null
    private var shareSiblingsReplaced: Map<String, app.localgatekeys.core.json.JsonValue>? = null

    override fun load(): StoreSnapshot = state

    override fun commit(change: StoreChange) {
        check(change.baseRevision == state.revision) { "stale" }
        val shares = when (val s = change.shares) {
            StoreChange.Shares.Keep -> state.shares
            is StoreChange.Shares.Replace -> { sharesReplaced = true; s.value }
        }
        change.collectionsMigrated?.let { migrated = it }
        // A sync base store set by an inner commit is carried into the one real commit (the last one set wins).
        val b = change.bases
        if (b is StoreChange.Bases.Replace) basesReplaced = b
        val s = change.siblings
        if (s is StoreChange.Siblings.Replace) siblingsReplaced = s
        if (change.shareSiblings != null) shareSiblingsReplaced = change.shareSiblings
        state = StoreSnapshot(
            change.records, change.meta, change.sync, state.revision + 1, shares,
            change.collectionsMigrated ?: state.collectionsMigrated,
            if (b is StoreChange.Bases.Replace) b.value else state.bases,
            if (s is StoreChange.Siblings.Replace) s.value else state.siblings,
            change.shareSiblings ?: state.shareSiblings,
        )
        changed = true
    }

    private fun flush(base: ItemStore) {
        if (!changed) return
        base.commit(
            StoreChange(
                start.revision, state.records, state.meta, state.sync,
                if (sharesReplaced) StoreChange.Shares.Replace(state.shares) else StoreChange.Shares.Keep,
                migrated,
                basesReplaced ?: StoreChange.Bases.Keep,
                siblingsReplaced ?: StoreChange.Siblings.Keep,
                shareSiblingsReplaced,
            ),
        )
    }

    companion object {
        /**
         * Runs [block] against a batch over [base] and commits once. Returns the block's result, or null when nothing
         * was written: the store could not be read, the block threw, or the single commit failed. Blocking.
         * [beforeCommit] runs just before the commit (only when there is something to write); when the commit then
         * fails, [onCommitFailed] runs.
         */
        fun <T> run(
            base: ItemStore,
            beforeCommit: (T) -> Unit = {},
            onCommitFailed: (T) -> Unit = {},
            block: (ItemStore) -> T,
        ): T? {
            val batch = try {
                StoreBatch(base.load())
            } catch (e: Exception) {
                return null
            }
            val result = try {
                block(batch)
            } catch (e: Exception) {
                return null
            }
            if (!batch.changed) return result
            try {
                beforeCommit(result)
            } catch (e: Exception) {
                return null
            }
            return try {
                batch.flush(base)
                result
            } catch (e: Exception) {
                onCommitFailed(result)
                null
            }
        }
    }
}
