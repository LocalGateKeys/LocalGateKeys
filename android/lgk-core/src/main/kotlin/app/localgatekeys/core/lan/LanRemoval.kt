package app.localgatekeys.core.lan

import app.localgatekeys.core.group.GroupKey
import app.localgatekeys.core.keyring.Keyring
import app.localgatekeys.core.primitives.Base64Std
import app.localgatekeys.core.sync.FolderSync
import app.localgatekeys.core.sync.ItemStore
import app.localgatekeys.core.sync.RecordException
import app.localgatekeys.core.sync.RemovalRecord
import app.localgatekeys.core.sync.RemovalRecords
import app.localgatekeys.core.sync.RotationNote
import app.localgatekeys.core.sync.RunReport
import app.localgatekeys.core.sync.StoreChange
import app.localgatekeys.core.sync.SyncGroupState
import app.localgatekeys.core.sync.SyncIssue
import java.security.MessageDigest

/**
 * Removal v2 over Wi-Fi (desktop `lan_sync_removal`; `docs/formats/LAN_SYNC_V3.md` section 7 and
 * `docs/formats/REMOVAL_RECORDS_V2.md`). Only with a peer in [SyncGroupState.rekeyPeers] (its `features` named
 * `removal-v2`):
 *
 * - `removals`: before the view (after `features` when due) the initiator sends its kept records, so they reach a
 *   device whose view fails (another key: `key-mismatch`); the responder merges them
 *   ([RemovalRecords.apply], every record verified against [RemovalRecords.trustedSigners]) and answers with its own
 *   kept records, which the initiator merges.
 * - `key-update` / `key-ok`: a device one epoch ahead of the peer hands it the group key. As responder it answers a
 *   `view` of epoch `state.epoch - 1` with `key-update` instead of `epoch-behind`; as initiator, when its `view` gets
 *   `peer-epoch-behind` and the last view it received from that peer ([peerEpoch]) was of `state.epoch - 1`, it sends
 *   `key-update` and the peer answers `key-ok`.
 *
 * Receiver rule ([acceptKeyUpdate]): same group, exactly `state.epoch + 1`, the sender a usable peer ([usable]); the
 * message's records are merged first and none of them may name the sender; the rotation note must verify under the sent
 * key and list neither device; a device that holds a keyring needs one that [Keyring.accept] accepts from the held key,
 * giving exactly the sent key.
 *
 * Android: the QR-paired host of a phone is kept by the app outside [SyncGroupState.lanPeers] (a [PinnedPeer]); every
 * function that decides about a peer takes it as `paired`. Its `seen_epoch` has no `lanPeers` entry, so it is stored in
 * [SyncGroupState.pairedSeenEpochs] ([notePeerEpoch]), which the app's store persists.
 */
object LanRemoval {
    const val FEATURE = RemovalRecords.FEATURE

    /** The `lanPeers` entry field: the epoch of the last view this device received from that peer. */
    const val SEEN_EPOCH = "seen_epoch"

    private const val MAX_ASKED = 4 * LanPeers.MAX_PEERS

    /** (group, own id, peer id) asked for its features in this process although already in `collectionPeers`. */
    private val asked = HashSet<String>()

    private fun key(state: SyncGroupState, peerId: String) = state.groupId + "\u0000" + state.deviceId + "\u0000" + peerId

    /** The signer of the kept record naming this device (it was removed: no Wi-Fi sync), else null. */
    fun removedBy(state: SyncGroupState): String? = RemovalRecords.removedBy(state)

    /** [peerId] is named by a kept record: refused as a peer, never given a key. */
    fun isGone(state: SyncGroupState, peerId: String): Boolean = peerId in RemovalRecords.removedDeviceIds(state)

    private fun isPaired(state: SyncGroupState, peerId: String, paired: PinnedPeer?): Boolean =
        paired != null && paired.deviceId == peerId && paired.groupId == state.groupId

    /**
     * Desktop `_usable_peer`: [peerId] is not this device, has no kept record, and is listed and unrevoked in `lanPeers`
     * (or, without an entry, is the [paired] host).
     */
    fun usable(state: SyncGroupState, peerId: String, paired: PinnedPeer? = null): Boolean {
        if (peerId == state.deviceId || isGone(state, peerId)) return false
        val entry = LanPeers.entry(state, peerId)
        if (entry != null) return !entry.revoked
        return isPaired(state, peerId, paired)
    }

    /** The epoch of the last view received from [peerId] ([LanPeer.seenEpoch], else [SyncGroupState.pairedSeenEpochs]). */
    fun peerEpoch(state: SyncGroupState, peerId: String): Long? {
        val entry = LanPeers.entry(state, peerId)
        if (entry != null) return entry.seenEpoch
        return state.pairedSeenEpochs[peerId]?.takeIf { it >= 1 }
    }

    /**
     * Notes [epoch] as `seen_epoch` of [peerId] (only when it changed; desktop `note_peer_epoch`): in its unrevoked
     * `lanPeers` entry, or in [SyncGroupState.pairedSeenEpochs] for the [paired] host without an entry (one commit
     * either way, at most [LanPeers.MAX_PEERS] paired ids kept). Whether it was noted. Never throws.
     */
    fun notePeerEpoch(store: ItemStore, peerId: String, epoch: Long, paired: PinnedPeer? = null): Boolean = try {
        val snap = store.load()
        val state = snap.sync
        val entry = state?.let { LanPeers.entry(it, peerId) }
        when {
            state == null || epoch < 1 -> false
            entry == null -> {
                if (!isPaired(state, peerId, paired) || state.pairedSeenEpochs[peerId] == epoch) {
                    false
                } else {
                    var seen = state.pairedSeenEpochs + (peerId to epoch)
                    if (seen.size > LanPeers.MAX_PEERS) seen = mapOf(peerId to epoch)
                    store.commit(StoreChange(snap.revision, snap.records, snap.meta, state.copy(pairedSeenEpochs = seen)))
                    true
                }
            }
            entry.revoked || entry.seenEpoch == epoch -> false
            else -> {
                val peers = state.lanPeers.map { if (it.deviceId == peerId) it.withSeenEpoch(epoch) else it }
                store.commit(StoreChange(snap.revision, snap.records, snap.meta, state.copy(lanPeers = peers)))
                true
            }
        }
    } catch (e: Exception) {
        false
    }

    /**
     * Adds [peerId] to (or removes it from) `rekeyPeers` (desktop `set_rekey_peer`); whether the state changed. Only a
     * [usable] peer is added, at most [LanPeers.MAX_PEERS]. Never throws.
     */
    fun setRekeyPeer(store: ItemStore, peerId: String, capable: Boolean, paired: PinnedPeer? = null): Boolean = try {
        val snap = store.load()
        val state = snap.sync
        if (state == null || (capable && !usable(state, peerId, paired))) {
            false
        } else {
            val peers = state.rekeyPeers.toMutableSet()
            if (capable) peers.add(peerId) else peers.remove(peerId)
            if (peers == state.rekeyPeers.toSet() || (capable && peers.size > LanPeers.MAX_PEERS)) {
                false
            } else {
                store.commit(StoreChange(snap.revision, snap.records, snap.meta, state.copy(rekeyPeers = peers.sorted())))
                true
            }
        }
    } catch (e: Exception) {
        false
    }

    /**
     * Whether the initiator asks [peerId] for its features on this exchange (desktop `features_due`): a peer not in
     * `collectionPeers`, and once per process a peer in it but not in `rekeyPeers` (an older build is not asked again on
     * every exchange). The same once-per-process rule re-asks a peer not yet in `iconPeers` (contract 2026-11-30, I4), so
     * devices paired before custom icons find out once both are updated.
     */
    fun featuresDue(state: SyncGroupState, peerId: String): Boolean {
        if (peerId !in state.collectionPeers) return true
        if (peerId in state.rekeyPeers && peerId in state.iconPeers) return false
        return synchronized(asked) { key(state, peerId) !in asked }
    }

    fun noteFeaturesAsked(state: SyncGroupState, peerId: String) {
        synchronized(asked) {
            if (asked.size >= MAX_ASKED) asked.clear()
            asked.add(key(state, peerId))
        }
    }

    /**
     * Records the answer to an initiator's `features` (desktop `_exchange_features`, the `rekey_peers` half; the app
     * records `collectionPeers` from [LanExchange.collections]): a list sets `rekeyPeers` from it, `bad-message` (an older
     * app, [features] empty) removes the peer; null (any other answer) records nothing.
     */
    fun noteFeatures(store: ItemStore, peerId: String, features: List<String>?, paired: PinnedPeer? = null) {
        if (features == null) return
        setRekeyPeer(store, peerId, LanFeatures.readsRemovals(features), paired)
        try {
            store.load().sync?.let { noteFeaturesAsked(it, peerId) }
        } catch (e: Exception) {
            // nothing noted: asked again next exchange
        }
    }

    private fun b64d(value: String): ByteArray? = try {
        Base64Std.decodeStrict(value)
    } catch (e: Exception) {
        null
    }

    /**
     * The result of [applyIncoming] (desktop `Incoming`): the saved state (null: not joined), the records newly
     * accepted, and the merge reports (`removal-conflict`, `removal-records-full`, `removal-refused`).
     */
    class Incoming(val state: SyncGroupState?, val new: List<RemovalRecord> = emptyList(), val issues: List<SyncIssue> = emptyList())

    /**
     * Merges the base64 [records] a peer sent (always verified: [RemovalRecords.apply] incoming) and saves (desktop
     * `apply_incoming`). A failed save throws.
     */
    fun applyIncoming(store: ItemStore, records: List<String>, paired: PinnedPeer? = null): Incoming {
        val snap = store.load()
        val state = snap.sync ?: return Incoming(null)
        val raws = records.mapNotNull { b64d(it) }
        val result = RemovalRecords.apply(state, raws, state.deviceId, paired)
        // dropped: the held note lost its authority for good (re-review R5-M1), saved like a new record.
        if (result.new.isNotEmpty() || result.dropped) store.commit(StoreChange(snap.revision, snap.records, snap.meta, result.state))
        return Incoming(result.state, result.new, toIssues(result.issues))
    }

    private fun toIssues(pairs: List<Pair<String, String>>): List<SyncIssue> = pairs.map { (kind, detail) -> SyncIssue(kind, detail) }

    fun removalsMessage(state: SyncGroupState): LanMessage.Removals = LanMessage.Removals(state.removals)

    /** Why the exchange with [peerId] stops after records were merged, else null (desktop `_stop_issue`). */
    fun stopIssue(state: SyncGroupState?, peerId: String, paired: PinnedPeer? = null): SyncIssue? {
        if (state == null) return SyncIssue("not-joined")
        removedBy(state)?.let { return SyncIssue("removed-by-device", it) }
        if (!usable(state, peerId, paired)) return SyncIssue("peer-revoked", peerId)
        return null
    }

    /**
     * Initiator, before anything is sent (desktop `_sync_with`): `removed-by-device` when a kept record names this device,
     * `peer-revoked` when [peerId] is revoked or named by a kept record; else null.
     */
    fun precheck(state: SyncGroupState, peerId: String): SyncIssue? {
        removedBy(state)?.let { return SyncIssue("removed-by-device", it) }
        if (LanPeers.entry(state, peerId)?.revoked == true || isGone(state, peerId)) return SyncIssue("peer-revoked", peerId)
        return null
    }

    /** What the `removals` exchange before the view gave: [ended] the report that ends the exchange, else [issues] to carry. */
    class PreView(val ended: RunReport? = null, val issues: List<SyncIssue> = emptyList())

    /**
     * Initiator, before the view (desktop `exchange_removals`): sends this device's kept records to a peer in
     * `rekeyPeers` with [send] and merges its `removals` answer. [PreView.ended] when this device or the peer is now
     * removed, else the merge reports. As the [first] request of the exchange ([send] then sends it once) a peer that
     * does not answer ([LanPeerNotAnswering]) propagates, and `busy` throws [LanSyncException] `peer-refused` `busy` as
     * for the view; otherwise a lost connection or another answer says nothing (the next exchange tries again).
     */
    fun exchangeRemovals(
        store: ItemStore,
        peerId: String,
        paired: PinnedPeer?,
        first: Boolean = false,
        send: (LanMessage) -> LanMessage,
    ): PreView {
        val none = PreView()
        val reply = try {
            val state = store.load().sync ?: return none
            if (peerId !in state.rekeyPeers) return none
            send(removalsMessage(state))
        } catch (e: InterruptedException) {
            throw e
        } catch (e: LanPeerNotAnswering) {
            if (first) throw e
            return none
        } catch (e: Exception) {
            return none // a lost connection or another answer: the next exchange tries again
        }
        if (first && reply == LanMessage.Error(LanExchanges.BUSY_REASON)) throw LanSyncException("peer-refused", LanExchanges.BUSY_REASON)
        if (reply !is LanMessage.Removals) return none
        // Desktop: only the request is guarded; a failed save of the peer's records ends the run (`local-data`).
        val got = try {
            applyIncoming(store, reply.records, paired)
        } catch (e: Exception) {
            return PreView(ended = RunReport(issues = listOf(SyncIssue("local-data", e.message ?: e.javaClass.simpleName))))
        }
        val stop = if (got.new.isNotEmpty()) stopIssue(got.state, peerId, paired) else null
        if (stop != null) return PreView(ended = RunReport(issues = got.issues + stop, wrote = true))
        return PreView(issues = got.issues)
    }

    /** Responder (desktop `serve_removals`): merges the initiator's records and answers with this device's kept records. */
    fun serveRemovals(store: ItemStore, peerId: String, msg: LanMessage.Removals): Pair<LanMessage, RunReport?> {
        val got = applyIncoming(store, msg.records)
        val stop = if (got.new.isNotEmpty()) stopIssue(got.state, peerId) else null
        val state = got.state
        if (stop != null || state == null) {
            return LanMessage.Error("revoked") to RunReport(issues = got.issues + listOfNotNull(stop))
        }
        return removalsMessage(state) to (if (got.issues.isEmpty()) null else RunReport(issues = got.issues))
    }

    // ---- key handover ----

    /**
     * The `key-update` for [peerId] at epoch [peerAt], or null when the sender rule forbids it (desktop
     * `key_update_message`): only to a peer in `rekeyPeers`, [usable], exactly one epoch behind, and only with a held
     * rotation note of this epoch and key ([RemovalRecords.heldNote]) that does not list the peer. Carries this device's
     * keyring when it holds one of this group and the current epoch, every kept record, and the note.
     */
    fun keyUpdateMessage(state: SyncGroupState, peerId: String, peerAt: Long?, paired: PinnedPeer? = null): LanMessage.KeyUpdate? {
        if (peerAt == null || peerAt != state.epoch - 1 || peerId !in state.rekeyPeers) return null
        if (!usable(state, peerId, paired)) return null
        val note = RemovalRecords.heldNote(state) ?: return null
        if (peerId in note.removed) return null
        var ring: String? = null
        val held = state.keyring
        if (held != null && held.size <= Keyring.MAX_KEYRING_BYTES) {
            val parsed = try {
                Keyring.parse(held)
            } catch (e: Exception) {
                null
            }
            val o = (parsed as? app.localgatekeys.core.json.JsonValue.Obj)?.fields
            val group = (o?.get("group_id") as? app.localgatekeys.core.json.JsonValue.Str)?.v
            val epoch = (o?.get("epoch") as? app.localgatekeys.core.json.JsonValue.Int)?.v
            if (group == state.groupId && epoch == state.epoch) ring = Base64Std.encode(held)
        }
        return LanMessage.KeyUpdate(
            state.groupId, state.epoch, Base64Std.encode(state.key), ring, state.removals, Base64Std.encode(note.raw),
        )
    }

    /** Any record of the message (verified or not) names the sender (desktop `_names_sender`). */
    private fun namesSender(records: List<String>, peerId: String): Boolean = records.any { value ->
        val raw = b64d(value)
        raw != null && try {
            RemovalRecords.parse(raw).deviceId == peerId
        } catch (e: RecordException) {
            false
        }
    }

    /**
     * Receiver rule of a `key-update` from the authenticated [peerId] (desktop `accept_key_update`): (accepted, issues).
     * A refusal reports today's `epoch-behind`; a record naming this device `removed-by-device`. The merge reports of
     * the message's records come with either answer. The rotation note must verify under the sent group, epoch and key
     * and list neither this device nor the sender. With a keyring, the known records the note overrides are voided
     * (`removal-voided`), and a member whose signing key differs from its pin is reported (`signer-changed`) and
     * unconfirmed. The note is stored, bound to the new key only when it has authority ([RemovalRecords.noteAuthority]).
     * A failed save throws.
     */
    fun acceptKeyUpdate(store: ItemStore, peerId: String, msg: LanMessage.KeyUpdate, paired: PinnedPeer? = null): Pair<Boolean, List<SyncIssue>> {
        val behind = SyncIssue("epoch-behind", peerId)
        val notJoined = false to listOf(SyncIssue("not-joined"))
        val first = store.load().sync ?: return notJoined
        if (!usable(first, peerId, paired) || msg.groupId != first.groupId || msg.epoch != first.epoch + 1) return false to listOf(behind)
        val named = namesSender(msg.records, peerId)
        val got = applyIncoming(store, msg.records, paired)
        val state = got.state ?: return notJoined
        removedBy(state)?.let { return false to got.issues + SyncIssue("removed-by-device", it) }
        val refused = false to got.issues + behind
        if (named || !usable(state, peerId, paired) || msg.epoch != state.epoch + 1) return refused
        val key = b64d(msg.key)?.takeIf { it.size == 32 } ?: return refused
        val noteRaw = b64d(msg.note) ?: return refused
        val note = try {
            RotationNote.verify(noteRaw, GroupKey(state.groupId, msg.epoch, key))
        } catch (e: Exception) {
            return refused
        }
        if (state.deviceId in note.removed || peerId in note.removed) return refused
        val snap = store.load()
        var current = snap.sync ?: return notJoined
        if (current.epoch != state.epoch) return refused
        var issues = got.issues
        // Only a note with authority (a trusted signer that no record here removes, the message's records included: they
        // were merged above) refuses and voids (re-review R4-I1); a Wi-Fi-only device: refusal only, no voiding. Without
        // authority the note is still kept, unbound: it gates the Wi-Fi handover only.
        var bound = RemovalRecords.noteAuthority(current, note, paired = paired)
        var ringKeys: Map<String, String>? = null
        var ringChanges: ((SyncGroupState) -> SyncGroupState)? = null
        val held = current.keyring
        if (held != null) {
            val ringText = msg.keyring ?: return refused
            val raw = b64d(ringText) ?: return refused
            val (ring, gk) = try {
                val r = Keyring.parse(raw)
                r to Keyring.accept(r, current.groupKey(), current.identity)
            } catch (e: Exception) {
                return refused
            }
            if (gk.groupId != current.groupId || gk.epoch != msg.epoch || !MessageDigest.isEqual(gk.key, key)) return refused
            // The note and the keyring of the new epoch are authoritative (re-review round 3): the known records of a
            // device the note lists that name a device the keyring keeps in are voided.
            val ringMembers = FolderSync.memberIds(ring)
            val voided = RemovalRecords.apply(current, emptyList(), current.deviceId, paired, note = note, members = ringMembers)
            bound = voided.bound
            current = voided.state
            issues = issues + toIssues(voided.issues.filter { it.first == "removal-voided" })
            // As the folder's epoch change: members of the new keyring (minus removed ones), new arrivals reported, Wi-Fi
            // entries of members the key change removed dropped.
            val removed = RemovalRecords.removedDeviceIds(current)
            val members = ringMembers - removed
            val unacked = current.unackedMembers.toMutableSet()
            unacked.retainAll(members)
            if (current.membersEpoch > 0) unacked.addAll(members - current.members.toSet() - current.deviceId)
            unacked.removeAll(removed)
            val dropped = current.members.toSet() - members - peerId
            // As the folder: a member whose signing key differs from its pin is reported and unconfirmed.
            val keys = RemovalRecords.ringKeys(raw, current.groupId)
            ringKeys = keys
            val rekeyed = RemovalRecords.changedSigners(current, keys) intersect members
            unacked.addAll(rekeyed)
            issues = issues + rekeyed.sorted().map { SyncIssue("signer-changed", it) }
            ringChanges = { s ->
                s.copy(
                    keyring = raw, membersEpoch = gk.epoch, members = members.sorted(),
                    unackedMembers = unacked.sorted().take(FolderSync.MAX_MEMBERS_SEEN),
                    lanPeers = s.lanPeers.filter { it.deviceId !in dropped },
                )
            }
        }
        var next = FolderSync.epochReset(current, msg.epoch, key).copy(rotationNote = noteRaw, noteBound = bound, cloudLagSince = 0)
        ringChanges?.let { next = it(next) }
        ringKeys?.let { next = RemovalRecords.pinSigners(next, it) }
        store.commit(StoreChange(snap.revision, snap.records, snap.meta, next))
        notePeerEpoch(store, peerId, msg.epoch, paired)
        return true to issues
    }

    /** Responder (desktop `serve_key_update`): takes the initiator's key (`key-ok`) or refuses it (`peer-epoch-behind`). */
    fun serveKeyUpdate(store: ItemStore, peerId: String, msg: LanMessage.KeyUpdate): Pair<LanMessage, RunReport?> {
        val (accepted, issues) = acceptKeyUpdate(store, peerId, msg)
        if (accepted) return LanMessage.KeyOk(msg.epoch) to RunReport(issues = issues, wrote = true)
        if (issues.any { it.kind == "removed-by-device" }) return LanMessage.Error("revoked") to RunReport(issues = issues)
        return LanMessage.Error("peer-epoch-behind") to RunReport(issues = issues)
    }

    /**
     * Initiator, after the reply to its first `view` chunk (desktop `initiator_handover`): the report that ends the
     * exchange, else null. A `view` notes the peer's epoch; a `key-update` (the peer is one epoch ahead) is checked and
     * taken; `peer-epoch-behind` from a peer the sender rule allows gets this device's `key-update` ([send], no retry),
     * answered `key-ok`. Never throws but for an interrupt.
     */
    fun initiatorHandover(
        store: ItemStore,
        state: SyncGroupState,
        peerId: String,
        reply: LanMessage,
        paired: PinnedPeer?,
        send: (LanMessage) -> LanMessage,
    ): RunReport? {
        try {
            when (reply) {
                is LanMessage.View -> {
                    if (reply.groupId == state.groupId) notePeerEpoch(store, peerId, reply.epoch, paired)
                    return null
                }
                is LanMessage.KeyUpdate -> {
                    val (accepted, issues) = acceptKeyUpdate(store, peerId, reply, paired)
                    return if (accepted) RunReport(issues = issues, wrote = true) else RunReport(issues = issues)
                }
                else -> {}
            }
            if (reply != LanMessage.Error("peer-epoch-behind")) return null
            val message = keyUpdateMessage(state, peerId, peerEpoch(state, peerId), paired) ?: return null
            val answer = send(message)
            if (answer != LanMessage.KeyOk(state.epoch)) return null
            notePeerEpoch(store, peerId, state.epoch, paired)
            return RunReport()
        } catch (e: InterruptedException) {
            throw e
        } catch (e: Exception) {
            return null
        }
    }
}

/**
 * The initiator's removal v2 part of one exchange (`LanClient.exchange`): the store and the QR-paired host ([paired],
 * kept by the app outside `lanPeers`). The client calls it before the view (`features` when due, then `removals`), after
 * the first reply and after the chunks.
 */
class LanRemovalSession(val store: ItemStore, val paired: PinnedPeer? = null) {
    /**
     * The merge reports of the `removals` exchange before the view (desktop `pre_issues`): the caller adds them to the
     * report of the run however the exchange ends after them (a refused view included).
     */
    @Volatile var preIssues: List<SyncIssue> = emptyList()

    private fun state(): SyncGroupState? = try {
        store.load().sync
    } catch (e: Exception) {
        null
    }

    internal fun featuresDue(peerId: String): Boolean = state()?.let { LanRemoval.featuresDue(it, peerId) } ?: false

    /** [peerId] reads removal v2: a view that fails authentication is of the same epoch under another key (`key-mismatch`). */
    internal fun rekeyPeer(peerId: String): Boolean = state()?.let { peerId in it.rekeyPeers } ?: false

    internal fun firstReply(peerId: String, reply: LanMessage, send: (LanMessage) -> LanMessage): RunReport? {
        val state = state() ?: return null
        return LanRemoval.initiatorHandover(store, state, peerId, reply, paired, send)
    }

    internal fun peerView(peerId: String, reply: LanMessage) {
        val state = state() ?: return
        if (reply is LanMessage.View && reply.groupId == state.groupId) LanRemoval.notePeerEpoch(store, peerId, reply.epoch, paired)
    }

    internal fun features(peerId: String, features: List<String>?) = LanRemoval.noteFeatures(store, peerId, features, paired)

    internal fun removals(peerId: String, first: Boolean, send: (LanMessage) -> LanMessage): LanRemoval.PreView =
        LanRemoval.exchangeRemovals(store, peerId, paired, first, send)
}
