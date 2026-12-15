package app.localgatekeys.core.sync

import app.localgatekeys.core.group.GroupKey
import app.localgatekeys.core.json.CanonicalJson
import app.localgatekeys.core.json.Dialect
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.keyring.Keyring
import app.localgatekeys.core.lan.DeviceIdentity
import app.localgatekeys.core.lan.PinnedPeer
import app.localgatekeys.core.primitives.Base64Std
import app.localgatekeys.core.primitives.Ed25519
import app.localgatekeys.core.primitives.Identifier

/**
 * A removal record that is not accepted; [code] is one of `malformed`, `wrong-group`, `self-signed`, `unknown-signer`,
 * `removed-signer`, `bad-signature` (desktop `removal_records.RecordError`).
 */
class RecordException(val code: String) : Exception(code)

/** A parsed removal record: [signer] removed [deviceId] from [groupId] ([kind] at [epoch]); [raw] is its exact bytes. */
class RemovalRecord(
    val kind: String,
    val groupId: String,
    val deviceId: String,
    val epoch: Long,
    val signer: String,
    val issuedAt: Long,
    raw: ByteArray,
) {
    private val bytes = raw.copyOf()
    val raw: ByteArray get() = bytes.copyOf()

    override fun equals(other: Any?): Boolean = other is RemovalRecord && bytes.contentEquals(other.bytes)

    override fun hashCode(): Int = bytes.contentHashCode()

    override fun toString(): String = "RemovalRecord(kind=$kind, device=$deviceId, epoch=$epoch, signer=$signer)"
}

/**
 * Removal records v2 (desktop `localvault.sync.removal_records`, `docs/formats/REMOVAL_RECORDS_V2.md`, vectors
 * `tests/vectors/sync/removal/records.json`): "device X was removed from this group", signed by the device that
 * removed it. A record reaches every device of the group through the folder (`LocalGateKeys Sync/removed/<id>.lgkrec`)
 * and over Wi-Fi (`removals`), and a device that accepts one stops syncing with the removed device. A record never
 * leads to an erase and has no epoch replay guard: removed ids never come back.
 *
 * Record (canonical JSON, at most 4096 bytes): `{"device_id","epoch","format":2,"group_id","issued_at","kind","sig",
 * "signer"}`; `sig` is standard base64 of the Ed25519 signature over [LABEL] + canonical JSON of the record without
 * `sig`. `drop`: a plain removal at `epoch` (no key change); `lost`: a removal that came with the rotation to `epoch`.
 */
object RemovalRecords {
    const val FORMAT: Long = 2
    val LABEL: ByteArray = "localgatekeys|sync|removal-record|v2|".toByteArray(Charsets.UTF_8)
    const val SUFFIX = ".lgkrec"
    const val MAX_RECORD_BYTES = 4096

    /** At most this many records are kept per group (stored, read from the folder, sent over Wi-Fi). */
    const val MAX_RECORDS = 512

    /** At most this many kept records per signer (a trusted device cannot fill the group's quota). */
    const val MAX_PER_SIGNER = 64

    /** At most this many pinned record-signing keys per group ([SyncGroupState.recordSigners]). */
    const val MAX_RECORD_SIGNERS = 128

    /** The `features` entry of a build that reads removal records and the key handover over Wi-Fi. */
    const val FEATURE = "removal-v2"
    const val DROP = "drop"
    const val LOST = "lost"
    val KINDS: List<String> = listOf(DROP, LOST)
    private const val MAX_INT: Long = (1L shl 53) - 1
    private val FIELDS = setOf("format", "kind", "group_id", "device_id", "epoch", "signer", "issued_at", "sig")

    /** Folder path of [deviceId]'s record; null unless the id is a valid one. */
    fun path(deviceId: String): String? =
        if (Identifier.isValid(deviceId)) "${Removal.REMOVED_DIR}/$deviceId$SUFFIX" else null

    private fun bodyOk(kind: String, groupId: String, deviceId: String, epoch: Long, signer: String, issuedAt: Long): Boolean =
        kind in KINDS && Identifier.isValid(groupId) && Identifier.isValid(deviceId) && Identifier.isValid(signer) &&
            epoch in 1..MAX_INT && issuedAt in 0..MAX_INT

    private fun body(kind: String, groupId: String, deviceId: String, epoch: Long, signer: String, issuedAt: Long): LinkedHashMap<String, JsonValue> {
        val b = LinkedHashMap<String, JsonValue>()
        b["format"] = JsonValue.Int(FORMAT)
        b["kind"] = JsonValue.Str(kind)
        b["group_id"] = JsonValue.Str(groupId)
        b["device_id"] = JsonValue.Str(deviceId)
        b["epoch"] = JsonValue.Int(epoch)
        b["signer"] = JsonValue.Str(signer)
        b["issued_at"] = JsonValue.Int(issuedAt)
        return b
    }

    private fun canonical(v: Map<String, JsonValue>): ByteArray = CanonicalJson.encode(JsonValue.Obj(v), Dialect.ASCII)

    /** The record bytes that [signer] removed [deviceId] from [groupId] ([kind], at [epoch]), signed with [sign]. */
    fun make(
        kind: String,
        groupId: String,
        deviceId: String,
        epoch: Long,
        signer: String,
        issuedAt: Long,
        sign: (ByteArray) -> ByteArray,
    ): ByteArray {
        if (!bodyOk(kind, groupId, deviceId, epoch, signer, issuedAt)) throw RecordException("malformed")
        if (signer == deviceId) throw RecordException("self-signed")
        val b = body(kind, groupId, deviceId, epoch, signer, issuedAt)
        val sig = sign(LABEL + canonical(b))
        b["sig"] = JsonValue.Str(Base64Std.encode(sig))
        return canonical(b)
    }

    /** [make] signed by [identity], which is the signer. */
    fun make(identity: DeviceIdentity, kind: String, groupId: String, deviceId: String, epoch: Long, issuedAt: Long): ByteArray =
        make(kind, groupId, deviceId, epoch, identity.deviceId, issuedAt) { identity.sign(it) }

    private class Parsed(val record: RemovalRecord, val message: ByteArray, val sig: ByteArray)

    private fun parseFull(raw: ByteArray): Parsed {
        if (raw.size > MAX_RECORD_BYTES) throw RecordException("malformed")
        val doc = try {
            CanonicalJson.parse(raw)
        } catch (e: Exception) {
            throw RecordException("malformed")
        }
        val f = (doc as? JsonValue.Obj)?.fields ?: throw RecordException("malformed")
        if (f.keys != FIELDS) throw RecordException("malformed")
        val format = f["format"] as? JsonValue.Int
        val kind = (f["kind"] as? JsonValue.Str)?.v
        val group = (f["group_id"] as? JsonValue.Str)?.v
        val device = (f["device_id"] as? JsonValue.Str)?.v
        val signer = (f["signer"] as? JsonValue.Str)?.v
        val epoch = (f["epoch"] as? JsonValue.Int)?.v
        val issued = (f["issued_at"] as? JsonValue.Int)?.v
        val sigText = (f["sig"] as? JsonValue.Str)?.v
        if (format == null || format.v != FORMAT || kind == null || group == null || device == null || signer == null ||
            epoch == null || issued == null || sigText == null || !bodyOk(kind, group, device, epoch, signer, issued)
        ) {
            throw RecordException("malformed")
        }
        // One byte form per record: stored and relayed as received.
        if (!canonical(f).contentEquals(raw)) throw RecordException("malformed")
        val sig = try {
            Base64Std.decodeStrict(sigText)
        } catch (e: Exception) {
            throw RecordException("malformed")
        }
        if (sig.size != 64) throw RecordException("malformed")
        val message = LABEL + canonical(f.filterKeys { it != "sig" })
        return Parsed(RemovalRecord(kind, group, device, epoch, signer, issued, raw), message, sig)
    }

    /** The record [raw] if its shape is valid (signature NOT checked); else [RecordException] `malformed`. */
    fun parse(raw: ByteArray): RemovalRecord = parseFull(raw).record

    /**
     * The record [raw] if it is of [groupId] and signed by one of [signers] (device id -> raw 32-byte Ed25519 key),
     * naming another device; else [RecordException] (`malformed`, `wrong-group`, `self-signed`, `unknown-signer`,
     * `bad-signature`, in that order).
     */
    fun verify(raw: ByteArray, groupId: String, signers: Map<String, ByteArray>): RemovalRecord {
        val p = parseFull(raw)
        val r = p.record
        if (r.groupId != groupId) throw RecordException("wrong-group")
        if (r.signer == r.deviceId) throw RecordException("self-signed")
        val key = signers[r.signer]
        if (key == null || key.size != 32) throw RecordException("unknown-signer")
        if (!Ed25519.verify(p.sig, p.message, key)) throw RecordException("bad-signature")
        return r
    }

    /** [RecordException] `removed-signer` if a record in [kept] removed [record]'s signer. */
    fun checkSignerNotRemoved(record: RemovalRecord, kept: List<RemovalRecord>) {
        if (kept.any { it.deviceId == record.signer }) throw RecordException("removed-signer")
    }

    private fun compareBytes(a: ByteArray, b: ByteArray): Int {
        for (i in 0 until minOf(a.size, b.size)) {
            val c = (a[i].toInt() and 0xff) - (b[i].toInt() and 0xff)
            if (c != 0) return c
        }
        return a.size - b.size
    }

    /** The (device_id, signer, raw bytes) order of [merge] (ids are ASCII, so String order is code point order). */
    private val ORDER: Comparator<RemovalRecord> = Comparator { a, b ->
        var c = a.deviceId.compareTo(b.deviceId)
        if (c == 0) c = a.signer.compareTo(b.signer)
        if (c == 0) c = compareBytes(a.raw, b.raw)
        c
    }

    /**
     * Merge [incoming] records into the [known] ones; the result does not depend on the order of either (desktop `merge`).
     *
     * [known] holds records this device accepted earlier: each one whose shape is valid and whose group is [groupId] is
     * kept as is (no signer lookup, no `removed-signer` check; the first per device, at most [MAX_RECORDS]), so an
     * accepted removal is permanent whatever happens to its signer later.
     *
     * [incoming]: every record is verified against [signers] first (failures are skipped). A verified record naming a
     * device a known record names is not new. The rest are refused (`removed-signer`) when their signer is in
     * [noteRemoved] (the ids of the rotation note that has authority: no mirror rule), or when a known record names their
     * signer and is not their mirror image, or when another live record names their signer unless every such record is
     * the mirror image (mutual removal: both kept, reported as a conflict). Of the records left, one per device is kept,
     * taken in (device_id, signer, raw bytes) order, while its signer has fewer than [MAX_PER_SIGNER] kept records and
     * the group fewer than [MAX_RECORDS]; a record over a quota is reported in [Merged.full]. Nothing depends on
     * `issued_at`.
     */
    fun merge(
        known: List<ByteArray>,
        incoming: List<ByteArray>,
        groupId: String,
        signers: Map<String, ByteArray>,
        noteRemoved: Collection<String> = emptySet(),
    ): Merged {
        val kept = ArrayList<RemovalRecord>()
        for (raw in known) {
            if (kept.size >= MAX_RECORDS) break
            val r = try {
                parse(raw)
            } catch (e: RecordException) {
                continue
            }
            if (r.groupId == groupId && kept.none { it.deviceId == r.deviceId }) kept.add(r)
        }
        val knownByDevice = kept.associateBy { it.deviceId }
        val verified = LinkedHashSet<RemovalRecord>()
        for (raw in incoming) {
            val r = try {
                verify(raw, groupId, signers)
            } catch (e: RecordException) {
                continue
            }
            if (r.deviceId !in knownByDevice) verified.add(r)
        }
        val noteSet = noteRemoved.toSet()
        val refused = ArrayList<RemovalRecord>()
        val live = ArrayList<RemovalRecord>()
        for (r in verified) {
            val namer = knownByDevice[r.signer]
            when {
                r.signer in noteSet -> refused.add(r) // the rotation note removed its signer: no mirror
                namer != null && namer.signer != r.deviceId -> refused.add(r) // a known record removed its signer
                else -> live.add(r) // its signer is not removed, or only by this record's mirror
            }
        }
        val candidates = ArrayList<RemovalRecord>()
        for (r in live) {
            val namers = live.filter { it.deviceId == r.signer }
            if (namers.isNotEmpty() && !namers.all { it.signer == r.deviceId }) refused.add(r) else candidates.add(r)
        }
        val perSigner = HashMap<String, Int>()
        for (r in kept) perSigner[r.signer] = (perSigner[r.signer] ?: 0) + 1
        val new = ArrayList<RemovalRecord>()
        val full = ArrayList<RemovalRecord>()
        val taken = HashSet<String>()
        for (r in candidates.sortedWith(ORDER)) {
            if (r.deviceId in taken) continue // another signer's record for this device was kept
            if ((perSigner[r.signer] ?: 0) >= MAX_PER_SIGNER || kept.size >= MAX_RECORDS) {
                full.add(r)
                continue
            }
            kept.add(r)
            new.add(r)
            taken.add(r.deviceId)
            perSigner[r.signer] = (perSigner[r.signer] ?: 0) + 1
        }
        val byDevice = kept.associateBy { it.deviceId }
        val fresh = new.toSet()
        val conflicts = java.util.TreeSet<Pair<String, String>>(compareBy<Pair<String, String>>({ it.first }, { it.second }))
        for (r in kept) {
            val other = byDevice[r.signer] ?: continue
            if (other.signer == r.deviceId && (r in fresh || other in fresh)) {
                conflicts.add(if (r.deviceId <= r.signer) r.deviceId to r.signer else r.signer to r.deviceId)
            }
        }
        return Merged(kept.map { it.raw }, new, conflicts.toList(), refused.sortedWith(ORDER), full)
    }

    /**
     * ([known] without the records a rotation overrode, those records), in [known]'s order (desktop `void_by_note`).
     *
     * A known record of this group is voided when its signer is in [noteRemoved] (the ids of a verified rotation note)
     * and the device it names is in [members] (the key file of the note's epoch) and not in [noteRemoved]. Every other
     * record is kept as it is (one that does not parse, or of another group, too: [merge] drops it).
     */
    fun voidByNote(
        known: List<ByteArray>,
        groupId: String,
        noteRemoved: Collection<String>,
        members: Collection<String>,
    ): Pair<List<ByteArray>, List<RemovalRecord>> {
        if (noteRemoved.isEmpty()) return known to emptyList()
        val noteSet = noteRemoved.toSet()
        val memberSet = members.toSet()
        val kept = ArrayList<ByteArray>()
        val voided = ArrayList<RemovalRecord>()
        for (raw in known) {
            val r = try {
                parse(raw)
            } catch (e: RecordException) {
                kept.add(raw)
                continue
            }
            if (r.groupId == groupId && r.signer in noteSet && r.deviceId in memberSet && r.deviceId !in noteSet) {
                voided.add(r)
            } else {
                kept.add(raw)
            }
        }
        return kept to voided
    }

    // ---- sync group state ---------------------------------------------------------------------

    /** The raw 32-byte key of canonical standard base64 [value], else null. */
    private fun b64Key(value: String?): ByteArray? {
        if (value == null) return null
        val raw = try {
            Base64Std.decodeStrict(value)
        } catch (e: Exception) {
            return null
        }
        return if (raw.size == 32) raw else null
    }

    /** The record bytes of [SyncGroupState.removals] (entries that are not canonical base64 are skipped). */
    fun stored(state: SyncGroupState): List<ByteArray> = state.removals.mapNotNull {
        try {
            Base64Std.decodeStrict(it)
        } catch (e: Exception) {
            null
        }
    }

    /** The records [state] keeps, parsed (of its group only). */
    fun records(state: SyncGroupState): List<RemovalRecord> = stored(state).mapNotNull {
        try {
            parse(it).takeIf { r -> r.groupId == state.groupId }
        } catch (e: RecordException) {
            null
        }
    }

    /** The device ids named by the records [state] keeps (removed devices: never synced with again). */
    fun removedDeviceIds(state: SyncGroupState): Set<String> = records(state).map { it.deviceId }.toSet()

    /**
     * [deviceId] is named by kept records of kind [DROP] only (a plain removal, never [LOST]; desktop
     * `removal_records.plainly_removed`). Its Wi-Fi hello is still accepted, only so that it can fetch the records and
     * learn that it was removed (`docs/formats/LAN_SYNC_V3.md` section 7); a [LOST] record refuses it at the hello.
     */
    fun plainlyRemoved(state: SyncGroupState, deviceId: String): Boolean {
        if (deviceId == state.deviceId) return false
        // Security re-review 2026-11-27 (LIVE-M2): a record older than the key's epoch means a password change since
        // cut the device off, so it is refused at the hello. (Android keeps no `lan_removed`: a lost removal in a
        // Wi-Fi-only group writes the same `drop` record and is not told apart here, LIVE-M1.)
        val named = records(state).filter { it.deviceId == deviceId }
        return named.isNotEmpty() && named.all { it.kind == DROP && it.epoch >= state.epoch }
    }

    /** The signer of the kept record naming this device (it was removed), else null. */
    fun removedBy(state: SyncGroupState): String? = records(state).firstOrNull { it.deviceId == state.deviceId }?.signer

    /** Device id -> base64 signing key of each member of [state]'s stored keyring of this group (desktop `_ring_keys`). */
    fun ringKeys(state: SyncGroupState): Map<String, String> = ringKeys(state.keyring, state.groupId)

    /** Device id -> base64 signing key of each member of [keyring] when it is of [groupId], else empty. */
    fun ringKeys(keyring: ByteArray?, groupId: String): Map<String, String> {
        if (keyring == null) return emptyMap()
        return try {
            val ring = Keyring.parse(keyring)
            if (((ring as? JsonValue.Obj)?.fields?.get("group_id") as? JsonValue.Str)?.v != groupId) return emptyMap()
            Keyring.memberSigningKeys(ring).filter { (d, k) -> Identifier.isValid(d) && b64Key(k) != null }
        } catch (e: Exception) {
            emptyMap()
        }
    }

    /** The ids of [keys] (device id -> base64 signing key, from a keyring) whose key differs from the pinned one. */
    fun changedSigners(state: SyncGroupState, keys: Map<String, String>): Set<String> =
        keys.filter { (d, k) -> d != state.deviceId && state.recordSigners[d].let { it != null && it != k } }.keys

    /**
     * [state] with a pin in [SyncGroupState.recordSigners] for each member of [keys] (default: the stored keyring) that has
     * none yet: the first signing key seen per member (desktop `pin_signers`). A pin is never replaced here (only
     * [repinSigners]). When the map would exceed [MAX_RECORD_SIGNERS], pins of ids that are neither a member of the
     * stored keyring or [keys] nor a Wi-Fi peer are dropped first; a pin that still does not fit is not added.
     */
    fun pinSigners(state: SyncGroupState, keys: Map<String, String>? = null): SyncGroupState {
        val ks = keys ?: ringKeys(state)
        val missing = ks.filter { (d, k) ->
            d != state.deviceId && d !in state.recordSigners && Identifier.isValid(d) && b64Key(k) != null
        }
        if (missing.isEmpty()) return state
        var pins: MutableMap<String, String> = java.util.TreeMap(state.recordSigners)
        if (pins.size + missing.size > MAX_RECORD_SIGNERS) {
            val live = ringKeys(state).keys + ks.keys + state.lanPeers.map { it.deviceId }
            pins = java.util.TreeMap(pins.filterKeys { it in live })
        }
        for ((dev, key) in missing.toSortedMap()) {
            if (pins.size >= MAX_RECORD_SIGNERS) break
            pins[dev] = key
        }
        return state.copy(recordSigners = pins)
    }

    /** [state] with the pins of [deviceIds] set to their key in the stored keyring (the user confirmed them). */
    fun repinSigners(state: SyncGroupState, deviceIds: Collection<String>): SyncGroupState {
        val keys = ringKeys(state)
        val pins = java.util.TreeMap(state.recordSigners)
        for (dev in deviceIds) {
            val k = keys[dev]
            if (k != null && dev != state.deviceId) pins[dev] = k
        }
        if (pins == state.recordSigners || pins.size > MAX_RECORD_SIGNERS) return state
        return state.copy(recordSigners = pins)
    }

    private fun signerKeys(state: SyncGroupState, paired: PinnedPeer?, withRemoved: Boolean): Map<String, ByteArray> {
        val ownId = state.deviceId
        val candidates = LinkedHashMap<String, MutableList<ByteArray>>()
        fun add(dev: String, key: ByteArray) {
            val list = candidates.getOrPut(dev) { ArrayList() }
            if (list.none { it.contentEquals(key) }) list.add(key)
        }
        val revoked = HashSet<String>()
        val removed = removedDeviceIds(state)
        if (state.membersEpoch != 0L) { // 0: a state from before member tracking, whose members nobody confirmed
            val unconfirmed = state.unackedMembers.toSet()
            for ((dev, key) in ringKeys(state)) {
                val raw = b64Key(key)
                if (raw != null && dev !in unconfirmed && state.recordSigners[dev] == key) add(dev, raw)
            }
        }
        if (withRemoved) { // the pinned key of a removed device: only to see its records, never to accept them
            for (dev in removed) {
                val raw = b64Key(state.recordSigners[dev])
                if (raw != null) add(dev, raw)
            }
        }
        for (peer in state.lanPeers) {
            if (!Identifier.isValid(peer.deviceId)) continue
            if (peer.revoked && !(withRemoved && peer.deviceId in removed)) {
                revoked.add(peer.deviceId)
                continue
            }
            val raw = peer.signingPublic
            if (raw.size == 32) add(peer.deviceId, raw)
        }
        if (paired != null && Identifier.isValid(paired.deviceId) && paired.groupId == state.groupId) {
            val raw = paired.signingPublic
            if (raw.size == 32) add(paired.deviceId, raw)
        }
        val out = java.util.TreeMap<String, ByteArray>()
        for ((dev, keys) in candidates) {
            if (keys.size == 1 && dev != ownId && dev !in revoked && (withRemoved || dev !in removed)) out[dev] = keys[0]
        }
        out[ownId] = state.identity.signingPublicKey
        return out
    }

    /**
     * Device id -> raw Ed25519 key of every device whose removal records [state]'s device accepts (desktop
     * `trusted_signers`): this device's own key; the members of the stored keyring of this group whose signing key equals
     * the one pinned for them in [SyncGroupState.recordSigners], except the unconfirmed ones
     * ([SyncGroupState.unackedMembers]), and none while [SyncGroupState.membersEpoch] is 0 (a state from before member
     * tracking, whose members nobody confirmed); the unrevoked [SyncGroupState.lanPeers]; and [paired], the QR-paired host
     * the app keeps outside `lanPeers` (its pinned key). An id with a kept record, a revoked entry, or two different keys
     * from these sources is left out; no source can replace this device's own key.
     */
    fun trustedSigners(state: SyncGroupState, paired: PinnedPeer? = null): Map<String, ByteArray> =
        signerKeys(state, paired, withRemoved = false)

    /**
     * The rotation note [state] holds for its own group, epoch and key, verified; else null (desktop `held_note`: the
     * Wi-Fi handover gate, any note of this epoch, bound or not).
     */
    fun heldNote(state: SyncGroupState): Note? =
        RotationNote.verifiedOrNull(state.rotationNote, GroupKey(state.groupId, state.epoch, state.key))

    /**
     * The held note when it came together with this epoch's key ([SyncGroupState.noteBound]) and does not list this
     * device, else null (desktop `bound_note`): the only held note that refuses records (re-review R3-C1).
     */
    fun boundNote(state: SyncGroupState): Note? {
        val note = if (state.noteBound) heldNote(state) else null
        return if (note == null || state.deviceId in note.removed) null else note
    }

    /**
     * True when [note] (verified under its epoch's key by the caller) may refuse and void records on [state]'s device,
     * decided when the device takes the note's key (desktop `note_authority`, security re-review R4-I1).
     *
     * A key change is not signed, so any holder of the previous key (a device removed without a new sync password
     * included) can make one and write its note. The note counts only when its signer is a trusted record signer here
     * ([trustedSigners]: this device itself, a pinned and confirmed member of the accepted keyring, an unrevoked Wi-Fi
     * peer, [paired]; never a removed device) whose key signed it, when it lists neither this device nor its signer, and
     * when no record of [incoming] verified against the trusted signers names its signer (records arriving in the same
     * run or message: which came first is unknown, so the note gets no say). With [members] (the key file of the note's
     * epoch) a note that lists one of them has none either: a genuine rotation never lists a device its key file keeps
     * (security re-review R6-M1, rule 2).
     */
    fun noteAuthority(
        state: SyncGroupState,
        note: Note,
        incoming: List<ByteArray> = emptyList(),
        paired: PinnedPeer? = null,
        members: Collection<String>? = null,
    ): Boolean {
        if (state.deviceId in note.removed || note.signer in note.removed) return false
        if (members != null && note.removed.any { it in members }) return false
        val signers = trustedSigners(state, paired)
        val key = signers[note.signer] ?: return false
        if (!RotationNote.signedBy(note, key)) return false
        for (raw in incoming) {
            val record = try {
                verify(raw, state.groupId, signers)
            } catch (e: RecordException) {
                continue
            }
            if (record.deviceId == note.signer) return false
        }
        return true
    }

    /**
     * The member ids of [state]'s stored keyring when it is of this group and of [epoch], else none (desktop
     * `ring_members`; always none in a Wi-Fi-only group).
     */
    fun ringMembers(state: SyncGroupState, epoch: Long): Set<String> {
        val raw = state.keyring ?: return emptySet()
        return try {
            val ring = Keyring.parse(raw)
            val f = (ring as? JsonValue.Obj)?.fields ?: return emptySet()
            if ((f["group_id"] as? JsonValue.Str)?.v != state.groupId || (f["epoch"] as? JsonValue.Int)?.v != epoch) return emptySet()
            Keyring.memberSigningKeys(ring).keys
        } catch (e: Exception) {
            emptySet()
        }
    }

    /**
     * True when a record of [incoming] that verifies against [signers] names [noteSigner] (desktop `names_signer`): a
     * bound note signed by that device loses its authority for good (security re-review R5-M1).
     */
    fun namesSigner(incoming: List<ByteArray>, groupId: String, signers: Map<String, ByteArray>, noteSigner: String): Boolean {
        for (raw in incoming) {
            val record = try {
                verify(raw, groupId, signers)
            } catch (e: RecordException) {
                continue
            }
            if (record.deviceId == noteSigner) return true
        }
        return false
    }

    /**
     * ([state] with [incoming] merged into [SyncGroupState.removals] ([merge]), with the reports) (desktop `apply`).
     *
     * Only [state]'s own removals are known; every record in [incoming] is verified against [trustedSigners] (plus the
     * pinned keys of removed devices, so that their records are seen and refused, never accepted). For each newly
     * accepted record naming another device, its `lanPeers` entry is marked revoked and it is dropped from `members`,
     * `unackedMembers`, `rekeyPeers`, `collectionPeers`, `heirPeers`, `attachmentPeers` and `witnessPeers`. A record
     * naming [selfId] is kept and returned (the caller reports `removed-by-device`).
     *
     * Rotation note (re-review rounds 3 to 5): records signed by an id the note lists are refused. The note is [note]
     * when the caller takes a new epoch's key together with it (its own rotation, the folder run that adopts a newer key
     * file, a Wi-Fi `key-update`) and it has authority here ([noteAuthority] with [incoming]), else the held note only
     * when it is bound ([boundNote]); a note listing this device is ignored. [Applied.bound]: [note] was used. Voiding happens only in that adopting call, with [members] (the member ids of the new epoch's key file):
     * the known records the note overrides ([voidByNote]; the records this device accepted before it took the key) are
     * dropped and reported `removal-voided`; each device they named is no longer removed (its `lanPeers` entry is
     * un-revoked unless another kept record still names it). Without [members] nothing is voided.
     *
     * A held bound note loses its authority for good ([SyncGroupState.noteBound] false in the returned state, reported
     * `removal-note-dropped` once, [Applied.dropped]) as soon as a record of [incoming] that verifies against
     * [trustedSigners] names the note's signer (security re-review R5-M1: the signer may have suppressed that record
     * before minting the key change). A signer the note lists counts only when it is a member of the stored key file of
     * the note's epoch ([ringMembers], re-review R6-M1). This merge already runs without the
     * note, so the records it refused are accepted when they arrive again.
     */
    fun apply(
        state: SyncGroupState,
        incoming: List<ByteArray>,
        selfId: String = state.deviceId,
        paired: PinnedPeer? = null,
        note: Note? = null,
        members: Collection<String>? = null,
    ): Applied {
        var useNote = note
        var useMembers = members
        if (useNote != null && (selfId in useNote.removed || !noteAuthority(state, useNote, incoming, paired, members))) {
            useNote = null // a genuine note never lists a device that holds its key; one without authority has no say
            useMembers = null
        }
        val bound = useNote != null
        var base = state
        var dropped: String? = null
        if (useNote == null) {
            useNote = boundNote(state)
            useMembers = null
            // A device the note lists counts only as a member of the note epoch's key file (re-review R6-M1, rule 1): a
            // lost Wi-Fi-only device, still a trusted Wi-Fi peer while its record is suppressed, does not.
            val held = useNote
            val keptIn = if (held != null) ringMembers(state, held.epoch) else emptySet()
            val enders = if (held == null) emptyMap() else trustedSigners(state, paired).filterKeys { it !in held.removed || it in keptIn }
            if (held != null && namesSigner(incoming, state.groupId, enders, held.signer)) {
                dropped = useNote.signer // re-review R5-M1: for good, saved by the caller
                useNote = null
                base = state.copy(noteBound = false)
            }
        }
        val noteRemoved = useNote?.removed?.toSet() ?: emptySet()
        val (known, voided) = voidByNote(stored(state), state.groupId, noteRemoved, useMembers ?: emptySet())
        val merged = merge(known, incoming, state.groupId, signerKeys(state, paired, withRemoved = true), noteRemoved)
        val issues = ArrayList<Pair<String, String>>()
        merged.conflicts.forEach { (a, b) -> issues.add("removal-conflict" to "$a: $b") }
        merged.full.forEach { issues.add("removal-records-full" to "${it.signer}: ${it.deviceId}") }
        val current = (state.members + state.lanPeers.filter { !it.revoked }.map { it.deviceId }).toMutableSet()
        current.remove(selfId)
        current.removeAll(removedDeviceIds(state))
        val out = merged.kept.mapNotNull {
            try {
                parse(it).deviceId
            } catch (e: RecordException) {
                null
            }
        }.toSet()
        // Re-review R5-M2: a signer refused only because the bound note lists it was left out by a key change; it is
        // no removed device.
        val listed = merged.refused
            .filter { it.signer in noteRemoved && it.signer !in out && (it.deviceId == selfId || it.deviceId in current) }
            .map { it.signer }.toSortedSet()
        merged.refused.filter { it.deviceId == selfId && it.signer !in listed }.forEach { issues.add("removal-refused" to it.signer) }
        // Re-review R4-M2: a refused record naming another current member, once per signer.
        merged.refused.filter { it.deviceId in current && it.signer !in listed }.map { it.signer }.toSortedSet()
            .forEach { issues.add("removal-refused-member" to it) }
        listed.forEach { issues.add("removal-refused-note" to it) }
        voided.forEach { issues.add("removal-voided" to "${it.signer}: ${it.deviceId}") }
        dropped?.let { issues.add("removal-note-dropped" to it) }
        if (merged.new.isEmpty() && voided.isEmpty()) return Applied(base, emptyList(), issues, bound = bound, dropped = dropped != null)
        val gone = merged.new.map { it.deviceId }.filter { it != selfId }.toSet()
        val back = voided.map { it.deviceId }.toSet() - out
        fun keep(ids: List<String>) = ids.filter { it !in gone }
        val updated = base.copy(
            removals = merged.kept.map { Base64Std.encode(it) },
            lanPeers = state.lanPeers.map {
                when (it.deviceId) {
                    in gone -> it.copy(revoked = true)
                    in back -> it.copy(revoked = false)
                    else -> it
                }
            },
            members = keep(state.members),
            unackedMembers = keep(state.unackedMembers),
            rekeyPeers = keep(state.rekeyPeers),
            collectionPeers = keep(state.collectionPeers),
            iconPeers = keep(state.iconPeers),
            heirPeers = keep(state.heirPeers),
            attachmentPeers = keep(state.attachmentPeers),
            witnessPeers = keep(state.witnessPeers),
        )
        return Applied(updated, merged.new, issues, voided, bound, dropped != null)
    }
}

/**
 * The result of [RemovalRecords.merge] (desktop `Merged`): [kept] every kept record (raw bytes; the known ones first, in
 * their order, then the new ones); [new] the records of incoming newly accepted; [conflicts] (a, b) pairs of devices that
 * removed each other, both kept, at least one record new; [refused] verified incoming records refused because their
 * signer was removed; [full] verified incoming records not kept because their signer or the group is over its quota.
 */
data class Merged(
    val kept: List<ByteArray>,
    val new: List<RemovalRecord>,
    val conflicts: List<Pair<String, String>> = emptyList(),
    val refused: List<RemovalRecord> = emptyList(),
    val full: List<RemovalRecord> = emptyList(),
)

/**
 * The result of [RemovalRecords.apply] (desktop `Applied`): the new [state], the records newly accepted ([new]), and the
 * reports as (kind, detail) pairs: `removal-conflict` "a: b", `removal-records-full` "signer: device", `removal-refused`
 * "signer" (a refused record naming this device), `removal-refused-member` "signer" (once per signer: a refused record
 * naming another current member), `removal-refused-note` "signer" (once per signer, instead of the two before: its
 * records naming this device or a current member were refused only because the bound note lists it), `removal-voided`
 * "signer: device" (a known record a rotation note overrode), `removal-note-dropped` "note signer" (once: the bound
 * note lost its authority). [voided]: those records. [bound]: the caller's note had authority
 * ([RemovalRecords.noteAuthority]) and was used; the caller keeps it as [SyncGroupState.noteBound]. [dropped]: the held
 * bound note lost its authority in this call ([SyncGroupState.noteBound] is false in [state]: save it).
 */
data class Applied(
    val state: SyncGroupState,
    val new: List<RemovalRecord>,
    val issues: List<Pair<String, String>> = emptyList(),
    val voided: List<RemovalRecord> = emptyList(),
    val bound: Boolean = false,
    val dropped: Boolean = false,
)
