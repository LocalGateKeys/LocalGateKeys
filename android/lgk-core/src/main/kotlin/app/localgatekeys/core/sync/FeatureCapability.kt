package app.localgatekeys.core.sync

import app.localgatekeys.core.group.GroupKey
import app.localgatekeys.core.group.ViewFile
import app.localgatekeys.core.group.ViewSignature
import app.localgatekeys.core.lan.DeviceIdentity
import app.localgatekeys.core.primitives.Base64Std
import app.localgatekeys.core.primitives.RandomSource
import app.localgatekeys.core.primitives.UnixClock

/**
 * Folder capability files (desktop `attachment_flow`): a signed, zero-record, format-1 view of the current epoch in
 * `LocalGateKeys Sync/attachments/`, one per feature, telling the other members what this device reads. The view
 * counter tells the features apart, so a file copied under the other name never counts:
 *
 * - documents: `<device>.lgkcap` (+ `.lgkcap.lgksig`), counter 0;
 * - personal collections (sub-plan 07 Task 4): `<device>.lgkcol` (+ `.lgkcol.lgksig`), counter 1;
 * - the emergency access plan (sub-plan 08): `<device>.lgkheircap` (+ `.lgkheircap.lgksig`), counter
 *   [AttachmentSync.HEIR_CAP_COUNTER];
 * - custom item icons (contract 2026-11-30): `<device>.lgkicon` (+ `.lgkicon.lgksig`), counter 2.
 *
 * Second kind (documents, collections, icons; desktop `CAP_V2_FEATURES`): `<device>.lgkcap2` / `.lgkcol2` / `.lgkicon2`
 * (+ `.lgksig`), the same zero-record signed format-1 view with a counter reserved at the top of the range
 * ([Feature.v2Counter], at or above [RESERVED_COUNTER_MIN], which no view, witness or heartbeat is written with), so a
 * copy of any other signed file never counts as one. Both kinds are written. A member counts as capable with a valid
 * second-kind file, or with a valid first-kind one until this device pinned the feature for the group
 * ([CapabilityPins]: every other member had a valid second-kind file). Vectors:
 * `tests/vectors/sync/attachments/capability_v2.json`.
 *
 * Vectors: `tests/vectors/share/collections/capability.json`. The phone writes no `.lgkcol` file yet (it has no
 * collections), so desktop peers keep sending it views without collection states.
 */
object FeatureCapability {
    /** View counters at or above this are reserved for capability files (desktop `RESERVED_COUNTER_MIN`). */
    const val RESERVED_COUNTER_MIN: Long = (1L shl 53) - 16

    /** Throws when [counter] is in the range reserved for capability files: no view or witness file is written with one. */
    fun requireUnreserved(counter: Long) {
        if (counter >= RESERVED_COUNTER_MIN) throw IllegalStateException("view counter is in the range reserved for capability files")
    }

    enum class Feature(
        val suffix: String,
        val signatureSuffix: String,
        val counter: Long,
        /** The second-kind file, its signature and its counter; null for heir (its counter is already reserved). */
        val v2Suffix: String? = null,
        val v2SignatureSuffix: String? = null,
        val v2Counter: Long? = null,
        /** The key in [CapabilityPins] (desktop feature name). */
        val pinName: String? = null,
    ) {
        DOCUMENTS(AttachmentSync.CAP_SUFFIX, AttachmentSync.CAP_SIG_SUFFIX, 0, ".lgkcap2", ".lgkcap2.lgksig", (1L shl 53) - 2, "documents"),
        COLLECTIONS(".lgkcol", ".lgkcol.lgksig", 1, ".lgkcol2", ".lgkcol2.lgksig", (1L shl 53) - 3, "collections"),
        HEIR(AttachmentSync.HEIR_CAP_SUFFIX, AttachmentSync.HEIR_CAP_SIG_SUFFIX, AttachmentSync.HEIR_CAP_COUNTER),
        ICONS(".lgkicon", ".lgkicon.lgksig", 2, ".lgkicon2", ".lgkicon2.lgksig", (1L shl 53) - 4, "icons"),
    }

    /**
     * Whether [raw] (with signature [sig]) is [deviceId]'s capability file for [feature] under [gk], signed by [signer]
     * (base64 Ed25519; null never counts). Anything malformed is simply "not capable".
     */
    fun verify(raw: ByteArray?, sig: ByteArray?, gk: GroupKey, deviceId: String, signer: String?, feature: Feature): Boolean {
        if (signer == null || raw == null || sig == null) return false
        return try {
            val (header, _) = ViewFile.decode(raw, gk, deviceId, maxBytes = AttachmentSync.MAX_CAP_BYTES, maxRecords = 0)
            header.counter == feature.counter && Base64Std.encode(ViewSignature.verify(sig, raw, header)) == signer
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Whether [raw] (with signature [sig]) is [deviceId]'s second-kind capability file for [feature] under [gk], signed by
     * [signer]: like [verify], with the feature's reserved counter, and a format-1 view only. False for heir.
     */
    fun verifyV2(raw: ByteArray?, sig: ByteArray?, gk: GroupKey, deviceId: String, signer: String?, feature: Feature): Boolean {
        val counter = feature.v2Counter ?: return false
        if (signer == null || raw == null || sig == null) return false
        return try {
            val (header, _) = ViewFile.decode(raw, gk, deviceId, maxBytes = AttachmentSync.MAX_CAP_BYTES, maxRecords = 0)
            header.format == ViewFile.FORMAT && header.counter == counter &&
                Base64Std.encode(ViewSignature.verify(sig, raw, header)) == signer
        } catch (e: Exception) {
            false
        }
    }

    /** The capability file and its signature for [identity] under [gk]. */
    fun encode(gk: GroupKey, identity: DeviceIdentity, feature: Feature, clock: UnixClock, random: RandomSource): Pair<ByteArray, ByteArray> {
        val raw = ViewFile.encode(gk, identity.deviceId, feature.counter, emptyList(), clock, random)
        return raw to ViewSignature.sign(raw, ViewFile.decodeHeader(raw), identity)
    }

    /** The second-kind capability file and its signature for [identity] under [gk] ([feature] must have one). */
    fun encodeV2(gk: GroupKey, identity: DeviceIdentity, feature: Feature, clock: UnixClock, random: RandomSource): Pair<ByteArray, ByteArray> {
        val counter = requireNotNull(feature.v2Counter) { "no second-kind file for $feature" }
        val raw = ViewFile.encode(gk, identity.deviceId, counter, emptyList(), clock, random)
        return raw to ViewSignature.sign(raw, ViewFile.decodeHeader(raw), identity)
    }
}
