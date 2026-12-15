package app.localgatekeys.core.sync

import app.localgatekeys.core.engine.PeerView
import app.localgatekeys.core.group.GroupKey
import app.localgatekeys.core.json.JsonValue

/** A folder group operation (join/attach) was refused; [reason] is a stable code (desktop `FolderSyncError`). */
class FolderSyncException(val reason: String, val detail: String = "") :
    Exception(if (detail.isEmpty()) reason else "$reason: $detail")

/** Peer views accepted in one read, plus the counters and sha256 of every file accepted (or recognised as stale). */
internal class PeerRead {
    val views = ArrayList<PeerView>()
    val issues = ArrayList<SyncIssue>()
    val seen = LinkedHashMap<String, Long>()
    val digests = LinkedHashMap<String, String>()

    /** Device id -> base64 signing key of every accepted view that carried a valid signature. */
    val signers = LinkedHashMap<String, String>()

    /** Generations and witnesses published with the accepted views ([Witness.observation]). */
    val observations = ArrayList<Observation>()

    /** Device id -> view counter of every accepted view that published a generation (format 2 or witness file). */
    val witnessed = LinkedHashMap<String, Long>()

    /** Device id -> view counter of every accepted signed format-1 view without a matching witness file. */
    val unwitnessed = LinkedHashMap<String, Long>()
}

/** Outcome of checking the folder keyring; [key] null means the run must stop. */
internal class TrustedRing(val issues: List<SyncIssue>, val key: GroupKey?, val ring: JsonValue?, val bytes: ByteArray?)
