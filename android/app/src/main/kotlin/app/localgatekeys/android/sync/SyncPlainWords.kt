package app.localgatekeys.android.sync

import androidx.annotation.StringRes
import app.localgatekeys.android.R

/**
 * Audit H6: a plain first line for a sync message. The sync copy itself is shared word for word with the iPhone and the
 * desktop (`SyncWording.ISSUE_COPY`, checked by the copy test), so it stays as it is; the Sync screen shows this plain
 * line and "your items on this phone are safe" first and keeps the exact message under Details, with a copy button for
 * support. Kinds not listed here are shown as before.
 */
object SyncPlainWords {
    enum class Group { PROTECT, CONNECTION, FOLDER }

    /** Sync stopped because something in the sync data could not be trusted. */
    val PROTECT_KINDS: Set<String> = SyncWording.RESET_KINDS + setOf(
        "keyring-missing", "keyring-unreadable", "unsafe-member", "bad-name", "rollback", "suspicious-rewrite",
        "epoch-mismatch", "device-mismatch", "signer-changed", "unknown-peer", "peer-mismatch", "group-mismatch",
        "bad-peer-data", "bad-peer-record", "corrupt", "member-dropped",
    )

    /** Another device could not be reached or did not finish. */
    val CONNECTION_KINDS: Set<String> = setOf(
        "unreachable", "no-endpoint", "lan-not-listening", "listen-failed", "not-accepted", "peer-not-joined",
        "peer-rejoin-required", "peer-refused", "refused", "bad-reply", "bad-chunk", "bad-message",
    )

    /** The sync folder could not be used. */
    val FOLDER_KINDS: Set<String> = setOf("folder-missing", "folder-unreadable", "write-failed", "too-large", "unreadable")

    fun group(kind: String): Group? = when (kind) {
        in PROTECT_KINDS -> Group.PROTECT
        in CONNECTION_KINDS -> Group.CONNECTION
        in FOLDER_KINDS -> Group.FOLDER
        else -> null
    }

    @StringRes fun headline(group: Group): Int = when (group) {
        Group.PROTECT -> R.string.sync_plain_protect
        Group.CONNECTION -> R.string.sync_plain_connection
        Group.FOLDER -> R.string.sync_plain_folder
    }

    /** What "Copy details for support" puts on the clipboard: the message and its kind (no item data). */
    fun supportText(kind: String, text: String): String = "LocalGateKeys sync ($kind): $text"
}
