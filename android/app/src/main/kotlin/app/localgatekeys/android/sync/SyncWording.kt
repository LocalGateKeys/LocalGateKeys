package app.localgatekeys.android.sync

import androidx.annotation.StringRes
import app.localgatekeys.android.R
import app.localgatekeys.android.i18n.Txt
import app.localgatekeys.core.lan.LanEndpoint
import app.localgatekeys.core.sync.SyncIssue

/**
 * The desktop's Sync screen copy (`src/localvault/sync_ui.py` `ISSUE_COPY`, `ERROR_COPY`, `issue_text`, leave/reset
 * texts) as the iPhone keeps it (`ios/App/Sync/SyncWording.swift`). The text lives in `strings.xml` with "phone" where
 * the desktop says "PC" (the Global Constraints' platform word for "iPhone"); the tables here map the stable issue and
 * reason codes to those resources, so nothing translated is ever compared or stored.
 */
class SyncWording(private val t: Txt) {
    // Wi-Fi pairing (phone only: "the PC" here is the inviting desktop, never rewritten)

    /** Shown under the verification code while the inviting device waits for its user's Accept. */
    val verificationCodeHint: String get() = t.s(R.string.sync_verification_code_hint)

    /**
     * Audit H7: plain steps (same Wi-Fi, a new code, Allow when Windows asks) instead of addresses, ipconfig and
     * firewall settings. This departs from the iPhone's wording on purpose; the address is still on the Sync screen.
     */
    fun enrollFailureText(e: EnrollConnectException): String {
        when (e.failure) {
            LanFailure.CLOSED_BY_PEER -> return t.s(R.string.sync_enroll_closed)
            LanFailure.CANCELLED -> return t.s(R.string.sync_enroll_cancelled)
            else -> {}
        }
        if (e.offSubnet != null) return t.s(R.string.sync_enroll_off_subnet)
        return when (e.failure) {
            LanFailure.REFUSED -> t.s(R.string.sync_enroll_refused)
            LanFailure.UNREACHABLE -> t.s(R.string.sync_enroll_unreachable)
            LanFailure.TIMED_OUT -> t.s(R.string.sync_enroll_timed_out)
            else -> t.s(R.string.sync_enroll_other)
        }
    }

    fun resetResultText(cleared: Boolean): String = t.s(if (cleared) R.string.sync_reset_done else R.string.sync_there_was_nothing_to_reset)

    val leftText: String get() = t.s(R.string.sync_left_text)
    val passwordBackoffText: String get() = t.s(R.string.sync_password_backoff)
    val stepFailedText: String get() = t.s(R.string.sync_sync_could_not_finish_that)
    val cantFindPc: String get() = t.s(R.string.sync_page_cant_find_pc)
    val cantFindPcHint: String get() = t.s(R.string.sync_cant_find_pc_hint)
    val findAgain: String get() = t.s(R.string.sync_page_find_again)

    /** After Find again saved the PC's new address. */
    fun foundAgainText(endpoint: LanEndpoint): String = t.s(R.string.sync_found_again, hostPort(endpoint))

    // Rendering (desktop issue_text / _issue_views)

    enum class Severity { ERROR, WARNING, NOTICE }

    /** [detail]: the peer id of a `peer-vault-rollback` (its Dismiss button); empty for every other kind. */
    data class IssueView(val kind: String, val severity: Severity, val text: String, val resetOffered: Boolean, val detail: String = "") {
        val id: String get() = "$kind|$text"
    }

    /** Desktop `sanitize_name`: control/format characters dropped, whitespace collapsed, at most [limit] scalars. */
    fun sanitize(value: String, limit: Int = NAME_LIMIT): String {
        val out = StringBuilder()
        var i = 0
        while (i < value.length) {
            val cp = value.codePointAt(i)
            i += Character.charCount(cp)
            when (Character.getType(cp)) {
                Character.SPACE_SEPARATOR.toInt(), Character.LINE_SEPARATOR.toInt(), Character.PARAGRAPH_SEPARATOR.toInt() -> out.append(' ')
                Character.CONTROL.toInt() -> if (cp == '\r'.code || cp == '\n'.code || cp == '\t'.code) out.append(' ')
                Character.FORMAT.toInt(), Character.SURROGATE.toInt(), Character.PRIVATE_USE.toInt(), Character.UNASSIGNED.toInt() -> {}
                else -> out.appendCodePoint(cp)
            }
        }
        var text = out.split(' ').filter { it.isNotEmpty() }.joinToString(" ")
        if (text.isEmpty()) return t.s(R.string.sync_unnamed_device)
        if (text.codePointCount(0, text.length) > limit) {
            val kept = prefixScalars(text, maxOf(1, limit - 1))
            text = kept.trimEnd(' ') + "…"
        }
        return text
    }

    fun shortID(id: String): String = t.s(R.string.sync_device_short_id, prefixScalars(sanitize(id, limit = 9), 8))

    /** "<name> · Device xxxxxxxx" when a name is known, else "Device xxxxxxxx" (the " · " join is not translated). */
    fun deviceLabel(id: String, names: Map<String, String?>): String {
        val name = names[id]
        return if (name.isNullOrEmpty()) shortID(id) else sanitize(name) + " · " + shortID(id)
    }

    /** "This device: <label>" for this device's own entry. */
    fun thisDeviceLabel(id: String, names: Map<String, String?>): String = t.s(R.string.sync_this_device_label, deviceLabel(id, names))

    fun subject(kind: String, detail: String, names: Map<String, String>, ownID: String?): String {
        var k = kind
        var h = if (detail.isEmpty()) "" else head(detail)
        if (k == "bad-peer-record") h = trimSpaces(detail.substringBefore(':'))
        if (k == "device-mismatch" && !h.endsWith(DEVICE_SUFFIX)) k = "bad-peer-data"
        if (k in DEVICE_KINDS || k in REMOVAL_DEVICE_KINDS) {
            if (h.isEmpty()) return t.s(R.string.sync_another_device)
            // Code-point comparison (Kotlin String equality already is; device ids and names come from peers).
            if (ownID != null && h == ownID) return t.s(R.string.sync_subject_this_device)
            val name = if (k != "bad-name") names[h] else null
            if (!name.isNullOrEmpty()) return sanitize(name)
            return shortID(h)
        }
        if (k in FILE_KINDS) return if (h.isEmpty()) t.s(R.string.sync_a_sync_file) else t.s(R.string.sync_the_file_name, sanitize(h, limit = 60))
        if (k == "ignored-file") return if (detail.isEmpty()) t.s(R.string.sync_some_files) else sanitize(detail, limit = 120)
        return ""
    }

    /** The issue as the phone shows it (the desktop's `issue_text` with "phone" for "PC"). */
    fun text(issue: SyncIssue, names: Map<String, String> = emptyMap(), ownID: String? = null, folder: Boolean = false): String {
        val detail = issue.detail
        val kind = effectiveKind(kind = issue.kind, detail = detail)
        if (kind == REMOVAL_NOTICE_KIND) return t.s(R.string.sync_removal_notice_verified)
        // Removal v2: a signed record names this device; sync stops, nothing is erased.
        if (kind == REMOVED_BY_DEVICE_KIND) return t.s(R.string.sync_removed_by_device)
        if (kind == "rejoin-required" && detail == "install-mismatch") return t.s(R.string.sync_issue_install_mismatch)
        if (kind == "member-dropped" && ownID != null && detail == ownID) return t.s(R.string.sync_issue_self_dropped)
        var template: Int = (if (kind == "epoch-behind" && folder) R.string.sync_issue_epoch_behind_folder else ISSUE_COPY[kind] ?: REMOVAL_COPY[kind])
            ?: return t.s(R.string.sync_sync_reported_aproblem_details)
        val subject = subject(kind, detail, names, ownID)
        if (kind == "device-mismatch" && !head(detail).endsWith(DEVICE_SUFFIX)) template = R.string.sync_sent_data_signed_for_a
        val text = t.s(template, subject)
        if (text.isEmpty()) return text
        val first = Character.charCount(text.codePointAt(0))
        return text.substring(0, first).uppercase() + text.substring(first)
    }

    /** Deduplicated (kind + detail, then identical text) and sorted by importance (desktop `_issue_views`); stable. */
    fun views(issues: List<SyncIssue>, names: Map<String, String> = emptyMap(), ownID: String? = null, folder: Boolean = false): List<IssueView> {
        val seen = HashSet<String>()
        val texts = HashSet<String>()
        val out = ArrayList<IssueView>()
        for (issue in issues) {
            val kind = effectiveKind(issue.kind, issue.detail)
            if (!seen.add(kind + "\u0000" + issue.detail)) continue
            val text = text(issue, names, ownID, folder)
            if (!texts.add(text)) continue
            out.add(IssueView(kind, severity(kind), text, kind in RESET_KINDS, if (kind == "peer-vault-rollback") issue.detail else ""))
        }
        fun rank(v: IssueView): Int =
            if (v.kind == REMOVAL_NOTICE_KIND || v.kind == REMOVED_BY_DEVICE_KIND) -1 else RANKED.indexOf(v.kind).let { if (it < 0) RANKED.size else it }
        return out.sortedWith(compareBy<IssueView>({ it.severity.ordinal }, { rank(it) }))
    }

    // Shared collections (sub-plan 07 Task 5m; desktop `collection_share.ISSUE_COPY` and `_issue`, the iPhone's
    // `SyncWording.shareStatus`)

    /** A share group's run status as the share sheet shows it: the most important issue of its last run. */
    data class ShareStatus(
        val kind: String,
        val severity: Severity,
        val text: String,
        /** `superseded`: the sheet offers Join again ([SyncCoordinator.rejoinShare]). */
        val joinAgain: Boolean,
    )

    val joinAgainAction: String get() = t.s(R.string.collection_share_join_again)

    /** The share copy of [issue], null for a kind with none (the sync screen's copy is used then). */
    fun shareCopy(issue: SyncIssue): String? = when (issue.kind) {
        "superseded" -> t.s(R.string.collection_share_superseded)
        "share-removed" -> t.s(R.string.collection_share_removed_from_share)
        // Rule A: another of this person's devices may still be in the share, so the items stayed here.
        "share-removed-kept" -> t.s(R.string.collection_share_removed_kept)
        "keyring-merged" -> t.s(R.string.collection_share_keyring_merged)
        "awaiting-approval" -> t.s(R.string.collection_share_awaiting_approval)
        // The owner replaced another share's keyring in this folder (final review A1): a warning, so two owners writing
        // over each other in one folder show up.
        "other-group-replaced" -> t.s(R.string.collection_share_other_group_replaced)
        "pro-required" -> t.s(R.string.collection_share_pro_needed)
        "rejoin-required" -> t.s(R.string.collection_share_rejoin_required)
        "folder-missing" -> t.s(R.string.collection_share_folder_missing)
        // A normal share run's own refusal (`ShareRuns.RUN_DETAIL`) is the sync trash message; a removal's is the
        // removal's (desktop: every share `trash-full` / `item-error` is the removal copy).
        "trash-full" -> if (issue.detail == ShareRuns.RUN_DETAIL) text(SyncIssue("trash-full")) else t.s(R.string.collection_share_removed_trash_full)
        "item-error" -> if (issue.detail == ShareRuns.RUN_DETAIL) text(SyncIssue("apply-failed")) else t.s(R.string.collection_share_removed_item_error)
        "history-quota", "history-error" -> t.s(R.string.collection_share_removed_item_error)
        "tampered" -> t.s(R.string.collection_share_tampered)
        // A newer app wrote this share's keyring (share v2 or later): this device stops until it is updated.
        "update-required" -> t.s(R.string.collection_share_update_required)
        else -> null
    }

    /** One share issue as shown (desktop `CollectionShareService._issue`): the share copy, else the sync screen's. */
    fun shareStatus(issue: SyncIssue): ShareStatus {
        val severity = when (issue.kind) {
            in SHARE_NOTICE_KINDS -> Severity.NOTICE
            in SHARE_ERROR_KINDS -> Severity.ERROR
            else -> Severity.WARNING
        }
        return ShareStatus(issue.kind, severity, shareCopy(issue) ?: text(issue, folder = true), joinAgain = issue.kind == "superseded")
    }

    /**
     * The status of a share's last run: its most important issue (errors, then warnings, then information; the first of
     * equals), null when it synced (desktop `_status`).
     */
    fun shareStatus(issues: List<SyncIssue>): ShareStatus? =
        issues.map { shareStatus(it) }.withIndex().minWithOrNull(compareBy({ it.value.severity.ordinal }, { it.index }))?.value

    /**
     * The confirmation before a folder is added to a group a Wi-Fi device was removed from (audit M9; desktop
     * `lan_removed_folder_text`): the folder gets a new key; the paired devices in [peers] take it over Wi-Fi.
     */
    fun newKeyFolderText(peers: List<String>): String {
        var text = t.s(R.string.sync_wifi_device_removed_new_key)
        // Devices paired by QR code take the new key over Wi-Fi (removal v2): no re-pair needed.
        if (peers.isNotEmpty()) text += "\n\n" + t.s(R.string.sync_qr_peers_get_new_key)
        return text + "\n\n" + t.s(R.string.common_continue_question)
    }

    /** Desktop `error_text` for a refused action (reason code). */
    fun errorText(reason: String): String {
        ERROR_COPY[reason]?.let { return t.s(it) }
        PHONE_ERROR_COPY[reason]?.let { return t.s(it) }
        REMOVAL_ERROR_COPY[reason]?.let { return t.s(it) }
        if (ISSUE_COPY.containsKey(reason)) return text(SyncIssue(reason))
        return t.s(R.string.sync_sync_could_not_finish_that)
    }

    companion object {
        const val NAME_LIMIT = 40

        /** The name this phone puts in the keyring: generic, never the user's device name, and never translated (it is data). */
        const val DEVICE_NAME = "Android phone"

        const val DEVICE_SUFFIX = ".lgksync"

        // Dialog texts, shown through stringResource / Txt.
        @StringRes val ROLLBACK_TITLE = R.string.sync_this_vault_is_older_than
        @StringRes val ROLLBACK_ACTION = R.string.sync_this_was_me_keep_this
        @StringRes val ROLLBACK_CONFIRM_TITLE = R.string.sync_keep_this_copy_of_the
        @StringRes val ROLLBACK_CONFIRM_TEXT = R.string.sync_rollback_confirm_text
        @StringRes val PEER_ROLLBACK_DISMISS = R.string.toast_dismiss
        @StringRes val LEAVE_TEXT = R.string.sync_leave_text
        @StringRes val LEAVE_WIFI_TEXT = R.string.sync_leave_wifi_text

        @StringRes val RESET_TEXT_1 = R.string.sync_reset_text_1
        @StringRes val RESET_TEXT_2 = R.string.sync_reset_text_2
        @StringRes val VERIFICATION_CODE_HINT = R.string.sync_verification_code_hint
        @StringRes val CANT_FIND_PC = R.string.sync_page_cant_find_pc
        @StringRes val CANT_FIND_PC_HINT = R.string.sync_cant_find_pc_hint
        @StringRes val FIND_AGAIN = R.string.sync_page_find_again

        /** The text ids behind the desktop's `ISSUE_COPY` / `ERROR_COPY` keys (phone wording, `%1$s` for the subject). */
        val ISSUE_COPY: Map<String, Int> = mapOf(
        "keyring-restored" to R.string.sync_issue_keyring_restored,
        "folder-has-other-group" to R.string.sync_issue_folder_has_other_group,
        "rotation-conflict" to R.string.sync_two_devices_changed_the_sync,
        "removed-or-conflict" to R.string.sync_this_device_may_have_been,
        "rejoin-required" to R.string.sync_issue_rejoin_required,
        "member-dropped" to R.string.sync_disappeared_from_the_member_list,
        "tampered" to R.string.sync_issue_tampered,
        "keyring-corrupt" to R.string.sync_issue_keyring_corrupt,
        "keyring-missing" to R.string.sync_issue_keyring_missing,
        "keyring-unreadable" to R.string.sync_the_key_file_in_the4,
        "unsafe-member" to R.string.sync_a_device_in_the_member,
        "bad-name" to R.string.sync_the_name_of_in_the,
        "state-corrupt" to R.string.sync_issue_state_corrupt,
        "identity-mismatch" to R.string.sync_issue_identity_mismatch,
        "not-joined" to R.string.sync_issue_not_joined,
        "stale-self" to R.string.sync_issue_stale_self,
        "stale-device" to R.string.sync_has_not_synced_for_over,
        "ignored-file" to R.string.sync_unknown_files_in_the_sync,
        "corrupt" to R.string.sync_is_damaged_or_could_not,
        "keyring-rollback" to R.string.sync_issue_keyring_rollback,
        "rollback" to R.string.sync_was_replaced_by_an_older,
        "suspicious-rewrite" to R.string.sync_was_rewritten_without_anew,
        "epoch-mismatch" to R.string.sync_was_written_with_another_sync,
        "device-mismatch" to R.string.sync_holds_data_of_adifferent,
        "unreadable" to R.string.sync_could_not_be_read_and,
        "folder-missing" to R.string.sync_the_sync_folder_is_not,
        "folder-unreadable" to R.string.sync_the_sync_folder_could_not,
        "write-failed" to R.string.sync_issue_write_failed,
        "too-large" to R.string.sync_the_sync_data_is_over,
        "counter-resynced" to R.string.sync_this_vault_was_restored_from,
        "signer-changed" to R.string.sync_has_adifferent_signing_key,
        "trash-full" to R.string.sync_sync_could_not_move_deleted,
        "history-quota" to R.string.sync_sync_could_not_keep_item,
        "bad-peer-data" to R.string.sync_data_from_could_not_be,
        "bad-peer-record" to R.string.sync_issue_bad_peer_record,
        "update-needed" to R.string.sync_issue_update_needed,
        "busy" to R.string.sync_items_changed_while_syncing_sync,
        "apply-failed" to R.string.sync_changes_from_your_other_devices,
        "local-data" to R.string.sync_issue_local_data,
        "error" to R.string.sync_sync_hit_an_unexpected_problem,
        "epoch-behind" to R.string.sync_issue_epoch_behind,
        "peer-epoch-behind" to R.string.sync_has_an_older_sync_key,
        "offer-used-or-expired" to R.string.sync_this_pairing_code_was_used,
        "too-many-peers" to R.string.sync_the_other_device_already_has,
        "peer-update-needed" to R.string.sync_issue_peer_update_needed,
        "lan-update-needed" to R.string.sync_issue_lan_update_needed,
        "lan-not-listening" to R.string.sync_wi_fi_sync_is_not,
        "listen-failed" to R.string.sync_wi_fi_sync_could_not,
        "no-endpoint" to R.string.sync_issue_no_endpoint,
        "unreachable" to R.string.sync_a_device_could_not_be,
        "not-accepted" to R.string.sync_issue_not_accepted,
        "unknown-peer" to R.string.sync_a_device_that_is_not,
        "peer-revoked" to R.string.sync_was_removed_from_sync_and,
        "peer-mismatch" to R.string.sync_did_not_match_its_pairing,
        "group-mismatch" to R.string.sync_belongs_to_adifferent_sync,
        "peer-not-joined" to R.string.sync_the_other_device_is_not,
        "peer-rejoin-required" to R.string.sync_the_other_device_must_join,
        "peer-refused" to R.string.sync_the_other_device_refused_to,
        "bad-reply" to R.string.sync_issue_bad_reply,
        "bad-chunk" to R.string.sync_issue_bad_chunk,
        "bad-message" to R.string.sync_issue_bad_message,
        "refused" to R.string.sync_the_other_device_refused_the,
        "bad-offer" to R.string.sync_that_is_not_avalid,
        "already-joined" to R.string.sync_this_vault_is_already_in,
        "vault-rollback" to R.string.sync_another_device_in_your_sync,
        "peer-vault-rollback" to R.string.sync_is_now_using_an_older,
        "witness-implausible" to R.string.sync_reported_an_impossible_version_number,
        "rollback-acknowledged" to R.string.sync_you_restored_an_older_backup,
        "attachment-missing" to R.string.sync_a_file_attached_on_another,
        "attachment-refused" to R.string.sync_a_file_from_another_device,
        )

        val ERROR_COPY: Map<String, Int> = mapOf(
        "password" to R.string.sync_that_sync_password_is_not,
        "password-reused" to R.string.sync_choose_anew_sync_password,
        "weak-password" to R.string.sync_the_sync_password_needs_at,
        "folder-in-use" to R.string.sync_this_folder_already_holds_a,
        "no-group" to R.string.sync_there_is_no_sync_group,
        "no-group-paired" to R.string.sync_no_sync_group_paired,
        "different-group" to R.string.sync_this_vault_already_syncs_with,
        "keyring-changed" to R.string.sync_another_device_changed_the_sync,
        "stale-trust" to R.string.sync_another_device_changed_the_group,
        "folder-error" to R.string.sync_the_folder_could_not_be,
        "folder-missing" to R.string.sync_that_folder_does_not_exist,
        "too-many-members" to R.string.sync_this_sync_group_already_has,
        "cannot-remove-self" to R.string.sync_error_cannot_remove_self,
        "already-joined" to R.string.sync_error_already_joined,
        "not-joined" to R.string.sync_this_vault_is_not_in,
        "rejoin-required" to R.string.sync_error_rejoin_required,
        "not-member" to R.string.sync_that_device_is_not_in,
        "missed-rotation" to R.string.sync_error_missed_rotation,
        "offer-used-or-expired" to R.string.sync_error_offer_used_or_expired,
        "unreachable" to R.string.sync_the_other_device_could_not,
        "too-many-peers" to R.string.sync_error_too_many_peers,
        "declined" to R.string.sync_the_other_device_declined_or,
        "update-needed" to R.string.sync_error_update_needed,
        "bad-offer" to R.string.sync_error_bad_offer,
        "refused" to R.string.sync_the_other_device_refused_the2,
        // A pairing under the kept id that the other device refused (design 2026-11-17 keep-device-id-on-rejoin, rule 5).
        "rejoin-refused" to R.string.sync_error_rejoin_refused,
        "not-our-offer" to R.string.sync_this_pairing_code_belongs_to,
        "already-has-folder" to R.string.sync_this_sync_group_already_uses,
        "folder-has-other-group" to R.string.sync_that_folder_holds_adifferent,
        "different-group-key" to R.string.sync_that_folder_ssync_group,
        "epoch-mismatch" to R.string.sync_error_epoch_mismatch,
        "already-member" to R.string.sync_error_already_member,
        "share-group" to R.string.sync_that_folder_holds_ashared_collection,
        )

        /** Phone-only refusals (Find again); not in the desktop's table, so kept apart from [ERROR_COPY]. */
        val PHONE_ERROR_COPY: Map<String, Int> = mapOf(
        "find-again-mismatch" to R.string.sync_phone_error_find_again_mismatch,
        "find-again-not-paired" to R.string.sync_phone_error_find_again_not_paired,
        "find-again-failed" to R.string.sync_phone_error_find_again_failed,
        )

    /** Share statuses shown as information (desktop `NOTICE_KINDS`). */
    val SHARE_NOTICE_KINDS: Set<String> = setOf(
        "counter-resynced", "keyring-restored", "busy", "ignored-file", "stale-self", "unreachable", "no-endpoint", "keyring-merged",
        "awaiting-approval",
    )

    /** Share statuses shown as errors (desktop `_ERROR_ISSUES`); everything else is a warning. */
    val SHARE_ERROR_KINDS: Set<String> = setOf(
        "tampered", "bad-owner", "bad-owner-sig", "state-corrupt", "keyring-corrupt", "update-required",
    )

    /** Shown with their own buttons (desktop `ROLLBACK_KINDS`). */
    val ROLLBACK_KINDS: Set<String> = setOf("vault-rollback", "peer-vault-rollback")

    val FILE_KINDS: Set<String> = setOf(
        "corrupt", "rollback", "suspicious-rewrite", "epoch-mismatch", "device-mismatch", "unreadable", "stale-device",
    )
    val DEVICE_KINDS: Set<String> = setOf(
        "member-dropped", "bad-name", "bad-peer-data", "bad-peer-record", "epoch-behind", "peer-epoch-behind", "no-endpoint",
        "peer-revoked", "peer-mismatch", "group-mismatch", "peer-update-needed", "signer-changed", "peer-vault-rollback", "witness-implausible",
    )

    /** Issues that stop sync until the user acts; the screen offers Reset sync. */
    val RESET_KINDS: Set<String> = setOf(
        "folder-has-other-group", "rotation-conflict", "removed-or-conflict", "state-corrupt", "keyring-corrupt", "tampered",
        "identity-mismatch", "keyring-rollback",
    )
    val ERROR_KINDS: Set<String> = RESET_KINDS + setOf(
        "vault-rollback",
        "rejoin-required", "keyring-missing", "keyring-unreadable", "folder-missing", "folder-unreadable", "write-failed",
        "epoch-behind", "error", "listen-failed", "local-data", "apply-failed", "too-large",
    )
    val NOTICE_KINDS: Set<String> = setOf(
        "counter-resynced", "keyring-restored", "busy", "ignored-file", "stale-self", "unreachable", "no-endpoint",
        "lan-not-listening", "not-joined", "peer-vault-rollback", "rollback-acknowledged", "witness-implausible", "attachment-missing",
    )
    val PRIORITY: List<String> = listOf(
        "vault-rollback", "state-corrupt", "folder-has-other-group", "rotation-conflict", "removed-or-conflict", "rejoin-required",
        "tampered", "keyring-rollback", "keyring-corrupt", "identity-mismatch", "keyring-missing", "keyring-unreadable", "folder-missing",
        "folder-unreadable", "epoch-behind", "listen-failed", "write-failed", "too-large", "trash-full",
        "history-quota", "member-dropped", "rollback", "suspicious-rewrite", "corrupt", "bad-peer-data",
        "bad-peer-record", "update-needed",
    )


        /** The 6-digit verification code as both screens show it: "123 456". */
        fun verificationCodeText(code: String): String = if (code.length != 6) code else code.substring(0, 3) + " " + code.substring(3)

        /** `host:port`, IPv6 in brackets. */
        fun hostPort(e: LanEndpoint): String = if (e.host.contains(':')) "[${e.host}]:${e.port}" else "${e.host}:${e.port}"

        /**
         * A verified signed removal notice for this phone (core `Removal`, desktop `removal-notice`). Kept out of the
         * shared tables ([ISSUE_COPY], [ERROR_KINDS], [PRIORITY]), which the copy test compares with the iPhone's
         * verbatim, as the iPhone does: an error, shown first, no Reset offered. Shown only while "Erase this device if
         * it is removed from sync" is off (on, the app erases instead).
         */
        const val REMOVAL_NOTICE_KIND = "removal-notice"
        /** Removal v2: a kept signed record names this device (`removed-by-device`); never erases (spec 2026-11-26). */
        const val REMOVED_BY_DEVICE_KIND = "removed-by-device"

        /**
         * Removal fix wave (2026-11-26, desktop `sync_view.py` `ISSUE_COPY`, the Windows catalog texts with "this phone"):
         * kinds the iPhone's tables do not have yet, kept apart from the shared tables ([ISSUE_COPY], [DEVICE_KINDS],
         * [ERROR_KINDS], [NOTICE_KINDS], [PRIORITY]) that the copy test compares with the iPhone's verbatim, as
         * [REMOVED_BY_DEVICE_KIND] is. Two devices removed each other (both out); a record not kept (over quota); a record
         * naming this device refused (its signer was removed); a known record a rotation note overrode (the device it
         * named is back); a record naming another current member refused (once per signer); unreadable record files in
         * the folder; a view of the same epoch under another key.
         */
        val REMOVAL_COPY: Map<String, Int> = mapOf(
            "removal-conflict" to R.string.sync_removal_conflict,
            "removal-records-full" to R.string.sync_removal_records_full,
            "removal-refused" to R.string.sync_removal_refused,
            "removal-voided" to R.string.sync_removal_voided,
            "removal-refused-member" to R.string.sync_removal_refused_member,
            "removal-refused-note" to R.string.sync_removal_refused_note,
            "removal-note-dropped" to R.string.sync_removal_note_dropped,
            "removal-records-unreadable" to R.string.sync_removal_records_unreadable,
            "key-mismatch" to R.string.sync_key_mismatch,
        )

        /** [REMOVAL_COPY] kinds whose detail starts with a device id (desktop `_DEVICE_KINDS`). */
        val REMOVAL_DEVICE_KINDS: Set<String> =
            setOf(
                "removal-records-full", "removal-refused", "removal-voided", "removal-refused-member", "removal-refused-note",
                "removal-note-dropped", "key-mismatch",
            )

        /** The refused removal action (desktop `ERROR_COPY` `removal-records-full`, `sync.thisPcCannotRemoveMore`). */
        val REMOVAL_ERROR_COPY: Map<String, Int> = mapOf("removal-records-full" to R.string.sync_error_removal_records_full)

        /**
         * The banner order: [PRIORITY] with the [REMOVAL_COPY] kinds where the desktop's `_PRIORITY` has them
         * (`key-mismatch` after `epoch-behind`; the removal reports after `history-quota` in the desktop order).
         */
        val RANKED: List<String> = PRIORITY.flatMap {
            when (it) {
                "epoch-behind" -> listOf(it, "key-mismatch")
                "history-quota" -> listOf(
                    it, "removal-conflict", "removal-refused", "removal-voided", "removal-note-dropped", "removal-refused-member",
                    "removal-refused-note", "removal-records-full",
                )
                else -> listOf(it)
            }
        }

        fun severity(kind: String): Severity = when (kind) {
            REMOVAL_NOTICE_KIND, REMOVED_BY_DEVICE_KIND -> Severity.ERROR
            in ERROR_KINDS -> Severity.ERROR
            "key-mismatch" -> Severity.ERROR
            in NOTICE_KINDS -> Severity.NOTICE
            "removal-records-unreadable" -> Severity.NOTICE
            else -> Severity.WARNING
        }

        /** Swift `.whitespaces`: horizontal whitespace (space separators and tab), not newlines. */
        private fun isHorizontalSpace(c: Char): Boolean = c == '\t' || Character.getType(c) == Character.SPACE_SEPARATOR.toInt()

        private fun trimSpaces(s: String): String = s.trim { isHorizontalSpace(it) }

        fun head(detail: String): String {
            val i = detail.indexOf(": ")
            return trimSpaces(if (i < 0) detail else detail.substring(0, i))
        }

        fun effectiveKind(kind: String, detail: String): String =
            if (kind == "rollback" && !head(detail).endsWith(DEVICE_SUFFIX)) "keyring-rollback" else kind

        private fun prefixScalars(s: String, n: Int): String {
            val count = s.codePointCount(0, s.length)
            return if (count <= n) s else s.substring(0, s.offsetByCodePoints(0, n))
        }
    }
}

/** The Sync screen's status line (`ios/App/Sync/SyncScreen.swift` statusText), with "phone" for "iPhone". */
class SyncStatus(private val t: Txt) {
    /**
     * [time] formats the last sync time (Unix seconds) short, in the phone's locale. [verificationCode]: the QR join's
     * code once shown (connected, waiting for Accept on the inviting device).
     */
    fun text(
        phase: SyncCoordinator.Phase, connecting: LanEndpoint?, joined: Boolean, lastSyncedAt: Long?, verificationCode: String? = null,
        time: (Long) -> String,
    ): String =
        when (phase) {
            SyncCoordinator.Phase.SYNCING -> t.s(R.string.sync_status_syncing)
            SyncCoordinator.Phase.JOINING -> when {
                connecting != null -> t.s(R.string.sync_status_connecting, SyncWording.hostPort(connecting))
                verificationCode != null -> t.s(R.string.sync_status_waiting_accept)
                else -> t.s(R.string.sync_joining)
            }
            SyncCoordinator.Phase.IDLE -> when {
                !joined -> t.s(R.string.sync_status_not_set_up)
                lastSyncedAt == null -> t.s(R.string.sync_status_not_synced)
                else -> t.s(R.string.sync_status_last_synced, time(lastSyncedAt))
            }
        }

    fun conflictText(count: Int): String? =
        if (count <= 0) null else t.plural(R.plurals.sync_status_conflict_copies, count, count)

    /** Field merge (contract 2026-12-01 F9): items whose edits on two devices were combined since unlock. */
    fun mergedText(count: Int): String? =
        if (count <= 0) null else t.plural(R.plurals.sync_status_merged_changes, count, count)
}
