package app.localgatekeys.android.ui.sync

import app.localgatekeys.android.R
import app.localgatekeys.android.i18n.Txt
import app.localgatekeys.android.sync.SyncCoordinator
import app.localgatekeys.android.sync.SyncWording
import androidx.compose.runtime.staticCompositionLocalOf
import app.localgatekeys.android.pro.ProModel

/** The phone's Pro state for the Sync screen's Remove buttons (provided by `MainActivity`; null: not Pro, no upgrade sheet). */
val LocalProModel = staticCompositionLocalOf<ProModel?> { null }

/** The device-removal sheets' wording that depends on who stays (pure, so it is unit tested). */
object RemovalText {
    /** A member's name for display: the keyring name through the desktop's sanitizer, or its short id when unreadable. */
    fun displayName(id: String, membership: SyncCoordinator.Membership, words: SyncWording): String =
        words.deviceLabel(id, membership.names)

    /**
     * The names that get the new sync key: the other members that are neither removed nor unconfirmed, then this phone
     * ([thisPhone]). [name] turns a member id into its display name.
     */
    fun keepers(members: List<String>, removed: Set<String>, unconfirmed: Set<String>, thisPhone: String, name: (String) -> String): List<String> =
        members.filter { it !in removed && it !in unconfirmed }.map(name) + thisPhone

    /** The ids behind [keepers] (without this phone): what the rotation gets as its keep list. */
    fun keeperIds(members: List<String>, removed: Set<String>, unconfirmed: Set<String>): List<String> =
        members.filter { it !in removed && it !in unconfirmed }

    /** The unconfirmed members that are not being removed and so lose access with the key change. */
    fun losingAccess(members: List<String>, removed: Set<String>, unconfirmed: Set<String>, name: (String) -> String): List<String> =
        members.filter { it in unconfirmed && it !in removed }.map(name)

    /**
     * "The new sync key goes only to: ...", plus the unconfirmed warning when some unconfirmed members stay in the group.
     * [wifi] are the names of Wi-Fi-only peers that stay (desktop `rotation_plan`): they are listed before this phone and
     * take the new key over Wi-Fi, which one sentence says.
     */
    fun keepText(
        members: List<String>,
        removed: Set<String>,
        unconfirmed: Set<String>,
        thisPhone: String,
        t: Txt,
        name: (String) -> String,
        wifi: List<String> = emptyList(),
    ): String {
        val names = keepers(members, removed, unconfirmed, thisPhone, name).dropLast(1) + wifi + thisPhone
        var keep = t.s(R.string.sync_new_key_goes_only_to, names.joinToString(", "))
        if (wifi.isNotEmpty()) keep += " " + t.s(R.string.sync_qr_peers_get_new_key)
        val losing = losingAccess(members, removed, unconfirmed, name)
        if (losing.isEmpty()) return keep
        return keep + "\n\n" + t.s(R.string.sync_not_confirmed_lose_access, losing.joinToString(", "))
    }

    // Spec 2026-11-26: one Remove… per device; "Do you still have it?" decides plain removal or the lost path.

    val FIRST_STEP = RemoveStep.STILL

    /** Yes, I still have it: plain removal. No, lost or stolen: the lost path. */
    fun afterAnswer(stillHave: Boolean): RemoveStep = if (stillHave) RemoveStep.PLAIN else RemoveStep.LOST

    /** Only a lost device in a cloud-folder group needs a new sync password (a Wi-Fi-only group has none). */
    fun needsPassword(step: RemoveStep, folder: Boolean): Boolean = step == RemoveStep.LOST && folder

    fun title(step: RemoveStep, name: String, folder: Boolean, t: Txt): String = when (step) {
        RemoveStep.STILL -> t.s(R.string.sync_still_have_question, name)
        RemoveStep.PLAIN -> t.s(R.string.sync_remove_keep_password_title, name)
        RemoveStep.LOST -> if (folder) t.s(R.string.sync_lost_title) else t.s(R.string.sync_remove_keep_password_title, name)
        RemoveStep.CHECKLIST -> t.s(R.string.sync_page_checklist_title)
    }

    /** The step's main text (null: the question and the checklist have none). */
    fun text(step: RemoveStep, name: String, folder: Boolean, t: Txt): String? = when (step) {
        RemoveStep.STILL, RemoveStep.CHECKLIST -> null
        RemoveStep.PLAIN -> if (folder) t.s(R.string.sync_remove_keep_password_text, name) else t.s(R.string.sync_remove_wifi_only_text, name)
        RemoveStep.LOST -> if (folder) {
            t.s(R.string.sync_remove_list_text, name) + "\n\n" + t.s(R.string.sync_remove_needs_password)
        } else {
            t.s(R.string.sync_remove_wifi_only_text, name)
        }
    }

    /** Plain removal in a cloud-folder group: the device may still reach the folder, so lost or stolen is the other choice. */
    fun hint(step: RemoveStep, name: String, folder: Boolean, t: Txt): String? =
        if (step == RemoveStep.PLAIN && folder) t.s(R.string.sync_remove_keep_password_hint, name) else null

    fun submitLabel(step: RemoveStep, folder: Boolean, t: Txt): String =
        if (needsPassword(step, folder)) t.s(R.string.sync_remove_and_change_password) else t.s(R.string.sync_remove_button)

    /** What follows a successful removal: the checklist after the lost path, else the sheet closes (null). */
    fun afterRemove(step: RemoveStep): RemoveStep? = if (step == RemoveStep.LOST) RemoveStep.CHECKLIST else null

    /** The lost-device checklist (desktop `lost_device_checklist`): five items with a cloud folder, four without. */
    fun checklist(folder: Boolean): List<Int> = if (folder) {
        listOf(
            R.string.sync_lost_checklist_passwords, R.string.sync_lost_checklist_encrypted, R.string.sync_lost_checklist_erase_folder,
            R.string.sync_lost_checklist_cloud_sign_out, R.string.sync_lost_checklist_find_device,
        )
    } else {
        listOf(
            R.string.sync_lost_checklist_passwords, R.string.sync_lost_checklist_encrypted, R.string.sync_lost_checklist_erase_wifi,
            R.string.sync_lost_checklist_find_device,
        )
    }
}

/** The steps of the Remove sheet. */
enum class RemoveStep { STILL, PLAIN, LOST, CHECKLIST }
