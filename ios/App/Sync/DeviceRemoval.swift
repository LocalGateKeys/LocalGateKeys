import Foundation
#if os(macOS)
import AppSharedMac
#else
import AppShared
#endif

/// Removing devices from the cloud-folder group, shared by the iPhone Sync tab and the Mac Sync page (Windows
/// `app/sync.py` `remove_device`, `remove_orphans`; `sync_view.py` `rotation_plan` and `lost_device_checklist`;
/// spec 2026-11-26-remove-device-without-password). The page first asks "Do you still have it?":
/// - Yes (plain): no password, no key change. A signed removal record per device reaches every device
///   (`FolderSync.dropMembers`); the removed device stops syncing and keeps its vault.
/// - No, it's lost or stolen: one rotation with a NEW sync password for the confirmed members that stay, and a signed
///   removal notice for each removed one (`FolderSync.rotate`), which makes that device erase itself if it comes back
///   online with "Erase this device if it is removed from sync" on; then the checklist. Pro only.
enum DeviceRemoval {
    /// The removal waiting for its confirmation: a plain one (no password) or a lost one (a new sync password, entered
    /// twice, then the checklist).
    struct Plan: Equatable, Identifiable {
        /// The devices to remove (keyring members other than this device; for a lost removal with a folder also
        /// unrevoked Wi-Fi peers), in list order.
        let ids: [String]
        let names: [String]
        /// Plain: what happens and the one-line hint toward the lost choice. Lost: the rotation intro, how QR-paired
        /// devices get the new key and who keeps it (Windows `rotation_plan`).
        let intro: String
        /// Confirmed members other than this device: the only ones the new key is wrapped to (audit M10).
        let keep: [String]
        /// "No, it's lost or stolen": a new sync password, and the checklist follows the removal.
        let lost: Bool
        var id: String { ids.joined(separator: ",") + (lost ? "|lost" : "") }
        /// Only a lost removal changes the key, so only it asks for a password.
        var needsPassword: Bool { lost }
        /// "Remove <name> from sync?" (one device) or "Remove devices".
        var title: String { names.count == 1 ? DeviceRemoval.removeKeepPasswordTitle(names[0]) : DeviceRemoval.removeTitle }
        /// The confirming button: "Remove" (plain) or "Remove and change password" (lost).
        var confirmLabel: String { lost ? DeviceRemoval.removeAndChangePassword : DeviceRemoval.removeAction }
        /// The names in one string ("A, B").
        var shownNames: String { names.joined(separator: ", ") }
    }

    // The "Do you still have it?" step (desktop `RemoveDeviceDialog`, spec 2026-11-26).
    static func stillHaveQuestion(_ name: String) -> String { String(localized: "sync.stillHaveQuestion", defaultValue: "Do you still have \(name)?") }
    static var stillHaveYes: String { String(localized: "sync.stillHaveYes", defaultValue: "Yes, I still have it") }
    static var stillHaveNoLost: String { String(localized: "sync.stillHaveNoLost", defaultValue: "No, it's lost or stolen") }
    static func removeKeepPasswordTitle(_ name: String) -> String { String(localized: "sync.removeKeepPasswordTitle", defaultValue: "Remove \(name) from sync?") }
    static func removeKeepPasswordText(_ name: String) -> String {
        String(localized: "sync.removeKeepPasswordText", defaultValue: "\(name) stops syncing with your devices. It keeps what it already has. Your sync password stays the same.")
    }
    static func removeKeepPasswordHint(_ name: String) -> String {
        String(localized: "sync.removeKeepPasswordHint", defaultValue: "If \(name) can still open your cloud folder, it could read new changes there. Lost or stolen? Choose that instead.")
    }
    static func removeListKeepPassword(_ names: String) -> String {
        String(localized: "sync.removeListKeepPassword", defaultValue: "\(names) stop syncing with your devices. They keep what they already have. Your sync password stays the same.")
    }
    static func removedEverywhere(_ name: String) -> String {
        String(localized: "sync.removedEverywhere", defaultValue: "\(name) was removed. Your other devices update on their own.")
    }
    /// A device paired over Wi-Fi only (no cloud folder involved): no password whatever the answer.
    static func removeWifiOnlyText(_ name: String) -> String {
        String(localized: "sync.removeWifiOnlyText", defaultValue: "\(name) stops syncing with your devices. It keeps what it already has.")
    }
    static var qrPeersGetNewKey: String {
        String(localized: "sync.qrPeersGetNewKey", defaultValue: "Devices paired by QR code get the new key over Wi-Fi the next time they sync with one of your devices.")
    }
    static var removeAndChangePassword: String { String(localized: "sync.removeAndChangePassword", defaultValue: "Remove and change password") }
    static var removeAction: String { String(localized: "Remove") }
    /// "Remove…" on a device row.
    static var removeButton: String { String(localized: "syncPage.removeButton", defaultValue: "Remove…") }

    // Windows copy ("this iPhone" / "this Mac" for "this PC").
    static var rotationIntro: String { String(localized: "Enter a NEW sync password. Your other cloud-folder devices pick up the change on their next sync; a device set up later joins with the new password.") }
    static var passwordAdvice: String { String(localized: "Write this password down. Never reuse an earlier sync password.") }
    static var mismatchText: String { String(localized: "The two passwords don't match.") }
    static var removeLabel: String { String(localized: "sync.removeADevice", defaultValue: "Remove a device…") }
    static var lostTitle: String { String(localized: "syncPage.lostTitle", defaultValue: "I lost a device") }
    static var removeTitle: String { String(localized: "Remove devices") }
    static var chooseText: String { String(localized: "Choose the devices to remove.") }
    static func removedText(_ names: [String]) -> String {
        let list = names.joined(separator: ", ")
        return String(localized: "sync.removedList", defaultValue: "Removed: \(list).")
    }

    /// What to do after a lost device was removed from the cloud-folder group (Windows `lost_device_checklist(folder=True)`).
    static var lostChecklist: [String] { lostChecklist(folder: true) }

    /// Windows `lost_device_checklist(folder:)`: `folder` false for a device paired over Wi-Fi only (never erased).
    static func lostChecklist(folder: Bool) -> [String] {
        var lines = [String(localized: "sync.lostChecklistPasswords", defaultValue: "Change the passwords of your important accounts first: email, banking, shopping, and any password you use in more than one place."),
         String(localized: "sync.lostChecklistEncrypted", defaultValue: "The copy on the lost device stays encrypted, but it is only as safe as your master password. If your master password is short or used anywhere else, change the passwords in this vault.")]
        if folder {
            lines += [String(localized: "sync.lostChecklistEraseFolder", defaultValue: "The lost device erases its copy only if it goes online with LocalGateKeys running, its erase setting on, and the sync folder in reach. Someone who keeps it offline or copies the vault file first is not stopped."),
         String(localized: "sync.lostChecklistCloudSignOut", defaultValue: "Sign the lost device out of the cloud account that holds the sync folder, so it can no longer read the folder.")]
        } else {
            lines.append(String(localized: "sync.lostChecklistEraseWifi", defaultValue: "A device synced only over Wi-Fi is not erased: it never gets a removal notice. Treat its copy as lost."))
        }
        lines.append(String(localized: "sync.lostChecklistFindDevice", defaultValue: "If you can, lock or erase the device remotely through the account it is signed in to (for an Apple device, Find My)."))
        return lines
    }

    /// Keyring member names (`[device id: name]`) of the stored group, sanitised; unreadable ones "Unnamed device".
    /// A local nickname (`AppSettings.deviceNicknames`) wins over the name in the keyring, except for this device.
    static func memberNames(_ state: SyncGroupState?,
                            nicknames: [String: String] = AppSettings.shared.deviceNicknames) -> [String: String] {
        guard let state, let bytes = state.keyring, let ring = try? CanonicalJSON.parse(bytes),
              let gk = try? GroupKey(groupID: state.groupID, epoch: state.epoch, key: state.key) else { return [:] }
        var out: [String: String] = [:]
        for (id, name) in Keyring.memberNames(ring, key: gk) {
            let shown = id == state.deviceID ? name : DeviceNicknames.displayName(id: id, sent: name, nicknames: nicknames)
            out[id] = SyncWording.labeled(shown ?? SyncWording.unnamedDevice, id)
        }
        return out
    }

    /// "this iPhone" / "this Mac" in the list of who keeps the key.
    static var thisDeviceLower: String {
        SyncWording.onDevice(phone: DeviceText.isPad ? String(localized: "ipad.sync.thisPc", defaultValue: "this iPad") : String(localized: "sync.thisPc.phone", defaultValue: "this iPhone"), mac: String(localized: "this Mac"))
    }

    /// Who keeps the group key when `removing` is removed (Windows `rotation_plan`, audit M10): the confirmed
    /// members other than this device; unconfirmed members are left out and lose access.
    static func keepList(_ state: SyncGroupState, removing: Set<String>) -> [String] {
        let unacked = Set(state.unackedMembers)
        return state.members.filter { $0 != state.deviceID && !removing.contains($0) && !unacked.contains($0) }
    }

    /// Windows `rotation_plan` text.
    static func keepText(_ state: SyncGroupState, removing: Set<String>, names: [String: String]) -> String {
        func shown(_ id: String) -> String { names[id] ?? SyncWording.shortID(id) }
        let keep = keepList(state, removing: removing).map(shown) + [thisDeviceLower]
        var text = String(localized: "The new sync key goes only to: \(keep.joined(separator: ", ")).")
        let unacked = Set(state.unackedMembers)
        let lose = state.members.filter { unacked.contains($0) && !removing.contains($0) && $0 != state.deviceID }
        if !lose.isEmpty {
            text += String(localized: " Not confirmed, so they lose access: \(lose.map(shown).joined(separator: ", ")). To keep one, cancel and choose These are my devices first.")
        }
        return text
    }

    /// The removal of `ids` (members other than this device, and unrevoked Wi-Fi peers when `lost` in a group with a
    /// folder; others are ignored), or nil when none is left.
    /// `qrPeers`: names of the devices paired by QR code that are not being removed; a lost removal says they get the
    /// new key over Wi-Fi (`sync.qrPeersGetNewKey`, removal v2), never that they must pair again.
    static func plan(_ state: SyncGroupState, removing ids: [String], names: [String: String], qrPeers: [String],
                     lost: Bool) -> Plan? {
        // A lost Wi-Fi peer of a group with a folder is removed by the same rotation (desktop `remove_device`:
        // `lost and folder`); a plain Wi-Fi removal goes through `LanHost.dropPeer` instead.
        let wifi: Set<String> = lost && state.hasFolder ? Set(state.lanPeers.filter { !$0.revoked }.map(\.deviceID)) : []
        let members = Set(state.members).union(wifi)
        var chosen: [String] = []
        for id in ids where id != state.deviceID && members.contains(id) && !chosen.contains(id) { chosen.append(id) }
        guard !chosen.isEmpty else { return nil }
        let gone = Set(chosen)
        let shown = chosen.map { names[$0] ?? SyncWording.shortID($0) }
        guard lost else {
            // "Yes, I still have it": no key change, so no other device's key or QR pairing is affected.
            let list = shown.joined(separator: ", ")
            let intro = shown.count == 1 ? removeKeepPasswordText(list) : removeListKeepPassword(list)
            return Plan(ids: chosen, names: shown, intro: intro + "\n\n" + removeKeepPasswordHint(list),
                        keep: keepList(state, removing: gone), lost: false)
        }
        var intro = rotationIntro
        if !qrPeers.isEmpty { intro += "\n\n" + qrPeersGetNewKey }
        intro += "\n\n" + keepText(state, removing: gone, names: names)
        return Plan(ids: chosen, names: shown, intro: intro, keep: keepList(state, removing: gone), lost: true)
    }

    // MARK: the removed device

    /// The setting (Windows `settings.eraseOnSyncRemoval`), default on.
    static var eraseSettingTitle: String { String(localized: "settings.eraseOnSyncRemoval.title", defaultValue: "Erase this device if it is removed from sync") }
    static var eraseSettingText: String {
        SyncWording.onDevice(
            phone: DeviceText.isPad ? String(localized: "ipad.settings.eraseOnSyncRemoval.desc", defaultValue: "When another of your devices removes this iPad from sync, this iPad erases its vault the next time LocalGateKeys is unlocked here and reaches the sync folder. Backups you exported are never touched.") : String(localized: "settings.eraseOnSyncRemoval.desc.phone", defaultValue: "When another of your devices removes this iPhone from sync, this iPhone erases its vault the next time LocalGateKeys is unlocked here and reaches the sync folder. Backups you exported are never touched."),
            mac: String(localized: "settings.eraseOnSyncRemoval.desc.mac", defaultValue: "When another of your devices removes this Mac from sync, this Mac erases its vault the next time it reaches the sync folder. It only works if the Mac goes online with LocalGateKeys running. Scheduled backups are kept when they can be moved; any that cannot be moved are erased with the vault. What this Mac stored for scheduled backups is erased too, so a kept backup needs the backup password you know. Backups you exported are never touched."))
    }

    /// The one-time notice after an erase (Windows `app.erasedTitle` / `app.erasedMessage`).
    static var erasedTitle: String {
        SyncWording.onDevice(phone: DeviceText.isPad ? String(localized: "ipad.app.erasedTitle", defaultValue: "The vault was erased from this iPad") : String(localized: "app.erasedTitle.phone", defaultValue: "The vault was erased from this iPhone"),
                             mac: String(localized: "app.erasedTitle.mac", defaultValue: "The vault was erased from this Mac"))
    }
    static var erasedMessage: String {
        SyncWording.onDevice(
            phone: DeviceText.isPad ? String(localized: "ipad.app.erasedMessage", defaultValue: "Another of your devices removed this iPad from sync, so LocalGateKeys erased the vault from this iPad. Your other devices still have it. To use it here again, restore a backup or start a new vault, then join sync with the current sync password.") : String(localized: "app.erasedMessage.phone", defaultValue: "Another of your devices removed this iPhone from sync, so LocalGateKeys erased the vault from this iPhone. Your other devices still have it. To use it here again, restore a backup or start a new vault, then join sync with the current sync password."),
            mac: String(localized: "app.erasedMessage.mac", defaultValue: "Another of your devices removed this Mac from sync, so LocalGateKeys erased the vault from this Mac. Your other devices still have it. To use it here again, restore a backup or create a new vault, then join sync with the current sync password."))
    }

    /// The Mac notice plus, when the erase kept scheduled backups (`MacVaultEraser.keep`), where they are (one path per
    /// line) and what opens them, and how many were kept and how many could not be moved and were erased (desktop
    /// `app.erasedKeptBackupsCount` / `app.erasedLostBackups`). The iPhone has no scheduled backups: always the plain notice.
    static func erasedMessage(keptFolders: String?, keptCount: Int = 0, lostCount: Int = 0) -> String {
        var message = erasedMessage
        if let folders = keptFolders, !folders.isEmpty {
            message += "\n\n" + String(localized: "app.erasedKeptBackups.mac", defaultValue: "The scheduled backups of this vault that could be moved were kept, in:\n\(folders)\nWhat this Mac stored for scheduled backups was erased with the vault, so to restore one you need the backup password you chose and the vault's master password.")
        }
        if keptCount > 0 || lostCount > 0 {
            message += "\n\n" + String(localized: "app.erasedBackupCounts.mac", defaultValue: "Scheduled backups kept: \(keptCount). Not moved, so erased with the vault: \(lostCount).")
        }
        return message
    }
}
