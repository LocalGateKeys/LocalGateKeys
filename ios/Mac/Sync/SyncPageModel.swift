import Foundation
import Observation
import AppKit
import CoreImage
import CoreImage.CIFilterBuiltins
import LGKCore
import AppSharedMac

/// The sidebar's Sync page (Windows `SyncPage.svelte` over `app/sync.py` and `sync_view.py`): the Wi-Fi card
/// (turn on or off, address and port, Show QR code, paired devices with Remove), the Cloud folder card, Join
/// with a code (pasted `lgk-pair:` text), Messages, Sync now, "Stop syncing this Mac" (Leave, one confirmation) and,
/// under Advanced, Reset sync (two confirmations).
///
/// Pro (Windows `_plan_allows_sync`, iPhone rule for joining): creating cloud folder groups and changing the
/// sync key need Pro and show the upgrade sheet (`PRO_REQUIRED`); joining someone else's group by its code text
/// is free. Wi-Fi sync and Show QR code work on a free Mac in licence-only mode (`LanHost.licenceOnly`: a paired
/// device with Pro hands over its licence, nothing else is taken in or published). While free the Mac listens
/// only while a pairing code is shown and for 2 minutes after it or after Sync now (`MacSyncScheduler.mayListen`,
/// Windows licence-only mode); Show QR code starts the listener first. A licence received through
/// sync unlocks full hosting at once (`ProModel.update(from:)` after each run, then `MacSyncScheduler.proChanged`).
@MainActor
@Observable
final class SyncPageModel {
    // Windows copy ("this Mac" for "this PC").
    static let title = String(localized: "Sync")
    static let intro = String(localized: "Keep this vault in step on your phone and your other computers. Everything is encrypted before it leaves this Mac.")
    static let unavailableText = String(localized: "Sync runs while the vault is unlocked on this Mac. Unlock and try again.")
    static let wifiTitle = String(localized: "Wi-Fi (this network)")
    static let folderTitle = String(localized: "Cloud folder")
    static let joinTitle = String(localized: "Join with a code")
    static let messagesTitle = String(localized: "Messages")
    static let wifiIntro = String(localized: "This Mac's address and port on your home network. Other devices connect to it here. Only private network addresses work.")
    static let wifiOffText = String(localized: "Off. Sync with your phone or another device on the same network, without any cloud.")
    static let startingText = String(localized: "Turning on…")
    static let noPeersText = String(localized: "No devices paired yet.")
    static let pairedHeading = String(localized: "Paired devices")
    static let membersHeading = String(localized: "Devices")
    static let folderOffText = String(localized: "Off. Keep your devices in step through a folder your cloud app already syncs, such as iCloud Drive. Everything in it is encrypted.")
    static let lanOnlyFolderText = String(localized: "Not used: this vault syncs over Wi-Fi only.")
    static let lanOnlyFolderHint = String(localized: "To sync through a cloud folder too, add one to this group with a new sync password, or use the folder another device in this group already added. Your Wi-Fi pairings stay as they are.")
    nonisolated static let createIntro = String(localized: "Choose a NEW sync password for this group. Your other devices join the folder with it.")
    nonisolated static let joinFolderIntro = String(localized: "The sync password of this folder's group. It is never stored.")
    static let joinIntro = String(localized: "On the other device, choose Show QR code, then Copy code text, and paste the text here.")
    static let joinEmptyText = String(localized: "Paste the code text from the other device.")
    nonisolated static let resetHint = String(localized: " If that does not help, use Reset sync on this Mac below.")
    static let unackedDetail = String(localized: "Added by another device, not confirmed")
    static let unackedText = String(localized: "sync.unackedPlain", defaultValue: "These devices were added to this sync group by another device. If they are yours, choose These are my devices. Devices you haven't confirmed lose access the next time a device is removed or sync is reset.")
    static func confirmedText(_ n: Int) -> String { n == 1 ? String(localized: "1 device confirmed.") : String(localized: "\(n) devices confirmed.") }
    static let rotationIntro = String(localized: "Enter a NEW sync password. Your other cloud-folder devices pick up the change on their next sync; a device set up later joins with the new password.")
    static let passwordAdvice = String(localized: "Write this password down. Never reuse an earlier sync password.")
    static let mismatchText = String(localized: "The two passwords don't match.")
    static func listensText(_ endpoint: String) -> String { String(localized: "This Mac listens on \(endpoint).") }
    /// The listening address followed this Mac to a new one (plan 2026-10-29-sync-ip-change).
    static func followedText(_ endpoint: String) -> String { String(localized: "Now listening on \(endpoint) (address changed).") }

    // Windows `_ACTION_LABELS`.
    static let syncNowLabel = String(localized: "Sync now"), showQRLabel = String(localized: "Show QR code…"), copyLabel = String(localized: "Copy code text")
    static let wifiOnLabel = String(localized: "Turn on Wi-Fi sync"), wifiOffLabel = String(localized: "Turn off Wi-Fi sync")
    static let createLabel = String(localized: "Create sync group…"), joinFolderLabel = String(localized: "Join a folder…"), repickLabel = String(localized: "Choose the folder again…")
    static let addFolderLabel = String(localized: "Add a cloud folder to this group…"), useFolderLabel = String(localized: "Use this group's cloud folder…")
    static let ackLabel = String(localized: "These are my devices"), leaveLabel = SyncWording.stopSyncLabel, resetLabel = String(localized: "Reset sync on this Mac…")
    static let joinLabel = String(localized: "Join")

    /// A two-step confirmation (Leave, Reset) or the Remove confirmation for a Wi-Fi device (`lost`: the checklist
    /// follows).
    enum Confirmation: Equatable {
        case leave(step: Int), reset(step: Int), removePeer(id: String, name: String, lost: Bool)
    }

    /// "Do you still have <name>?", asked before any removal (spec 2026-11-26): cloud-folder members (`peer` false)
    /// or one device paired over Wi-Fi (`peer` true).
    struct Question: Equatable, Identifiable {
        let ids: [String]
        let name: String
        let peer: Bool
        var id: String { (peer ? "peer:" : "members:") + ids.joined(separator: ",") }
        var text: String { DeviceRemoval.stillHaveQuestion(name) }
    }

    struct Device: Equatable, Identifiable {
        let id: String
        let name: String
        let detail: String
        var isSelf = false
        var unconfirmed = false
    }


    /// The cloud folder action waiting for its sync password, after the folder was picked.
    struct FolderForm: Equatable, Identifiable {
        enum Kind: Equatable { case create, join, add, use }
        let kind: Kind
        let bookmark: [UInt8]
        var id: [UInt8] { bookmark }
        /// Create and add set a NEW password (entered twice); join and use enter the group's one.
        var isNew: Bool { kind == .create || kind == .add }
        var title: String {
            switch kind {
            case .create: String(localized: "Create sync group")
            case .join: String(localized: "Join a folder")
            case .add: String(localized: "Add a cloud folder")
            case .use: String(localized: "Use this group's cloud folder")
            }
        }
        var intro: String { isNew ? SyncPageModel.createIntro : SyncPageModel.joinFolderIntro }
    }

    private(set) var state: SyncGroupState?
    var folderForm: FolderForm?
    /// The folder picker (`NSOpenPanel`); tests hand back a temp folder.
    @ObservationIgnored var folderPicker: @MainActor () -> URL? = { MacFolderPicker.choose() }
    /// Keyring member names (`[device id: name]`) of the stored group.
    private(set) var names: [String: String] = [:]
    var confirmation: Confirmation?
    /// The other device whose local nickname is being edited (Rename…), its text field and why it was refused.
    var renaming: Device?
    var renameText = ""
    private(set) var renameError: String?
    /// The "Do you still have it?" step waiting for its answer.
    var question: Question?
    /// The cloud-folder removal waiting for its confirmation: plain (no password) or lost (a new sync password,
    /// entered twice); one or several devices.
    var removal: DeviceRemoval.Plan?
    /// Choosing the devices for "Remove a device…".
    var choosing = false
    /// A lost device was removed: the checklist is shown.
    var showChecklist = false
    /// The checklist's wording: a cloud-folder member (true) or a device paired over Wi-Fi only (false).
    private(set) var checklistFolder = true
    /// The checklist waits for the password sheet to close (macOS drops a sheet presented while another dismisses).
    @ObservationIgnored private(set) var checklistPending = false
    var joinText = ""
    var addressText = ""
    private(set) var addressError: String?
    /// The page's own messages (copied, confirmed, refused).
    private(set) var info: String?
    private(set) var error: String?
    private(set) var working = false
    /// Shown while a pairing code is open (the QR sheet).
    var showingQR = false

    @ObservationIgnored let scheduler: MacSyncScheduler?
    @ObservationIgnored let pro: ProModel
    @ObservationIgnored private let clipboard: MacClipboard
    @ObservationIgnored private let settings: AppSettings
    @ObservationIgnored private let onNeedsPro: (ProReason) -> Void

    init(scheduler: MacSyncScheduler?, pro: ProModel, clipboard: MacClipboard, settings: AppSettings,
         onNeedsPro: @escaping (ProReason) -> Void) {
        self.scheduler = scheduler; self.pro = pro; self.clipboard = clipboard; self.settings = settings
        self.onNeedsPro = onNeedsPro
        addressText = settings.wifiSyncEndpoint ?? ""
        reload()
    }

    var coordinator: SyncCoordinator? { scheduler?.coordinator }
    var host: LanHost? { scheduler?.host }
    var available: Bool {
        #if DEBUG
        if preview != nil { return true }
        #endif
        return coordinator != nil && coordinator?.deps.unavailableText == nil
    }
    var unavailableText: String { coordinator?.deps.unavailableText ?? Self.unavailableText }
    var wifiOn: Bool {
        #if DEBUG
        if let preview { return preview.wifiOn }
        #endif
        return settings.wifiSyncOn
    }
    var joined: Bool {
        #if DEBUG
        if preview != nil { return true }
        #endif
        return state != nil
    }

    #if DEBUG
    /// Screenshots only (`LGK_MAC_SYNC_PREVIEW`): fixed page contents instead of the live sync state.
    struct Preview {
        var wifiOn = true
        var wifiText = ""
        var peers: [Device] = []
        var members: [Device] = []
        var folderText = ""
        var lastSync = ""
        var messages: [SyncWording.IssueView] = []
        var stage: HostPairingModel.Stage = .idle
        var qrText: String?
        var offerCode: String?
        var endpoint = ""
        var countdown = ""
        var request: HostPairingModel.Request?
        var secondsLeft: Int?
    }
    var preview: Preview?
    #endif

    // MARK: pairing (the QR sheet)

    var pairingStage: HostPairingModel.Stage {
        #if DEBUG
        if let preview { return preview.stage }
        #endif
        return host?.pairing.stage ?? .idle
    }
    var qrText: String? {
        #if DEBUG
        if let preview { return preview.qrText }
        #endif
        return host?.pairing.qrText
    }
    var offerCode: String? {
        #if DEBUG
        if let preview { return preview.offerCode }
        #endif
        return host?.pairing.offerCode
    }
    var offerEndpoint: String {
        #if DEBUG
        if let preview { return preview.endpoint }
        #endif
        return host?.pairing.endpoint.map(SyncWording.hostPort) ?? ""
    }
    var countdown: String {
        #if DEBUG
        if let preview { return preview.countdown }
        #endif
        return host?.pairing.countdown ?? ""
    }
    var request: HostPairingModel.Request? {
        #if DEBUG
        if let preview { return preview.request }
        #endif
        return host?.pairing.request
    }
    var secondsLeft: Int? {
        #if DEBUG
        if let preview { return preview.secondsLeft }
        #endif
        return host?.pairing.secondsLeft
    }
    var paired: HostPairingModel.Paired? { host?.pairing.paired }
    var pairingMessage: String? { host?.pairing.message }

    // MARK: state

    /// Re-reads the stored group (after a run, a pairing, an action).
    func reload() {
        guard let coordinator else { state = nil; names = [:]; return }
        coordinator.refreshMembership()
        state = (try? coordinator.store.load())?.sync
        names = DeviceRemoval.memberNames(state, nicknames: settings.deviceNicknames)
        if addressText.isEmpty, let saved = settings.wifiSyncEndpoint { addressText = saved }
    }

    /// "This device: <name> · Device 54cf9842": this Mac's own label, shown while a sync group exists.
    var ownDeviceLabel: String? {
        guard let id = state?.deviceID, !id.isEmpty else { return nil }
        return SyncWording.thisDevice(name: coordinator?.membership.names[id], id: id)
    }

    nonisolated static func memberNames(_ state: SyncGroupState?) -> [String: String] { DeviceRemoval.memberNames(state) }

    private func name(_ id: String, fallback: String? = nil) -> String {
        if let n = names[id] { return n }
        return SyncWording.labeled(DeviceNicknames.displayName(id: id, sent: fallback, nicknames: settings.deviceNicknames), id)
    }

    /// The Wi-Fi card's paired devices (removed ones are not shown; they stay listed so they cannot come back).
    var peers: [Device] {
        #if DEBUG
        if let preview { return preview.peers }
        #endif
        return (state?.lanPeers ?? []).filter { !$0.revoked }.map { p in
            Device(id: p.deviceID, name: name(p.deviceID, fallback: p.name),
                   detail: detail(p.endpoint.map { String(localized: "At \(SyncWording.hostPort($0))") } ?? String(localized: "Connects to this Mac"), p.deviceID))
        }
    }

    /// The Cloud folder card's devices (keyring members), unconfirmed ones marked.
    var members: [Device] {
        #if DEBUG
        if let preview { return preview.members }
        #endif
        guard let state, state.hasFolder else { return [] }
        let unacked = Set(state.unackedMembers)
        return state.members.map { id in
            let me = id == state.deviceID
            return Device(id: id, name: name(id), detail: me ? String(localized: "This Mac") : (unacked.contains(id) ? Self.unackedDetail : detail("", id)),
                          isSelf: me, unconfirmed: !me && unacked.contains(id))
        }
    }

    /// Members added by another device that the person has not confirmed yet (`state.unackedMembers`).
    var unconfirmed: [Device] { members.filter(\.unconfirmed) }

    var wifiText: String {
        #if DEBUG
        if let preview { return preview.wifiText }
        #endif
        guard available else { return unavailableText }
        guard wifiOn else { return Self.wifiOffText }
        guard let host, host.isListening, let endpoint = host.endpoint else {
            if let error = host?.listenError { return error }
            // Free and outside the listen window: on, but not listening until pairing or Sync now.
            if let scheduler, scheduler.licenceOnly, !scheduler.mayListen { return Self.licenceOnlyIdleText }
            return Self.startingText
        }
        let where_ = host.addressChanged ? Self.followedText(SyncWording.hostPort(endpoint))
            : Self.listensText(SyncWording.hostPort(endpoint))
        if state == nil { return String(localized: "Ready. \(where_) Show a QR code to pair your first device.") }
        return peers.isEmpty ? String(localized: "On. \(where_) \(Self.noPeersText)") : String(localized: "On. \(where_)")
    }

    var folderText: String {
        #if DEBUG
        if let preview { return preview.folderText }
        #endif
        guard available else { return unavailableText }
        guard let state else { return Self.folderOffText }
        return state.hasFolder ? String(localized: "On.") : Self.lanOnlyFolderText
    }

    var lastSyncText: String {
        #if DEBUG
        if let preview { return preview.lastSync }
        #endif
        guard let at = coordinator?.lastSyncedAt else { return state == nil ? "" : String(localized: "Not synced yet") }
        return Self.syncedText(at)
    }

    /// When another device last synced with this Mac (Wi-Fi or its cloud folder heartbeat), even with no changes.
    private var peerTimes: [String: Int64] {
        guard let state else { return [:] }
        return PeerSeenAt.merged(groupID: state.groupID, saved: state.peerSyncedAt)
    }

    /// The detail line of another device: ase, then its last sync time when one is known.
    private func detail(_ base: String, _ id: String) -> String {
        guard let at = peerTimes[id] else { return base }
        return base.isEmpty ? Self.syncedText(at) : "\(base) · \(Self.syncedText(at))"
    }

    static func syncedText(_ at: Int64) -> String {
        let age = max(0, Int64(Date().timeIntervalSince1970) - at)
        if age < 60 { return String(localized: "Last synced just now") }
        if age < 3600 { return String(localized: "Last synced \(age / 60) min ago") }
        if age < 86400 { return String(localized: "Last synced \(age / 3600) h ago") }
        return String(localized: "Last synced \(age / 86400) d ago")
    }

    /// Messages: the coordinator's issues and the host's, deduplicated and sorted (`SyncWording.views`), with
    /// the Windows Reset hint on the ones Reset can fix.
    var messages: [SyncWording.IssueView] {
        #if DEBUG
        if let preview { return preview.messages }
        #endif
        return Self.messages(host: scheduler?.hostIssues ?? [], coordinator: coordinator?.issues ?? [], names: names,
                      ownID: state?.deviceID, folder: state?.hasFolder ?? false)
    }

    nonisolated static func messages(host: [SyncIssue], coordinator: [SyncWording.IssueView], names: [String: String] = [:],
                                     ownID: String? = nil, folder: Bool = false) -> [SyncWording.IssueView] {
        var seen = Set<String>()
        let all = coordinator + SyncWording.views(host, names: names, ownID: ownID, folder: folder)
        let unique = all.filter { seen.insert($0.text).inserted }
        let ranked = unique.enumerated().sorted { ($0.element.severity, $0.offset) < ($1.element.severity, $1.offset) }
        return ranked.map(\.element).map { v in
            v.resetOffered
                ? SyncWording.IssueView(kind: v.kind, severity: v.severity, text: v.text + resetHint, resetOffered: true)
                : v
        }
    }

    // MARK: Pro

    var hostingAllowed: Bool { pro.isPro }
    /// Free: the Wi-Fi host only takes in a licence from a paired device with Pro.
    var licenceOnly: Bool { !pro.isPro }
    static let licenceOnlyText = String(localized: "Free plan: paired devices can give this Mac their Pro licence. Items sync with Pro.")
    /// Wi-Fi sync on while free, outside the listen window (Windows licence-only mode).
    static let licenceOnlyIdleText = String(localized: "On. On the free plan this Mac listens only while a pairing code is shown and for 2 minutes after Sync now.")

    /// False (and the upgrade sheet) on the free plan.
    private func requirePro() -> Bool {
        if pro.isPro { return true }
        onNeedsPro(.sync)
        return false
    }

    // MARK: Wi-Fi

    /// Turn on Wi-Fi sync (licence-only while free) or off.
    func setWiFi(_ on: Bool) {
        error = nil; info = nil
        if on, !addressText.isEmpty, !applyAddress() { return }
        scheduler?.setWiFi(on)
    }

    /// Saves the typed address and port (and listens there when Wi-Fi sync is on).
    @discardableResult
    func applyAddress() -> Bool {
        switch LanAddressPicker.validate(addressText) {
        case .failure(let e): addressError = e.message; return false
        case .success(let endpoint):
            addressError = nil
            addressText = LanAddressPicker.text(endpoint)
            if settings.wifiSyncEndpoint != addressText || !(host?.isListening ?? false) {
                if settings.wifiSyncOn { scheduler?.setEndpoint(endpoint) } else { settings.wifiSyncEndpoint = addressText }
            }
            return true
        }
    }

    /// This Mac's private addresses (Wi-Fi and Ethernet first), offered as choices.
    var addressChoices: [String] {
        let port = host?.endpoint?.port ?? scheduler?.savedEndpoint?.port ?? LanAddressPicker.defaultPort
        return LanAddressPicker.currentCandidates().compactMap { a in
            (try? LanEndpoint(validating: a.address, port: port)).map(LanAddressPicker.text)
        }
    }

    /// "Show QR code…": a new pairing code (licence-only while free); the sheet shows it. A free Mac that is not
    /// listening (outside the listen window) starts the listener first; `pendingShow` is that start (tests await it).
    func showQR() {
        error = nil; info = nil
        guard let host else { error = HostPairingModel.notListeningText; return }
        if !host.isListening, settings.wifiSyncOn, let scheduler, scheduler.licenceOnly {
            pendingShow?.cancel()
            pendingShow = Task { [weak self] in
                _ = await scheduler.listenForPairing()
                guard let self, !Task.isCancelled else { return }
                self.pendingShow = nil
                self.presentQR(host)
            }
            return
        }
        presentQR(host)
    }

    /// The listener start a free Mac's Show QR code waits for (nil when none is going).
    @ObservationIgnored private(set) var pendingShow: Task<Void, Never>?

    private func presentQR(_ host: LanHost) {
        switch host.showQR() {
        case .shown: showingQR = true
        case .notListening: error = HostPairingModel.notListeningText
        case .failed(let text): error = text
        }
        reload()
    }

    /// "Copy code text": the one-use pairing code. Windows copies it with the clipboard's secret flags
    /// (no history, no cloud clipboard), so it is concealed here too and cleared like any copied secret.
    func copyCodeText() {
        guard let text = host?.pairing.copyCodeText() else { return }
        clipboard.copy(text, concealed: true)
    }

    func closeQR() {
        host?.pairing.close()
        showingQR = false
        reload()
    }

    func decide(_ accept: Bool) {
        guard let pairing = host?.pairing, let id = pairing.request?.deviceID else { return }
        pairing.decide(accept, deviceID: id)
    }

    func undoPairing() {
        host?.pairing.undo()
        showingQR = false
        reload()
    }

    func keepPairing() {
        host?.pairing.keep()
        host?.pairing.close()
        showingQR = false
        reload()
    }

    /// "Rename…" on another device's row: a local nickname (`AppSettings.deviceNicknames`), never synced or sent.
    func requestRename(_ device: Device) {
        guard !device.isSelf else { return }
        renameError = nil
        renameText = settings.deviceNicknames[device.id] ?? ""
        renaming = device
    }

    /// Save: stores the trimmed nickname (blank clears it); false and `renameError` when it breaks the name rules.
    @discardableResult
    func saveRename() -> Bool {
        guard let device = renaming else { return false }
        guard settings.setDeviceNickname(renameText, for: device.id) else {
            renameError = SyncWording.renameDeviceInvalid
            return false
        }
        renaming = nil; renameText = ""; renameError = nil
        reload()
        return true
    }

    /// "Use the device's own name": drops the nickname.
    func clearRename() {
        renameText = ""
        saveRename()
    }

    func cancelRename() { renaming = nil; renameText = ""; renameError = nil }

    /// "Remove…" on a Wi-Fi paired device: "Do you still have it?" first, then `removeWifiOnlyText` (no password
    /// whatever the answer). Free: no Pro check.
    func requestRemovePeer(_ device: Device) {
        error = nil; info = nil
        question = Question(ids: [device.id], name: device.name, peer: true)
    }

    /// The answer to "Do you still have it?" (`stillHave` false: "No, it's lost or stolen"). Members: the plain or
    /// lost removal sheet; a Wi-Fi device: its Remove confirmation. Shown once the question has closed (macOS drops a
    /// sheet presented while another dismisses), so the view calls this after closing the question.
    func answer(_ asked: Question, stillHave: Bool) {
        question = nil
        if asked.peer && !stillHave && state?.hasFolder == true {
            // Lost or stolen with a cloud folder: the key changes, as for a lost folder device (desktop
            // `remove_device`), with the new password asked twice and the folder checklist after.
            removal = plan(asked.ids, lost: true, names: [asked.ids[0]: asked.name])
        } else if asked.peer {
            confirmation = .removePeer(id: asked.ids[0], name: asked.name, lost: !stillHave)
        } else {
            removal = plan(asked.ids, lost: !stillHave)
        }
    }

    // MARK: join with a code (free)

    var verificationCode: String? { coordinator?.verificationCode.map(SyncWording.verificationCodeText) }
    var joining: Bool { coordinator?.phase == .joining }

    /// Joins the group behind pasted `lgk-pair:` text. Free: joining someone else's group needs no Pro.
    func join() async {
        error = nil; info = nil
        let text = joinText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { error = Self.joinEmptyText; return }
        guard let coordinator else { error = unavailableText; return }
        if await coordinator.joinByQR(text) { joinText = "" }
        reload()
    }

    func cancelJoin() { coordinator?.cancelJoin() }

    /// The paired host was not found at its pinned address or by discovery (Find again is offered).
    var hostNotFound: Bool { coordinator?.hostNotFound ?? false }

    /// Find again: pasted `lgk-pair:` text from the already-paired host moves its address only (keys must match).
    func findAgain() async {
        error = nil; info = nil
        let text = joinText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { error = Self.joinEmptyText; return }
        guard let coordinator else { error = unavailableText; return }
        if await coordinator.findAgain(text) { joinText = "" }
        error = coordinator.actionError; info = coordinator.actionInfo
        reload()
    }

    // MARK: sync now, leave, reset

    func syncNow() { scheduler?.syncNow() }

    var canLeave: Bool { joined }

    func requestLeave() { error = nil; info = nil; confirmation = .leave(step: 1) }
    func requestReset() { error = nil; info = nil; confirmation = .reset(step: 1) }
    func cancelConfirmation() { confirmation = nil }

    /// The text of the confirmation shown now (Windows `leave_text`, `RESET_TEXT_1/2`).
    var confirmationText: String {
        switch confirmation {
        case .leave?: SyncWording.onPhone(state?.hasFolder == true ? SyncWording.leaveText : SyncWording.leaveWifiText)
        case .reset(step: 1)?: SyncWording.onPhone(SyncWording.resetText1)
        case .reset?: SyncWording.onPhone(SyncWording.resetText2)
        case .removePeer(_, let name, _)?: DeviceRemoval.removeWifiOnlyText(name)
        case nil: ""
        }
    }

    /// The alert's title: "Stop syncing this Mac?" for Leave, else the button's verb with a question mark.
    var confirmationTitle: String {
        if case .leave? = confirmation { return SyncWording.leaveTitle }
        if case .removePeer(_, let name, _)? = confirmation { return DeviceRemoval.removeKeepPasswordTitle(name) }
        return confirmationButton + "?"
    }

    var confirmationButton: String {
        switch confirmation {
        case .leave?: SyncWording.leaveAction
        case .reset?: String(localized: "Reset sync")
        case .removePeer?: String(localized: "Remove")
        case nil: ""
        }
    }

    /// The person agreed to the confirmation shown: Leave acts at once (owner-approved 2026-11-18: one
    /// confirmation); the first step of Reset asks again, the second acts.
    func confirm() async { await confirm(confirmation) }

    /// Takes the step captured when the button was pressed: closing the alert clears `confirmation` before this runs.
    func confirm(_ shown: Confirmation?) async {
        guard let step = shown else { return }
        switch step {
        case .reset(step: 1): confirmation = .reset(step: 2)
        case .leave:
            confirmation = nil
            host?.pairing.close()
            await coordinator?.leave()
            finishAction()
        case .reset:
            confirmation = nil
            host?.pairing.close()
            await coordinator?.reset()
            finishAction()
        case .removePeer(let id, let name, let lost):
            confirmation = nil
            if removePeer(id, name: name, lost: lost), lost {
                checklistFolder = false
                // After the alert has gone (like the iPhone's 0.6 s): a sheet in the same tick can be dropped.
                Task { @MainActor [weak self] in
                    try? await Task.sleep(nanoseconds: 600_000_000)
                    self?.showChecklist = true
                }
            }
        }
    }

    private func finishAction() {
        info = coordinator?.actionInfo
        error = coordinator?.actionError
        reload()
    }

    /// A plain removal of a Wi-Fi paired device (spec 2026-11-26): a signed removal record that reaches the other
    /// devices and the entry revoked, no key change and no key-known flag (`LanHost.dropPeer`).
    @discardableResult
    private func removePeer(_ id: String, name: String, lost: Bool) -> Bool {
        defer { reload() }
        guard let host else { return false }
        do {
            guard try host.dropPeer(id, keyKnown: lost) else { return false }
            settings.dropDeviceNicknames([id])
            info = DeviceRemoval.removedEverywhere(name)
            return true
        } catch let e as LanSyncError where e.reason == "not-member" {
            return false   // not paired here (any more): nothing to remove
        } catch let e as LanSyncError where e.reason == "removal-records-full" {
            self.error = SyncWording.errorText(reason: e.reason)   // review M1: as many removals as sync keeps
            return false
        } catch {
            self.error = SyncWording.stepFailedCopy
            return false
        }
    }

    // MARK: cloud folder actions

    /// Create (Pro), join (free), add a folder to a Wi-Fi group (Pro), use the group's folder (free) or
    /// choose the folder again (free, no password): picks the folder, then asks for the sync password.
    /// A Mac-created group keeps syncing if Pro lapses later: only these actions check it.
    func pickFolder(_ kind: FolderForm.Kind?) async {
        error = nil; info = nil
        guard let coordinator else { error = unavailableText; return }
        if kind == .create || kind == .add { guard requirePro() else { return } }
        guard let url = folderPicker() else { return }
        let bookmark: [UInt8]
        do { bookmark = try coordinator.deps.folders.bookmark(for: url) }
        catch { self.error = SyncWording.errorText(reason: "folder-error"); return }
        guard let kind else {
            // Choose the folder again: the group is known, only the bookmark is stored.
            _ = await coordinator.repickFolder(bookmark: bookmark)
            finishAction()
            return
        }
        folderForm = FolderForm(kind: kind, bookmark: bookmark)
    }

    /// Windows `lan_removed_folder_text` (audit M9): the paired devices get the new key over Wi-Fi (removal v2).
    nonisolated static func lanRemovedFolderText(peers: [String]) -> String {
        var text = String(localized: "A Wi-Fi device was removed from this group, and it still knows the current sync key. So the cloud folder gets a NEW key instead, and the removed device cannot read it.")
        if !peers.isEmpty { text += "\n\n" + DeviceRemoval.qrPeersGetNewKey }
        return text + "\n\n" + String(localized: "Continue?")
    }
    static let newKeyTitle = String(localized: "New sync key")

    /// Set while the "New sync key" confirmation is shown (add a folder after a Wi-Fi device was removed).
    var freshKeyText: String?

    /// The sync password for the picked folder (`again` only for a new password). Adding a folder to a group
    /// with a removed Wi-Fi device first asks for a new key; the sheet calls again with `freshKeyConfirmed`.
    @discardableResult
    func submitFolder(password: String, again: String = "", freshKeyConfirmed: Bool = false) async -> Bool {
        guard let form = folderForm, let coordinator else { return false }
        error = nil; info = nil
        if form.isNew {
            guard password == again else { error = Self.mismatchText; return false }
            guard requirePro() else { return false }
        }
        let freshKey = form.kind == .add && (state.map(FolderSync.needsFreshKey) ?? false)
        if freshKey && !freshKeyConfirmed {
            freshKeyText = Self.lanRemovedFolderText(peers: peers.map(\.name))
            return false
        }
        freshKeyText = nil
        working = true
        defer { working = false }
        let ok = form.isNew
            ? await coordinator.createFolder(bookmark: form.bookmark, password: password, add: form.kind == .add,
                                             freshKey: freshKey)
            : await coordinator.joinFolder(bookmark: form.bookmark, password: password)
        if ok { folderForm = nil }
        finishAction()
        return ok
    }

    func cancelFolder() { folderForm = nil; freshKeyText = nil }

    // MARK: cloud folder members

    /// The group's folder for actions on its keyring (the stored bookmark; `SyncCoordinator.folderSync`).
    private func folderSync() throws -> FolderSync {
        guard let coordinator else { throw SyncActionError("not-joined") }
        return try SyncCoordinator.folderSync(coordinator.deps, store: coordinator.store)
    }

    /// "These are my devices": the members shown as unconfirmed stop being unconfirmed (only those ids, so one
    /// that arrived after the page was drawn stays unconfirmed).
    func confirmMembers() {
        error = nil; info = nil
        let ids = unconfirmed.map(\.id)
        guard !ids.isEmpty, let coordinator else { return }
        do {
            let n = try folderSync().acknowledgeMembers(store: coordinator.store, ids)
            info = Self.confirmedText(n)
        } catch {
            self.error = SyncCoordinator.text(for: error)
        }
        reload()
    }

    /// Who keeps the group key when `removing` is removed (Windows `rotation_plan`, audit M10; `DeviceRemoval`).
    nonisolated static func keepList(_ state: SyncGroupState, removing: Set<String>) -> [String] {
        DeviceRemoval.keepList(state, removing: removing)
    }

    /// Windows `rotation_plan` text ("this Mac" for "this PC").
    nonisolated static func keepText(_ state: SyncGroupState, removing: Set<String>, names: [String: String]) -> String {
        DeviceRemoval.keepText(state, removing: removing, names: names)
    }

    /// "Remove…" on a device of the Cloud folder card (Pro): "Do you still have it?" first.
    func requestRemoveMember(_ device: Device) {
        error = nil; info = nil
        guard !device.isSelf else { return }
        guard requirePro() else { return }
        question = Question(ids: [device.id], name: device.name, peer: false)
    }

    /// "Remove a device…" on the Cloud folder card (Pro): choose the devices first (there is no separate "I lost a
    /// device…" entry: the question after the choice covers it).
    func requestChoose() {
        error = nil; info = nil
        guard state != nil, requirePro() else { return }
        choosing = true
    }

    /// The devices chosen in the sheet: "Do you still have it?" comes next.
    func choose(_ ids: [String]) {
        choosing = false
        let shown = removable.filter { ids.contains($0.id) }.map(\.name)
        guard !shown.isEmpty else { return }
        question = Question(ids: ids, name: shown.joined(separator: ", "), peer: false)
    }

    /// The members this Mac may remove (every keyring member but itself).
    var removable: [Device] { members.filter { !$0.isSelf } }

    private func plan(_ ids: [String], lost: Bool, names extra: [String: String] = [:]) -> DeviceRemoval.Plan? {
        guard let state else { return nil }
        let qr = peers.filter { !ids.contains($0.id) }.map(\.name)
        return DeviceRemoval.plan(state, removing: ids, names: names.merging(extra) { member, _ in member }, qrPeers: qr,
                                  lost: lost)
    }

    /// Removes the chosen devices (`SyncCoordinator.removeMembers`). Plain: no password, a signed removal record
    /// each, the key stays. Lost: one rotation with the new password; the new key goes only to the confirmed members
    /// (`keep`), each removed device gets a signed removal notice, and the checklist follows.
    func removeMember(password: String = "", again: String = "") async -> Bool {
        guard let removal, let coordinator else { return false }
        if removal.needsPassword { guard password == again else { error = Self.mismatchText; return false } }
        guard requirePro() else { return false }
        error = nil; working = true
        defer { working = false }
        let ok = await coordinator.removeMembers(removal, password: password, again: again)
        if ok {
            info = coordinator.actionInfo
            if removal.lost { checklistFolder = true; checklistPending = true }   // shown by `removalSheetClosed`
            self.removal = nil
        } else {
            error = coordinator.actionError
        }
        reload()
        return ok
    }

    /// The password sheet closed (its `onDismiss`): the lost-device checklist follows, if a removal asked for it.
    func removalSheetClosed() {
        guard checklistPending else { return }
        checklistPending = false
        showChecklist = true
    }
}

#if DEBUG
/// `LGK_MAC_SYNC_PREVIEW=page|confirm`: fixed Sync page contents for screenshots (made-up devices and codes).
@MainActor
enum SyncPagePreview {
    static func make(_ kind: String) -> SyncPageModel.Preview {
        var p = SyncPageModel.Preview()
        p.wifiText = String(localized: "On. \(SyncPageModel.listensText("192.168.1.20:47821"))")
        p.peers = [SyncPageModel.Device(id: "p1", name: "iPhone", detail: String(localized: "Connects to this Mac")),
                   SyncPageModel.Device(id: "p2", name: "Windows PC",
                                        detail: String(localized: "At \("192.168.1.31:47821")"))]
        p.folderText = SyncPageModel.lanOnlyFolderText
        p.lastSync = String(localized: "Last synced \(2) min ago")
        p.messages = SyncPageModel.messages(host: [SyncIssue("unreachable", "192.168.1.31:47821")], coordinator: [])
        p.endpoint = "192.168.1.20:47821"
        p.offerCode = "4821 7730"
        p.qrText = "lgk-pair:preview-only-not-a-real-offer-0000000000000000000000000000000000000000"
        p.countdown = HostPairingModel.countdownText(104)
        if kind == "confirm" {
            p.stage = .confirm
            let code = HostPairingModel.formatCode("482913")
            p.request = HostPairingModel.Request(deviceID: "p3", name: "Anna's iPhone", code: code,
                                                 fingerprint: HostPairingModel.fingerprintText("3fa29c0be4d17a65"),
                                                 message: HostPairingModel.confirmText(name: "Anna's iPhone", code: code))
            p.secondsLeft = 52
        }
        return p
    }
}
#endif
