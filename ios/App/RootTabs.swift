import SwiftUI
import AppShared

enum RootTab: Hashable { case vault, sync, security, settings }

/// Vault › Collections, pushed on the Vault tab's stack from the Collections menu (sub-plan 07).
struct CollectionsRoute: Hashable {}

/// A tap on a codes widget (`CodesTimeline.openURL`): the Vault tab at its top, where the Codes row is. Kept
/// while the vault is locked and consumed once it is unlocked.
@MainActor @Observable
final class CodesLinkRoute {
    static let shared = CodesLinkRoute()
    var pending = false
}

/// A 2FA setup link opened from outside the app (`otpauth://` or `otpauth-migration://`: Camera, Safari, Settings >
/// Passwords & Codes > Set Up Codes In). Kept in memory only while the vault is locked, never logged, and consumed
/// once by the unlocked Vault screen, which hands it to the "Scan QR code" flow.
@MainActor @Observable
final class TwoFactorLinkRoute {
    static let shared = TwoFactorLinkRoute()
    private(set) var pending: String?
    /// A delivered link not handed to the vault screens yet: held until the vault is unlocked and the return-to-
    /// foreground lock check has run (`release`), so an auto-lock right after the app comes back never drops it.
    @ObservationIgnored private var held: String?

    /// The two link schemes the app registers (`CFBundleURLTypes`).
    nonisolated static func isTwoFactorLink(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased() else { return false }
        return scheme == "otpauth" || scheme == "otpauth-migration"
    }

    func deliver(_ url: URL) { held = url.absoluteString }

    /// Hands a held link to the vault screens (call once the vault is unlocked and settled).
    func release() {
        guard let link = held else { return }
        held = nil
        // A link held across a lock may have been meant for the real vault: a duress (second vault) session never
        // receives it (its issuer and account would show in the scan flow). The person opens the link again.
        guard !DuressSession.shared.isOpen else { return }
        pending = link
    }

    /// The vault locked or was erased: a link not yet handed over stays held; one handed over and not taken is dropped.
    func vaultLocked() { pending = nil }

    /// The waiting link, once.
    func take() -> String? {
        defer { pending = nil }
        return pending
    }

    /// The scan flow for `link`: a model already past the scan step (an error, the logins to add it to, or an export's
    /// checklist), and the new login's editor when no login matches. Nil on the free plan (2FA keys are Pro).
    static func scanFlow(_ link: String, store: any ItemStore, pro: ProModel) -> (TwoFactorScanModel, EditorModel?)? {
        guard pro.isPro else { return nil }
        let model = TwoFactorScanModel(store: store, pro: pro)
        model.scanned([link])
        if case .newLogin = model.step, let editor = model.newLoginEditor() {
            model.reset()
            return (model, editor)
        }
        return (model, nil)
    }
}

/// Vault, Sync, Security and Settings (UX plan workstream 1). Search is a button on the Vault tab.
/// iOS 26+: the system `TabView` (Liquid Glass). iOS 17–25: the same four tabs drawn as a centred floating
/// capsule with `.lgkGlass`.
struct RootTabs: View {
    @State var model: VaultListModel
    let store: any ItemStore
    let pro: ProModel
    let sync: SyncCoordinator
    let lock: AppLockModel
    /// Wi-Fi host mode for this unlock (the Sync screen's Wi-Fi card); nil when this vault does not sync.
    var wifiHost: PhoneWiFiHost? = nil
    /// Nothing of the unlocked root's own is asking (the Safari save sheet, a Credential Exchange import, an editor):
    /// the App Store rating prompt may show once the setup pages and "What's new" are closed too.
    var reviewReady = true
    @State private var tab: RootTab = .vault
    /// The Vault tab's search screen is pushed (the toolbar button, or `-LGKScreen search`).
    @State private var searching = false
    /// The Vault tab's stack. Search is a value route like items: a presentation-driven search destination
    /// under value-pushed items popped the item straight away (iOS 27 simulator).
    @State private var vaultPath = NavigationPath()
    /// The path depth the search sits at, while it is pushed.
    @State private var searchDepth: Int?
    /// Settings opens on Import & Export (the empty vault's import card).
    @State private var settingsOpensImport = false
    /// Settings opens on Lock & security (the setup step "Your master password").
    @State private var settingsOpensLockSecurity = false
    /// This iPhone's never-synced data (Recently deleted, reminders), open while unlocked.
    @State private var local: PhoneLocalData?
    @State private var trash: PhoneTrash?
    @State private var reminders: PhoneReminders?
    /// Setup on this iPhone (workstream 4): the pages on first run, the vault card, Settings › Show setup again.
    @State private var onboarding = Onboarding()
    @State private var autoFillStatus = AutoFillStatusModel.live()
    /// Recently deleted from the search's `>` actions (workstream 5).
    @State private var showTrash = false
    /// The AutoFill setup screen (steps, deep link, check mark once on).
    @State private var showAutoFillSetup = false
    /// "What's new" after an update (once per version, after the setup pages).
    @State private var showWhatsNew = false
    /// iPad at regular width (UX refresh section 8): the split view instead of the tabs. iPhone in landscape
    /// stays on the tabs.
    @Environment(\.horizontalSizeClass) private var sizeClass
    /// The iPad sidebar's vault row (All items, Favorites, Codes, a type or a collection).
    @State private var ipadSection: SidebarEntry = .all

    var body: some View {
        root.copyToastHost()
            .undoToastHost()
            .environment(\.phoneTrash, trash)
            .environment(\.phoneReminders, reminders)
            .onChange(of: model.items) { _, items in reminders?.items = items }
            .onAppear(perform: openLocalData)
            .task { await detectSetup() }
            .sheet(isPresented: Binding(get: { showTrash && trash != nil }, set: { if !$0 { showTrash = false } })) {
                if let trash {
                    NavigationStack {
                        TrashView(trash: trash, pro: pro, onRestored: trash.onRestored)
                            .toolbar { ToolbarItem(placement: .topBarTrailing) { Button("Done") { showTrash = false } } }
                    }
                }
            }
            .fullScreenCover(isPresented: Binding(get: { onboarding.pagesOpen && showsSetupPages },
                                                  set: { if !$0 { onboarding.closePages() } })) {
                // UX 2026-11: an empty vault is asked first whether the PC already has one (the Sync tab's pairing).
                OnboardingPages(onboarding: onboarding,
                                startChoice: (try? store.load()).map { ItemLimit.liveCount($0) == 0 } ?? false,
                                onConnectPC: { tab = .sync }, onAction: runSetupStep)
            }
            .sheet(isPresented: $showAutoFillSetup, onDismiss: { Task { await detectSetup() } }) {
                NavigationStack { AutoFillSetupView(status: autoFillStatus) { showAutoFillSetup = false } }
            }
            .sheet(isPresented: $showWhatsNew, onDismiss: { AppSettings.shared.whatsNewSeen = WhatsNew.version }) {
                WhatsNewSheet { showWhatsNew = false }
            }
            .task(id: onboarding.pagesOpen) { checkWhatsNew() }
            .modifier(ReviewPromptPresenter(ready: reviewReady && !(onboarding.pagesOpen && showsSetupPages) && !showWhatsNew
                                            && !showAutoFillSetup))
            .onChange(of: CodesLinkRoute.shared.pending, initial: true) { _, pending in
                guard pending else { return }
                CodesLinkRoute.shared.pending = false
                searching = false
                vaultPath = NavigationPath()
                tab = .vault
                ipadSection = .codes
            }
            // A 2FA setup link: the Vault tab, whose screen opens the scan flow (VaultListView / IPadRoot).
            .onChange(of: TwoFactorLinkRoute.shared.pending, initial: true) { _, link in
                guard link != nil else { return }
                searching = false
                tab = .vault
            }
            .onDisappear { UndoToast.shared.dismiss(); HistoryRecorder.shared.detach(); TwoFactorLock.shared.vaultLocked(); GeneratedHistoryBox.shared.detach(); TravelModeBox.shared.current = .off; LockedItemsBox.shared.ids = []; AccessGate.shared.reset(); HygieneActions.clearUndo() }
            // Pro arrived while the vault is open: the waiting list is deleted and every surface follows (L3).
            .onChange(of: pro.isPro) { proChangedForWaitingItems() }
            #if DEBUG
            .onAppear {
                switch ScreenshotScreen.requested {
                case .search: searching = true
                case .sync: tab = .sync
                case .settings: tab = .settings
                case .security: tab = .security
                case .import: settingsOpensImport = true; tab = .settings
                default: break
                }
            }
            #endif
    }

    private var usesSplitView: Bool {
        sizeClass == .regular && UIDevice.current.userInterfaceIdiom == .pad
    }

    @ViewBuilder private var root: some View {
        if usesSplitView {
            IPadRoot(model: model, store: store, pro: pro, sync: sync, lock: lock, tab: $tab, section: $ipadSection,
                     screen: { screenTab in
                         switch screenTab {
                         case .sync: AnyView(syncScreen)
                         case .security: AnyView(security)
                         case .settings, .vault: AnyView(settingsScreen)
                         }
                     },
                     collectionsScreen: {
                         AnyView(CollectionsView(model: CollectionsModel(store: store, local: local), sync: sync, pro: pro,
                                                 onChange: { model.reload(); sync.noteLocalEdit() }))
                     },
                     openImport: { settingsOpensImport = true; tab = .settings })
        } else {
            tabs
        }
    }

    @ViewBuilder private var tabs: some View {
        if #available(iOS 26, *) {
            TabView(selection: $tab) {
                Tab("Vault", systemImage: "lock", value: RootTab.vault) { vault }
                Tab("Sync", systemImage: "arrow.triangle.2.circlepath", value: RootTab.sync) { syncScreen }
                Tab("Security", systemImage: "checkmark.shield", value: RootTab.security) { security }
                Tab("Settings", systemImage: "gearshape", value: RootTab.settings) { settingsScreen }
            }
        } else {
            TabView(selection: $tab) {
                vault.tag(RootTab.vault).toolbar(.hidden, for: .tabBar)
                syncScreen.tag(RootTab.sync).toolbar(.hidden, for: .tabBar)
                security.tag(RootTab.security).toolbar(.hidden, for: .tabBar)
                settingsScreen.tag(RootTab.settings).toolbar(.hidden, for: .tabBar)
            }
            .safeAreaInset(edge: .bottom) { FloatingTabBar(selection: $tab) }
        }
    }

    private var vault: some View {
        NavigationStack(path: $vaultPath) {
            VaultListView(model: model, store: store, pro: pro, sync: sync, lock: lock, onActivity: lock.noteActivity,
                          searching: $searching,
                          openImport: { settingsOpensImport = true; tab = .settings },
                          openSync: { tab = .sync },
                          onboarding: onboarding,
                          onNavigate: navigate,
                          openCollections: { vaultPath.append(CollectionsRoute()) })
            .navigationDestination(for: CollectionsRoute.self) { _ in
                CollectionsView(model: CollectionsModel(store: store, local: local), sync: sync, pro: pro,
                                onChange: { model.reload(); sync.noteLocalEdit() })
            }
        }
        .onChange(of: searching, initial: true) { _, open in
            if open, searchDepth == nil {
                searchDepth = vaultPath.count + 1
                vaultPath.append(VaultSearchRoute())
            } else if !open, let depth = searchDepth {
                searchDepth = nil
                vaultPath.removeLast(max(0, vaultPath.count - depth + 1))
            }
        }
        .onChange(of: vaultPath.count) { _, count in
            // Back (or a swipe) from the search: it is closed.
            if let depth = searchDepth, count < depth { searchDepth = nil; searching = false }
        }
    }

    private var security: some View {
        NavigationStack {
            // Sub-plan 08: a duress session never reads or writes the real vault's dismissals.
            SecurityCheckView(model: SecurityCheckModel(store: store, persistsDismissals: !lock.secondSession), store: store, pro: pro,
                              onChange: { model.reload(); sync.noteLocalEdit() })
        }
    }

    private var settingsScreen: some View {
        SettingsView(pro: pro, lock: lock, sync: sync, openSync: { tab = .sync }, openImport: settingsOpensImport,
                     inTab: true, onImportOpened: { settingsOpensImport = false },
                     showSetup: { tab = .vault; onboarding.showAgain() },
                     openLockSecurity: settingsOpensLockSecurity,
                     onLockSecurityOpened: { settingsOpensLockSecurity = false })
            .onChange(of: tab) { _, new in if new == .vault { model.reload(); pro.update(from: model.snapshot) } }
    }

    /// Opens the local data once per unlock (this view goes when the vault locks) and purges expired trash.
    private func openLocalData() {
        guard local == nil, let opened = PhoneLocalData.open(for: store) else { return }
        // Collections kept in the local data move into the store once, on the first unlock that finds any
        // (sub-plan 07); a later unlock finds the cleared copy and moves nothing.
        if var data = opened.localData {
            CollectionsModel.migrate(store: store, local: &data, saveLocal: { try opened.commitLocalData($0) })
        }
        local = opened
        settleLockedItems(opened)
        opened.onLockedItemsChange = { waitingListChanged() }
        HistoryRecorder.shared.attach(opened, isPro: { [pro] in pro.isPro })
        // 2FA lock (spec 2026-12-02): a turn on / off / password change / forget rewrites this unlock's Recently
        // deleted and item history the same way as the store, so no plain secret stays behind locally.
        TwoFactorLock.shared.reloadSettings()
        // The 2FA password must differ from the app password: checked against the password file without counting a
        // wrong unlock try, only when no key file or YubiKey is set (otherwise this app cannot tell; then nil).
        TwoFactorLock.shared.sameAsUnlockPassword = lock.secondSession ? nil : TwoFactorLock.appPasswordCheck(AppPasswordStore.shared())
        // The open store names a shared collection in the unlock prompt of its share lock (contract 8).
        TwoFactorLock.shared.store = store
        TwoFactorLock.shared.rewriteLocal = { [weak opened] scope, body in
            guard let opened, let data = opened.localData else { return nil }
            let next = try data.mappingTOTP(scope: scope, body)
            guard next != data else { return nil }
            return TwoFactorLock.LocalWrite(write: { [weak opened] in try opened?.commitLocalData(next) },
                                            undo: { [weak opened] in try opened?.commitLocalData(data) })
        }
        // Recently generated passwords (contract 2026-12-01): this vault's list (a duress session has its own).
        GeneratedHistoryBox.shared.attach(GeneratedHistoryBox.Host(
            load: { [weak opened] in opened?.localData },
            commit: { [weak opened] data in
                guard let opened else { throw LocalDataError.invalid("locked") }
                try opened.commitLocalData(data)
            },
            savedPasswords: { [store] in
                guard let snapshot = try? store.load() else { return [] }
                return GeneratedHistory.savedPasswords(in: snapshot)
            }))
        // Travel mode (feature pack §2): hidden items leave the list and search on this device only.
        model.hidden = { [weak opened] snap in opened?.localData?.travel.hiddenIDs(in: snap) ?? [] }
        TravelSettingsRoute.shared.onChange = { [weak opened] in travelChanged(opened?.localData?.travel ?? .off) }
        travelChanged(opened.localData?.travel ?? .off)
        // Shared collections (sub-plan 07): a share's deletes and a removal go to this Recently deleted; share runs
        // start once it is open.
        sync.shareTrash = opened
        let bin = PhoneTrash(local: opened, store: store, isPro: { [pro] in pro.isPro })
        bin.onRestored = { [model, sync, pro] in model.reload(); pro.update(from: model.snapshot); sync.noteLocalEdit() }
        bin.purgeExpired()
        trash = bin
        // Sub-plan 08: a duress session plans no system notification (the real vault's stay withdrawn while held).
        let planner = PhoneReminders(local: opened, centre: lock.secondSession ? nil : PhoneNotificationCentre())
        planner.items = model.items
        reminders = planner
    }

    /// Items waiting for Pro (contract 2026-12-01): on Pro the list is deleted (L3: once, never rebuilt, so a refund
    /// or an expired licence locks nothing again); on the free plan ids that are neither live nor in Recently deleted
    /// are pruned (I2). The box follows `commitLocalData`. The rule itself is `WaitingListSettle` (shared, tested).
    private func settleLockedItems(_ opened: PhoneLocalData) {
        WaitingListSettle.settle(isPro: pro.isPro, load: { opened.localData }, snapshot: { try? store.load() },
                                 commit: { data in try opened.commitLocalData(data) })
    }

    /// Pro gained (or lost) while the vault is open: the gates follow at once through the box; on Pro the list is
    /// deleted and the list, widgets, watch, Safari index and AutoFill identities are refreshed (L3).
    private func proChangedForWaitingItems() {
        LockedItemsBox.shared.isPro = pro.isPro
        if pro.isPro, let local {
            settleLockedItems(local)
            travelChanged()
        } else {
            // Watch eligibility can change while this vault stays open. A downgrade revokes without needing a store
            // read; if the plan was upgraded before local data opened, the current set is loaded and published.
            WatchCodes.shared.planChanged(isPro: pro.isPro, store: store)
        }
    }

    /// The waiting list was saved without a store commit ("Use this item" on an item with no two-factor key): the
    /// Safari index, the widgets and the watch follow through the store's own after-commit path, then the AutoFill
    /// identities.
    private func waitingListChanged() {
        if let snap = try? store.load() { LocalStore.underlying(store)?.republish(snap) }
        sync.identitySettingsChanged()
    }

    /// Travel mode changed (or the local data opened): the widgets, the watch and the AutoFill identities follow.
    private func travelChanged(_ travel: TravelMode? = nil) {
        TravelModeBox.shared.current = travel ?? local?.localData?.travel ?? .off
        model.reload()
        if let snap = try? store.load() {
            WatchCodes.shared.refresh(snapshot: snap, from: store, isPro: pro.isPro)
            // The Safari index follows at once (scan 2026-11-19), not only at the next commit or unlock.
            LocalStore.underlying(store)?.safariIndex?.publish(snap)
        }
        sync.identitySettingsChanged()
    }

    private var syncScreen: some View {
        // "Review them" (audit 2026-11-18 #9) opens the iPhone's vault search on the conflict copies; the iPad's
        // split view keeps its own search field, so it shows the explanation only.
        SyncScreen(coordinator: sync, showsDone: false, pro: pro, wifiHost: wifiHost,
                   openConflicts: usesSplitView ? nil : {
                       model.query = SyncWording.conflictSearch
                       tab = .vault
                       searching = true
                   })
    }

    /// Screenshot runs (`-LGKScreen`) never show the setup pages.
    private var showsSetupPages: Bool {
        #if DEBUG
        return ScreenshotScreen.requested == nil
        #else
        return true
        #endif
    }

    private func checkWhatsNew() {
        let settings = AppSettings.shared
        #if DEBUG
        if ScreenshotScreen.requested != nil { return }
        #endif
        // The stored vault, not `model.items`: the list may not have loaded yet when this runs.
        guard let snapshot = try? store.load() else { return }
        let count = ItemLimit.liveCount(snapshot)
        if WhatsNew.skipsForever(seen: settings.whatsNewSeen, itemCount: count) {
            settings.whatsNewSeen = WhatsNew.version
        } else if WhatsNew.shouldShow(seen: settings.whatsNewSeen, itemCount: count,
                                      setupPagesOpen: onboarding.pagesOpen && showsSetupPages) {
            showWhatsNew = true
        }
    }

    /// Steps finished elsewhere count as done: an app password (its recovery phrase was confirmed when it was
    /// turned on) and LocalGateKeys as the AutoFill provider.
    private func detectSetup() async {
        if AppPasswordStore.shared()?.isOn == true { onboarding.complete(.phrase) }
        await autoFillStatus.refresh()
        if autoFillStatus.enabled == true { onboarding.complete(.autofill) }
    }

    /// A `>` action that leaves the Vault tab (workstream 5).
    private func navigate(_ command: PhoneCommand) {
        switch command {
        case .securityCheck: tab = .security
        case .trash: showTrash = true
        case .settings: tab = .settings
        case .importExport: settingsOpensImport = true; tab = .settings
        case .autoFill: showAutoFillSetup = true
        case .syncSettings: tab = .sync
        case .showSetup: onboarding.showAgain()
        case .newItem, .generatePassword, .scanQR, .lockNow, .syncNow, .syncStatus: break
        }
    }

    /// A setup page's action, after the pages closed.
    private func runSetupStep(_ step: SetupStep) {
        switch step {
        case .vault, .unlock: break
        case .importItems: settingsOpensImport = true; tab = .settings
        case .phrase: settingsOpensLockSecurity = true; tab = .settings
        case .autofill:
            // After the setup pages' cover has gone: a sheet asked for during that dismissal would not show.
            Task { try? await Task.sleep(for: .milliseconds(600)); showAutoFillSetup = true }
        }
    }
}

/// The iOS 17–25 tab bar: a centred capsule of glass. The selected tab gets an accent-tinted pill.
struct FloatingTabBar: View {
    @Binding var selection: RootTab
    /// At accessibility text sizes the capsule shows icons only; a long press shows the large content viewer.
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        HStack(spacing: 4) {
            item(.vault, String(localized: "Vault"), "lock")
            item(.sync, String(localized: "Sync"), "arrow.triangle.2.circlepath")
            item(.security, String(localized: "Security"), "checkmark.shield")
            item(.settings, String(localized: "Settings"), "gearshape")
        }
        .padding(6)
        .lgkGlass(in: Capsule())
        .shadow(color: .black.opacity(0.12), radius: 16, y: 6)
        .padding(.bottom, 4)
    }

    private func item(_ tab: RootTab, _ title: String, _ icon: String) -> some View {
        let selected = selection == tab
        return Button { selection = tab } label: {
            VStack(spacing: 2) {
                Image(systemName: icon).font(.system(size: typeSize.isAccessibilitySize ? 22 : 18, weight: .semibold))
                if !typeSize.isAccessibilitySize {
                    Text(title).font(.caption).lineLimit(1).minimumScaleFactor(0.8)
                }
            }
            .frame(width: 76, height: 50)
            .foregroundStyle(selected ? Palette.accentText : Palette.text)
            .background { if selected { Capsule().fill(Palette.accent.opacity(0.18)) } }
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .accessibilityShowsLargeContentViewer { Label(title, systemImage: icon) }
        .accessibilityLabel(title)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

