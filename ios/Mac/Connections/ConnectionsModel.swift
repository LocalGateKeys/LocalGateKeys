import Foundation
import Observation
import AuthenticationServices
import SafariServices
import AppKit
import LGKCore

/// Where the Mac reads its connection state from (faked in tests).
@MainActor
protocol ConnectionStateProviding {
    /// Whether the Safari extension is switched on; nil when Safari cannot say.
    func safariExtensionEnabled() async -> Bool?
    /// Whether LocalGateKeys is switched on in System Settings › AutoFill & Passwords.
    func autoFillEnabled() async -> Bool
    /// False when Safari's settings could not be opened (the provider then opens Safari itself).
    func openSafariSettings() async -> Bool
    func openAutoFillSettings()
}

/// The live providers: Safari's extension manager and the credential identity store.
@MainActor
struct SystemConnectionState: ConnectionStateProviding {
    nonisolated static let safariExtensionID = "app.localgatekeys.app.safari"
    /// System Settings › Passwords (macOS 15; macOS 14 shows AutoFill & Passwords under General).
    static let autoFillURL = URL(string: "x-apple.systempreferences:com.apple.Passwords-Settings.extension")!

    /// Bridges a callback API to async. The handler is `@Sendable` so it never inherits the main actor
    /// (the system calls these completions on a background queue).
    static func bridge<T: Sendable>(_ start: (@escaping @Sendable (T) -> Void) -> Void) async -> T {
        await withCheckedContinuation { (cont: CheckedContinuation<T, Never>) in
            start { value in cont.resume(returning: value) }
        }
    }

    // The macOS 27 SDK marks this completion NS_SWIFT_UI_ACTOR, yet Safari calls it on an XPC queue, so a
    // Swift closure there traps the main-actor check (crash opening Devices & connections, 2026-11-03).
    // Calling through the runtime with a plain block keeps Swift from adding that check.
    nonisolated static func readSafariState(_ done: @escaping @Sendable (Bool?) -> Void) {
        let reply: @convention(block) (SFSafariExtensionState?, NSError?) -> Void = { state, error in
            done(error == nil ? state?.isEnabled : nil)
        }
        let selector = NSSelectorFromString("getStateOfSafariExtensionWithIdentifier:completionHandler:")
        guard SFSafariExtensionManager.responds(to: selector) else { return done(nil) }
        _ = (SFSafariExtensionManager.self as AnyObject).perform(selector, with: safariExtensionID as NSString, with: reply)
    }

    nonisolated static func showSafariPreferences(_ done: @escaping @Sendable (Bool) -> Void) {
        SFSafariApplication.showPreferencesForExtension(withIdentifier: safariExtensionID) { error in
            done(error == nil)
        }
    }

    func safariExtensionEnabled() async -> Bool? {
        await Self.bridge(Self.readSafariState)
    }

    func autoFillEnabled() async -> Bool { await ASCredentialIdentityStore.shared.state().isEnabled }

    func openSafariSettings() async -> Bool {
        let ok: Bool = await Self.bridge(Self.showSafariPreferences)
        if !ok, let safari = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.Safari") {
            NSWorkspace.shared.open(safari)
        }
        return ok
    }

    func openAutoFillSettings() {
        if !NSWorkspace.shared.open(Self.autoFillURL) {
            NSWorkspace.shared.open(URL(fileURLWithPath: "/System/Applications/System Settings.app"))
        }
    }
}

/// Devices & connections (Windows `ConnectionsService.view`): a status card and one row per connection.
@MainActor @Observable
final class ConnectionsModel {
    nonisolated static let title = String(localized: "Devices & connections")
    nonisolated static let subtitle = String(localized: "See which parts of LocalGateKeys are connected on this Mac.")
    nonisolated static let footer = String(localized: "Nothing leaves this Mac. Safari, AutoFill and the browser extension talk to the app on this Mac only.")
    nonisolated static let browserTitle = String(localized: "Browser extension")
    nonisolated static let browserSubtitle = String(localized: "Fill and save in Chrome, Edge, Firefox, Brave, Vivaldi and Opera with the LocalGateKeys extension.")
    nonisolated static let browserToggle = String(localized: "Allow browser extensions")
    nonisolated static let browserRepair = String(localized: "Repair connection")
    nonisolated static let browserGet = String(localized: "Get the extension")
    nonisolated static let wifiOff = String(localized: "Off")
    nonisolated static let openSync = String(localized: "Open Sync")
    /// "On · 192.168.1.20:47821" while listening, "On" while starting, "Off".
    nonisolated static func wifiState(on: Bool, endpoint: LanEndpoint?) -> (text: String, ok: Bool?) {
        guard on else { return (wifiOff, nil) }
        guard let endpoint else { return (String(localized: "On"), nil) }
        return (String(localized: "On · \(SyncWording.hostPort(endpoint))"), true)
    }
    /// The Wi-Fi sync row's live state (the window wires it to the sync schedule).
    @ObservationIgnored var wifiState: @MainActor () -> (text: String, ok: Bool?) = { (wifiOff, nil) }

    enum Tone: Equatable { case success, warning, neutral }

    struct Row: Equatable, Identifiable {
        let id: String
        let title: String
        let state: String
        let ok: Bool?
        let action: String?
    }

    private(set) var safari: Bool?
    private(set) var autoFill = false
    private(set) var loaded = false
    @ObservationIgnored private let provider: any ConnectionStateProviding
    @ObservationIgnored private let registrar: BrowserManifestRegistrar
    private(set) var browserStatus: [MacBrowser: BrowserManifestRegistrar.Status] = [:]

    init(provider: any ConnectionStateProviding, browsers: BrowserManifestRegistrar = .forRunningApp()) {
        self.provider = provider
        self.registrar = browsers
    }

    func refresh() async {
        safari = await provider.safariExtensionEnabled()
        autoFill = await provider.autoFillEnabled()
        browserStatus = registrar.status()
        loaded = true
    }

    // MARK: - Browser extension (Chrome, Edge, Firefox)

    struct StoreLink: Identifiable { let id: String; let title: String; let url: URL }
    nonisolated static let storeLinks: [StoreLink] = [
        StoreLink(id: "chrome", title: String(localized: "Chrome Web Store"),
                  url: URL(string: "https://chromewebstore.google.com/detail/fcilinmkccknaoeobcdnploacggajbdg")!),
        StoreLink(id: "edge", title: String(localized: "Edge Add-ons"),
                  url: URL(string: "https://microsoftedge.microsoft.com/addons/detail/oclkjglnfefdmhddgicmbadaoehakbjj")!),
        StoreLink(id: "firefox", title: String(localized: "Firefox Add-ons"),
                  url: URL(string: "https://addons.mozilla.org/firefox/addon/localgatekeys/")!)]

    /// The setting; MacRootView writes or removes the manifests when it changes.
    var browsersEnabled: Bool {
        get { access(keyPath: \.browsersEnabled); return BrowserManifestRegistrar.isEnabled }
        set {
            withMutation(keyPath: \.browsersEnabled) { BrowserManifestRegistrar.isEnabled = newValue }
            // MacRootView does the same on the defaults change; both are idempotent.
            if newValue { repairBrowsers() } else { registrar.remove(); browserStatus = registrar.status() }
        }
    }

    /// Rewrites the manifests (after the app moved, or a browser was installed).
    func repairBrowsers() {
        // install() reports failures that status() cannot see; skipped browsers keep their read state.
        browserStatus = registrar.status().merging(registrar.install()) { _, installed in installed }
    }

    nonisolated static func browserName(_ browser: MacBrowser) -> String {
        switch browser {
        case .chrome: String(localized: "Google Chrome")
        case .chromeBeta: String(localized: "Chrome Beta")
        case .edge: String(localized: "Microsoft Edge")
        case .firefox: String(localized: "Firefox")
        case .brave: String(localized: "Brave")
        case .vivaldi: String(localized: "Vivaldi")
        case .opera: String(localized: "Opera")
        }
    }

    nonisolated static func browserState(_ status: BrowserManifestRegistrar.Status) -> (text: String, ok: Bool?) {
        switch status {
        case .notInstalled: (String(localized: "Not installed"), nil)
        case .registered: (String(localized: "Connected"), true)
        case .stale: (String(localized: "Needs repair"), false)
        case .missing: (String(localized: "Not set up"), false)
        case .failed(let reason): (String(localized: "Couldn't connect: \(reason)"), false)
        }
    }

    var browserRows: [Row] {
        let enabled = browsersEnabled
        return MacBrowser.allCases.map { browser in
            let status = browserStatus[browser] ?? .notInstalled
            let state = !enabled && status != .notInstalled ? (text: Self.wifiOff, ok: nil) : Self.browserState(status)
            return Row(id: browser.rawValue, title: Self.browserName(browser), state: state.text, ok: state.ok, action: nil)
        }
    }

    nonisolated static let safariFallback = String(localized: "Open Safari › Settings › Extensions to turn on LocalGateKeys.")
    nonisolated static let checking = String(localized: "Checking…")
    /// A short note under the rows (Safari's settings could not be opened directly).
    private(set) var message: String?

    func openSafariSettings() async {
        message = await provider.openSafariSettings() ? nil : Self.safariFallback
    }
    func openAutoFillSettings() { provider.openAutoFillSettings() }

    var headline: String {
        if !loaded { return Self.checking }
        return switch (safari == true, autoFill) {
        case (true, true): String(localized: "Connected on this Mac")
        case (false, false): String(localized: "Connections need setup")
        default: String(localized: "Connection needs attention")
        }
    }

    var summary: String {
        if !loaded { return String(localized: "Looking at Safari and AutoFill.") }
        if safari == nil { return String(localized: "Safari didn't report the extension's state. Press Refresh.") }
        return switch (safari == true, autoFill) {
        case (true, true): String(localized: "The Safari extension and AutoFill are both switched on.")
        case (false, false): String(localized: "Switch on the Safari extension and AutoFill to fill logins and passkeys.")
        case (true, false): String(localized: "The Safari extension is on. Switch on AutoFill to fill in apps and other places.")
        case (false, true): String(localized: "AutoFill is on. Switch on the Safari extension to fill and save in Safari.")
        }
    }

    var status: String { !loaded ? String(localized: "Checking") : (tone == .success ? String(localized: "Ready") : String(localized: "Action needed")) }
    var tone: Tone { !loaded ? .neutral : (safari == true && autoFill ? .success : .warning) }

    var rows: [Row] {
        [Row(id: "safari", title: String(localized: "Safari extension"),
             state: safari == nil ? String(localized: "Unknown") : (safari == true ? String(localized: "Enabled") : String(localized: "Disabled")), ok: safari,
             action: String(localized: "Open Safari settings")),
         Row(id: "autofill", title: String(localized: "AutoFill"), state: autoFill ? String(localized: "Enabled") : String(localized: "Disabled"), ok: autoFill,
             action: String(localized: "Open AutoFill settings")),
         Row(id: "wifi", title: String(localized: "Wi-Fi sync"), state: wifiState().text, ok: wifiState().ok, action: Self.openSync)]
    }
}

#if DEBUG
/// `LGK_MAC_SHELL_PREVIEW=1`: Safari on, AutoFill off, so the page shows both colours.
@MainActor
struct PreviewConnectionState: ConnectionStateProviding {
    func safariExtensionEnabled() async -> Bool? { true }
    func autoFillEnabled() async -> Bool { false }
    func openSafariSettings() async -> Bool { true }
    func openAutoFillSettings() {}
}
#endif
