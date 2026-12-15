import XCTest
@testable import AppSharedMac

@MainActor
final class ConnectionsModelTests: XCTestCase {
    final class Fake: ConnectionStateProviding {
        var safari: Bool?; var autoFill: Bool
        var opened: [String] = []
        init(safari: Bool?, autoFill: Bool) { self.safari = safari; self.autoFill = autoFill }
        func safariExtensionEnabled() async -> Bool? { safari }
        func autoFillEnabled() async -> Bool { autoFill }
        var safariOpens = true
        func openSafariSettings() async -> Bool { opened.append("safari"); return safariOpens }
        func openAutoFillSettings() { opened.append("autofill") }
    }

    private func model(_ s: Bool?, _ a: Bool) async -> ConnectionsModel {
        let m = ConnectionsModel(provider: Fake(safari: s, autoFill: a)); await m.refresh(); return m
    }

    func testHeadlineStates() async {
        let both = await model(true, true)
        XCTAssertEqual(both.headline, "Connected on this Mac"); XCTAssertEqual(both.tone, .success); XCTAssertEqual(both.status, "Ready")
        let one = await model(true, false)
        XCTAssertEqual(one.headline, "Connection needs attention"); XCTAssertEqual(one.tone, .warning)
        let other = await model(false, true)
        XCTAssertEqual(other.headline, "Connection needs attention")
        let none = await model(false, false)
        XCTAssertEqual(none.headline, "Connections need setup"); XCTAssertEqual(none.status, "Action needed")
        let unknown = await model(nil, true)
        XCTAssertEqual(unknown.tone, .warning)
    }

    func testRowsCopy() async {
        let m = await model(true, false)
        XCTAssertEqual(m.rows.map(\.title), ["Safari extension", "AutoFill", "Wi-Fi sync"])
        XCTAssertEqual(m.rows[0].state, "Enabled"); XCTAssertEqual(m.rows[0].action, "Open Safari settings")
        XCTAssertEqual(m.rows[1].state, "Disabled"); XCTAssertEqual(m.rows[1].action, "Open AutoFill settings")
        let u = await model(nil, true)
        XCTAssertEqual(u.rows[0].state, "Unknown")
    }

    func testActionsAndRefreshFollowTheProvider() async {
        let fake = Fake(safari: false, autoFill: false)
        let m = ConnectionsModel(provider: fake)
        await m.refresh(); XCTAssertEqual(m.headline, "Connections need setup")
        fake.safari = true; fake.autoFill = true
        await m.refresh(); XCTAssertEqual(m.tone, .success)
        m.openAutoFillSettings(); XCTAssertEqual(fake.opened, ["autofill"])
    }

    func testPaletteHasDevicesAction() {
        XCTAssertTrue(PaletteModel.commands.contains { $0.action == .devices && $0.title == "Devices & connections" })
    }

    func testUnknownSafariSummary() async {
        let m = await model(nil, true)
        XCTAssertEqual(m.summary, "Safari didn't report the extension's state. Press Refresh.")
    }

    func testCheckingUntilFirstRefresh() async {
        let m = ConnectionsModel(provider: Fake(safari: true, autoFill: true))
        XCTAssertEqual(m.headline, "Checking…"); XCTAssertEqual(m.tone, .neutral)
        await m.refresh(); XCTAssertEqual(m.headline, "Connected on this Mac")
    }

    func testSafariOpenFailureShowsFallback() async {
        let fake = Fake(safari: true, autoFill: true); fake.safariOpens = false
        let m = ConnectionsModel(provider: fake)
        await m.openSafariSettings()
        XCTAssertEqual(m.message, "Open Safari › Settings › Extensions to turn on LocalGateKeys.")
        fake.safariOpens = true; await m.openSafariSettings(); XCTAssertNil(m.message)
    }

    /// The system calls completions on a background queue; the bridge must not trap there.
    func testBridgeResumesFromBackgroundQueue() async {
        let v: Bool? = await SystemConnectionState.bridge { done in
            DispatchQueue.global().async { done(true) }
        }
        XCTAssertEqual(v, true)
    }

    // MARK: - Browser extension

    private func tempHome() throws -> URL {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent("lgk-conn-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: home) }
        return home
    }

    private func makeSupport(_ home: URL, _ browser: MacBrowser) throws {
        let dir = home.appendingPathComponent(browser.manifestDirectory).deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    /// The browser rows read Settings › Allow browser extensions from UserDefaults.standard: pin it on for the test
    /// and put the Mac's own value back afterwards.
    private func pinBrowsersEnabled() {
        let saved = UserDefaults.standard.object(forKey: BrowserManifestRegistrar.enabledKey)
        addTeardownBlock { UserDefaults.standard.set(saved, forKey: BrowserManifestRegistrar.enabledKey) }
        UserDefaults.standard.set(true, forKey: BrowserManifestRegistrar.enabledKey)
    }

    func testConnectionsListsBrowsersWithStatus() async throws {
        pinBrowsersEnabled()
        let home = try tempHome()
        try makeSupport(home, .chrome); try makeSupport(home, .firefox)
        let registrar = BrowserManifestRegistrar(home: home, hostPath: "/Applications/LocalGateKeys.app/Contents/MacOS/lgk-native-host", debugIDs: false)
        registrar.install()
        try makeSupport(home, .edge)
        let m = ConnectionsModel(provider: Fake(safari: true, autoFill: true), browsers: registrar)
        await m.refresh()
        XCTAssertEqual(m.browserRows.map(\.title), ["Google Chrome", "Chrome Beta", "Microsoft Edge", "Firefox", "Brave", "Vivaldi", "Opera"])
        XCTAssertEqual(m.browserRows.map(\.state), ["Connected", "Not installed", "Not set up", "Connected", "Not installed", "Not installed", "Not installed"])
        XCTAssertEqual(m.browserRows.map(\.ok), [true, nil, false, true, nil, nil, nil])
        XCTAssertEqual(ConnectionsModel.browserState(.stale).text, "Needs repair")
        XCTAssertEqual(ConnectionsModel.browserState(.failed("disk full")).text, "Couldn't connect: disk full")
        XCTAssertEqual(ConnectionsModel.browserState(.failed("x")).ok, false)
    }

    func testRepairRewritesManifests() async throws {
        pinBrowsersEnabled()
        let home = try tempHome()
        try makeSupport(home, .chrome)
        let old = BrowserManifestRegistrar(home: home, hostPath: "/old/place/lgk-native-host", debugIDs: false)
        old.install()
        let registrar = BrowserManifestRegistrar(home: home, hostPath: "/Applications/LocalGateKeys.app/Contents/MacOS/lgk-native-host", debugIDs: false)
        let m = ConnectionsModel(provider: Fake(safari: true, autoFill: true), browsers: registrar)
        await m.refresh()
        XCTAssertEqual(m.browserRows.first?.state, "Needs repair")
        m.repairBrowsers()
        XCTAssertEqual(m.browserRows.first?.state, "Connected")
        XCTAssertEqual(registrar.status()[.chrome], .registered)
    }

    func testExtensionStoreLinks() {
        XCTAssertEqual(ConnectionsModel.storeLinks.map(\.url.absoluteString), [
            "https://chromewebstore.google.com/detail/fcilinmkccknaoeobcdnploacggajbdg",
            "https://microsoftedge.microsoft.com/addons/detail/oclkjglnfefdmhddgicmbadaoehakbjj",
            "https://addons.mozilla.org/firefox/addon/localgatekeys/"])
    }

    func testRepairShowsFailureForReadOnlyFolder() async throws {
        let saved = UserDefaults.standard.object(forKey: BrowserManifestRegistrar.enabledKey)
        addTeardownBlock { UserDefaults.standard.set(saved, forKey: BrowserManifestRegistrar.enabledKey) }
        let home = try tempHome()
        let dir = home.appendingPathComponent(MacBrowser.chrome.manifestDirectory)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try FileManager.default.setAttributes([.posixPermissions: 0o555], ofItemAtPath: dir.path)
        addTeardownBlock { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: dir.path) }
        let registrar = BrowserManifestRegistrar(home: home, hostPath: "/Applications/LocalGateKeys.app/Contents/MacOS/lgk-native-host", debugIDs: false)
        let m = ConnectionsModel(provider: Fake(safari: true, autoFill: true), browsers: registrar)
        m.browsersEnabled = true
        await m.refresh()
        m.repairBrowsers()
        XCTAssertTrue(m.browserRows[0].state.hasPrefix("Couldn't connect: "), m.browserRows[0].state)
        XCTAssertEqual(m.browserRows[0].ok, false)
        XCTAssertEqual(m.browserRows[1].state, "Not installed")
    }

    func testToggleInstallsAndRemoves() async throws {
        let saved = UserDefaults.standard.object(forKey: BrowserManifestRegistrar.enabledKey)
        addTeardownBlock { UserDefaults.standard.set(saved, forKey: BrowserManifestRegistrar.enabledKey) }
        let home = try tempHome()
        try makeSupport(home, .firefox)
        let registrar = BrowserManifestRegistrar(home: home, hostPath: "/Applications/LocalGateKeys.app/Contents/MacOS/lgk-native-host", debugIDs: false)
        let m = ConnectionsModel(provider: Fake(safari: true, autoFill: true), browsers: registrar)
        m.browsersEnabled = false
        await m.refresh()
        XCTAssertEqual(m.browserRows[3].state, "Off")
        m.browsersEnabled = true
        XCTAssertEqual(m.browserRows[3].state, "Connected")
        XCTAssertEqual(registrar.status()[.firefox], .registered)
        m.browsersEnabled = false
        XCTAssertEqual(registrar.status()[.firefox], .missing)
        XCTAssertEqual(m.browserRows[3].state, "Off")
    }
}
