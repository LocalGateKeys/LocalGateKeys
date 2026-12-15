import XCTest

final class BrowserManifestRegistrarTests: XCTestCase {
    private var home: URL!
    private let fm = FileManager.default

    override func setUpWithError() throws {
        home = fm.temporaryDirectory.appendingPathComponent("lgk-browsers-\(UUID().uuidString)")
        try fm.createDirectory(at: home, withIntermediateDirectories: true)
    }

    override func tearDown() { try? fm.removeItem(at: home) }

    private func makeBrowser(_ browser: MacBrowser) throws {
        let support = home.appendingPathComponent(browser.manifestDirectory).deletingLastPathComponent()
        try fm.createDirectory(at: support, withIntermediateDirectories: true)
    }

    private func manifestURL(_ browser: MacBrowser) -> URL {
        home.appendingPathComponent(browser.manifestDirectory).appendingPathComponent("com.localgatekeys.app.json")
    }

    private func registrar(debug: Bool = false, path: String = "/Applications/LocalGateKeys.app/Contents/MacOS/lgk-native-host") -> BrowserManifestRegistrar {
        BrowserManifestRegistrar(home: home, hostPath: path, debugIDs: debug)
    }

    func testRegistrarSkipsMissingBrowser() {
        let result = registrar().install()
        XCTAssertEqual(result[.chrome], .notInstalled)
        XCTAssertEqual(registrar().status()[.chrome], .notInstalled)
        XCTAssertFalse(fm.fileExists(atPath: home.appendingPathComponent(MacBrowser.chrome.manifestDirectory).path))
    }

    func testInstallWritesChromiumAndFirefoxShapes() throws {
        for browser in MacBrowser.allCases { try makeBrowser(browser) }
        XCTAssertEqual(registrar().status()[.chrome], .missing)
        _ = registrar().install()
        let path = "/Applications/LocalGateKeys.app/Contents/MacOS/lgk-native-host"
        func load(_ b: MacBrowser) throws -> [String: Any] {
            try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: manifestURL(b))) as? [String: Any])
        }
        let chrome = try load(.chrome)
        XCTAssertEqual(Set(chrome.keys), ["name", "description", "path", "type", "allowed_origins"])
        XCTAssertEqual(chrome["name"] as? String, "com.localgatekeys.app")
        XCTAssertEqual(chrome["description"] as? String, "LocalGateKeys")
        XCTAssertEqual(chrome["path"] as? String, path)
        XCTAssertEqual(chrome["type"] as? String, "stdio")
        XCTAssertEqual(chrome["allowed_origins"] as? [String], ["chrome-extension://fcilinmkccknaoeobcdnploacggajbdg/"])
        XCTAssertEqual(try load(.chromeBeta)["allowed_origins"] as? [String], ["chrome-extension://fcilinmkccknaoeobcdnploacggajbdg/"])
        XCTAssertEqual(try load(.edge)["allowed_origins"] as? [String], ["chrome-extension://oclkjglnfefdmhddgicmbadaoehakbjj/"])
        let firefox = try load(.firefox)
        XCTAssertEqual(Set(firefox.keys), ["name", "description", "path", "type", "allowed_extensions"])
        XCTAssertEqual(firefox["allowed_extensions"] as? [String], ["localgatekeys@localgatekeys.app"])
        let mode = try fm.attributesOfItem(atPath: manifestURL(.chrome).path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o644)
        XCTAssertEqual(registrar().status()[.firefox], .registered)
    }

    func testDeveloperIdOnlyWhenDebugIDs() throws {
        try makeBrowser(.chrome)
        _ = registrar(debug: true).install()
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: manifestURL(.chrome))) as? [String: Any])
        XCTAssertEqual((json["allowed_origins"] as? [String])?.last, "chrome-extension://hojebpmbiibhbhhkohgongojilojijmb/")
        XCTAssertEqual(registrar(debug: false).status()[.chrome], .stale)
        _ = registrar(debug: false).install()
        let plain = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: manifestURL(.chrome))) as? [String: Any])
        XCTAssertFalse((plain["allowed_origins"] as? [String] ?? []).contains { $0.contains("hojebpmbiibhbhhkohgongojilojijmb") })
    }

    func testRegistrarRewritesStalePath() throws {
        try makeBrowser(.edge)
        _ = registrar(path: "/old/lgk-native-host").install()
        XCTAssertEqual(registrar().status()[.edge], .stale)
        let result = registrar().install()
        XCTAssertEqual(result[.edge], .registered)
        XCTAssertEqual(registrar().status()[.edge], .registered)
    }

    func testRemoveDeletesOnlyOurFile() throws {
        try makeBrowser(.chrome)
        _ = registrar().install()
        let sibling = manifestURL(.chrome).deletingLastPathComponent().appendingPathComponent("other.json")
        try Data("{}".utf8).write(to: sibling)
        registrar().remove()
        XCTAssertFalse(fm.fileExists(atPath: manifestURL(.chrome).path))
        XCTAssertTrue(fm.fileExists(atPath: sibling.path))
    }
}
