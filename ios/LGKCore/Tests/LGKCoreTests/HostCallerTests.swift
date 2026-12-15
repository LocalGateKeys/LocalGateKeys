import XCTest
@testable import LGKCore

// Ported from tests/test_native_host.py (the caller checks).
final class HostCallerTests: XCTestCase {
    func testFailsClosedWithoutBrowserOrigin() {
        XCTAssertFalse(HostCaller.verify(argv: ["lgk-native-host"], debugIDs: false))
        XCTAssertFalse(HostCaller.verify(argv: [], debugIDs: true))
    }

    func testAcceptsOnlyStoreOrigins() {
        for origin in HostCaller.storeOrigins {
            XCTAssertTrue(HostCaller.verify(argv: ["lgk-native-host", origin], debugIDs: false))
            XCTAssertTrue(HostCaller.verify(argv: ["lgk-native-host", origin, "--parent-window=0"], debugIDs: false))
        }
        XCTAssertFalse(HostCaller.verify(argv: ["lgk-native-host", "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"],
                                         debugIDs: true))
        // The list is pinned: an emptied or widened list fails here.
        XCTAssertEqual(HostCaller.storeOrigins, ["chrome-extension://fcilinmkccknaoeobcdnploacggajbdg/",
                                                 "chrome-extension://oclkjglnfefdmhddgicmbadaoehakbjj/"])
        // Near misses of a store origin are refused.
        for nearMiss in ["chrome-extension://fcilinmkccknaoeobcdnploacggajbdh/",
                         "chrome-extension://fcilinmkccknaoeobcdnploacggajbdg",
                         "chrome-extension://fcilinmkccknaoeobcdnploacggajbdg/x",
                         "moz-extension://fcilinmkccknaoeobcdnploacggajbdg/",
                         "CHROME-EXTENSION://fcilinmkccknaoeobcdnploacggajbdg/",
                         " chrome-extension://fcilinmkccknaoeobcdnploacggajbdg/"] {
            XCTAssertFalse(HostCaller.verify(argv: ["lgk-native-host", nearMiss], debugIDs: true), nearMiss)
        }
    }

    func testAcceptsFirefoxManifestAndExtensionIDArguments() {
        XCTAssertTrue(HostCaller.verify(argv: ["h", "/x/com.localgatekeys.app.json", "localgatekeys@localgatekeys.app"],
                                        debugIDs: false))
        XCTAssertEqual(HostCaller.caller(argv: ["h", "/x/m.json", "localgatekeys@localgatekeys.app"], debugIDs: false),
                       "localgatekeys@localgatekeys.app")
        XCTAssertFalse(HostCaller.verify(argv: ["h", "/x/manifest.json", "other@example.test"], debugIDs: false))
        XCTAssertFalse(HostCaller.verify(argv: ["h", "localgatekeys@localgatekeys.app"], debugIDs: false))
    }

    func testDeveloperIDOnlyWithDebugIDs() {
        XCTAssertFalse(HostCaller.verify(argv: ["h", HostCaller.developerOrigin], debugIDs: false))
        XCTAssertTrue(HostCaller.verify(argv: ["h", HostCaller.developerOrigin], debugIDs: true))
    }
}
