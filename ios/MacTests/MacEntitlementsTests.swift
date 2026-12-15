import XCTest

/// The Mac app's sandbox entitlements (ios/Mac/Mac.entitlements, generated from project.yml).
final class MacEntitlementsTests: XCTestCase {
    private func entitlements() throws -> [String: Any] {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Mac/Mac.entitlements")
        let data = try Data(contentsOf: url)
        return try XCTUnwrap(PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
    }

    /// Found by MacPendingChecksUITests 2026-11-16: "Print vault health report" showed "This application does not
    /// support printing." The sandbox refuses NSPrintOperation without `com.apple.security.print`, which also stopped
    /// the emergency kit and the recovery kit from printing.
    func testSandboxAllowsPrinting() throws {
        let e = try entitlements()
        XCTAssertEqual(e["com.apple.security.app-sandbox"] as? Bool, true)
        XCTAssertEqual(e["com.apple.security.print"] as? Bool, true, "printing needs com.apple.security.print in the sandbox")
    }

    /// The native-messaging host manifests for Chrome, Chrome Beta, Edge, Firefox, Brave, Vivaldi and Opera live outside the sandbox
    /// container; the app writes only the manifest JSON there (ios/appstore/review-notes-native-messaging.md).
    func testMacEntitlementsListExactlySevenBrowserPaths() throws {
        let e = try entitlements()
        let paths = e["com.apple.security.temporary-exception.files.home-relative-path.read-write"] as? [String]
        XCTAssertEqual(paths, [
            "/Library/Application Support/Google/Chrome/NativeMessagingHosts/",
            "/Library/Application Support/Google/Chrome Beta/NativeMessagingHosts/",
            "/Library/Application Support/Microsoft Edge/NativeMessagingHosts/",
            "/Library/Application Support/Mozilla/NativeMessagingHosts/",
            "/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/",
            "/Library/Application Support/Vivaldi/NativeMessagingHosts/",
            "/Library/Application Support/com.operasoftware.Opera/NativeMessagingHosts/",
        ])
    }
}
