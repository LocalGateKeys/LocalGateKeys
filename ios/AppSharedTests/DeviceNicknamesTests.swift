import XCTest
@testable import AppShared

/// Local nicknames for the other synced devices (design 2026-11-27 B).
final class DeviceNicknamesTests: XCTestCase {
    func fresh() -> AppSettings { AppSettings(defaults: UserDefaults(suiteName: "nick-\(UUID().uuidString)")!) }

    func test_check_trims_and_blank_clears() {
        XCTAssertEqual(DeviceNicknames.check("  Office PC \n"), .valid("Office PC"))
        XCTAssertEqual(DeviceNicknames.check(""), .clear)
        XCTAssertEqual(DeviceNicknames.check("   \n\t"), .clear)
    }

    func test_check_length_in_utf8_bytes() {
        XCTAssertEqual(DeviceNicknames.check(String(repeating: "a", count: 64)), .valid(String(repeating: "a", count: 64)))
        XCTAssertEqual(DeviceNicknames.check(String(repeating: "a", count: 65)), .invalid)
        // "é" is 2 bytes: 32 fit, 33 do not.
        XCTAssertEqual(DeviceNicknames.check(String(repeating: "é", count: 32)), .valid(String(repeating: "é", count: 32)))
        XCTAssertEqual(DeviceNicknames.check(String(repeating: "é", count: 33)), .invalid)
    }

    func test_check_refuses_control_characters() {
        XCTAssertEqual(DeviceNicknames.check("Office\u{0007}PC"), .invalid)
        XCTAssertEqual(DeviceNicknames.check("Office\tPC"), .invalid)
        XCTAssertEqual(DeviceNicknames.check("Office\nPC"), .invalid)
        XCTAssertEqual(DeviceNicknames.check("Office\u{007F}PC"), .invalid)
        XCTAssertEqual(DeviceNicknames.check("Büro-PC 2"), .valid("Büro-PC 2"))
    }

    func test_display_name_nickname_wins_then_sent_then_fallback() {
        let nicks = ["a": "Kitchen PC"]
        XCTAssertEqual(DeviceNicknames.displayName(id: "a", sent: "Windows PC", nicknames: nicks), "Kitchen PC")
        XCTAssertEqual(DeviceNicknames.displayName(id: "b", sent: "Windows PC", nicknames: nicks), "Windows PC")
        XCTAssertEqual(DeviceNicknames.displayName(id: "b", sent: nil, nicknames: nicks, fallback: "Unnamed device"), "Unnamed device")
        XCTAssertEqual(DeviceNicknames.displayName(id: "b", sent: "", nicknames: nicks), nil)
        XCTAssertEqual(DeviceNicknames.displayName(id: "c", sent: "Mac", nicknames: ["c": ""]), "Mac")
    }

    func test_applying_sets_clears_and_refuses() {
        XCTAssertEqual(DeviceNicknames.applying(" Desk ", for: "a", to: [:]), ["a": "Desk"])
        XCTAssertEqual(DeviceNicknames.applying("", for: "a", to: ["a": "Desk", "b": "Lap"]), ["b": "Lap"])
        XCTAssertNil(DeviceNicknames.applying("x\ny", for: "a", to: ["a": "Desk"]))
    }

    func test_settings_store_per_profile_and_drop() {
        let s = fresh()
        XCTAssertEqual(s.deviceNicknames, [:])
        XCTAssertTrue(s.setDeviceNickname("Office PC", for: "dev-1"))
        XCTAssertTrue(s.setDeviceNickname("Home PC", for: "dev-2"))
        XCTAssertFalse(s.setDeviceNickname(String(repeating: "x", count: 65), for: "dev-1"))
        XCTAssertEqual(AppSettings(defaults: s.defaults).deviceNicknames, ["dev-1": "Office PC", "dev-2": "Home PC"])
        XCTAssertNotNil(s.defaults.object(forKey: ProfileScope.key(AppSettings.Key.deviceNicknames)))
        XCTAssertTrue(AppSettings.Key.all.contains(AppSettings.Key.deviceNicknames))
        XCTAssertTrue(s.setDeviceNickname("  ", for: "dev-2"))
        XCTAssertEqual(s.deviceNicknames, ["dev-1": "Office PC"])
        s.dropDeviceNicknames(["dev-1", "unknown"])
        XCTAssertEqual(s.deviceNicknames, [:])
        XCTAssertNil(s.defaults.object(forKey: ProfileScope.key(AppSettings.Key.deviceNicknames)))
    }
}
