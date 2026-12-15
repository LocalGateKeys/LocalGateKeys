import XCTest
import Foundation
@testable import LGKCore

/// `app_login`: an app sign-in with no website (item namespace, like `api_key`).
final class AppLoginTests: XCTestCase {
    static let minimal: [String: JSONValue] = [
        "id": .string("88888888-aaaa-4000-8000-0000000000a1"), "kind": .string("app_login"), "title": .string("Norm app_login"),
        "created_at": .int(1_789_999_900), "updated_at": .int(1_789_999_950), "payload": .object([:]),
    ]

    func record(_ payload: [String: JSONValue]) -> JSONValue {
        var r = Self.minimal; r["payload"] = .object(payload); return .object(r)
    }

    func payload(_ v: JSONValue) -> [String: JSONValue] { CustomFieldsTests.payload(v) }

    func test_is_a_phone_item_kind() {
        XCTAssertTrue(Normalise.phoneItemKinds.contains("app_login"))
        XCTAssertTrue(Normalise.itemKinds.contains("app_login"))
        XCTAssertTrue(Normalise.fieldKinds.contains("app_login"))
        XCTAssertFalse(Normalise.phoneEntryKinds.contains("app_login"))
    }

    func test_minimal_payload_fills_every_field() throws {
        let out = try Normalise.normalForm(ns: .item, record: record([:]))
        XCTAssertEqual(payload(out), ["app": .string(""), "username": .string(""), "password": .string(""),
                                      "android_package": .string(""), "notes": .string(""), "template_id": .null])
    }

    func test_full_payload_kept() throws {
        let p: [String: JSONValue] = ["app": .string("Chatter"), "username": .string("alex"), "password": .string("s3cret"),
                                      "android_package": .string("com.example.chat"),
                                      "notes": .string("n"), "template_id": .string("tpl")]
        XCTAssertEqual(payload(try Normalise.normalForm(ns: .item, record: record(p))), p)
    }

    func test_unknown_key_rejected() {
        XCTAssertThrowsError(try Normalise.normalForm(ns: .item, record: record(["url": .string("https://x")]))) { e in
            XCTAssertTrue(String(describing: e).contains("App login payload contains unsupported data"), "\(e)")
        }
    }

    func test_limits() throws {
        for (key, limit) in [("app", 512), ("username", 512), ("password", 4096), ("notes", 20_000)] {
            XCTAssertNoThrow(try Normalise.normalForm(ns: .item, record: record([key: .string(String(repeating: "a", count: limit))])), key)
            XCTAssertThrowsError(try Normalise.normalForm(ns: .item, record: record([key: .string(String(repeating: "a", count: limit + 1))])), key)
            XCTAssertThrowsError(try Normalise.normalForm(ns: .item, record: record([key: .int(1)])), key)
        }
    }

    func test_android_package() throws {
        let out = try Normalise.normalForm(ns: .item, record: record(["android_package": .string("  org.chat_app.v2 ")]))
        XCTAssertEqual(payload(out)["android_package"], .string("org.chat_app.v2"))
        XCTAssertEqual(payload(try Normalise.normalForm(ns: .item, record: record(["android_package": .string("   ")])))["android_package"], .string(""))
        for bad in ["com", "1com.example", "com..example", "com.example.", "com.ex-ample", "com.é.app", ".com.x", "com.example app"] {
            XCTAssertThrowsError(try Normalise.normalForm(ns: .item, record: record(["android_package": .string(bad)])), bad) { e in
                XCTAssertTrue(String(describing: e).contains("Android app must be a package name like com.example.app"), "\(e)")
            }
        }
        XCTAssertNoThrow(try Normalise.normalForm(ns: .item, record: record(["android_package": .string("a." + String(repeating: "b", count: 254))])))
        XCTAssertThrowsError(try Normalise.normalForm(ns: .item, record: record(["android_package": .string("a." + String(repeating: "b", count: 255))])))
        XCTAssertFalse(ItemHistory.isSecret("payload.android_package", kind: "app_login"))
    }

    func test_custom_fields_accepted() throws {
        let row: JSONValue = .object(["name": .string("PIN"), "value": .string("1234"), "hidden": .bool(true)])
        let out = try Normalise.normalForm(ns: .item, record: record(["fields": .array([row])]))
        XCTAssertEqual(payload(out)["fields"], .array([row]))
    }

    func test_password_is_a_secret_history_path() {
        XCTAssertTrue(ItemHistory.isSecret("payload.password", kind: "app_login"))
        XCTAssertTrue(ItemHistory.isSecret("payload.fields", kind: "app_login"))
        XCTAssertFalse(ItemHistory.isSecret("payload.app", kind: "app_login"))
        XCTAssertFalse(ItemHistory.isSecret("payload.username", kind: "app_login"))
    }

    func test_totp_optional_and_validated() throws {
        XCTAssertNil(payload(try Normalise.normalForm(ns: .item, record: record([:])))["totp"])
        XCTAssertNil(payload(try Normalise.normalForm(ns: .item, record: record(["totp": .null])))["totp"])
        let t: JSONValue = .object(["secret": .string("JBSWY3DPEHPK3PXP"), "algorithm": .string("SHA1"), "digits": .int(6), "period": .int(30)])
        XCTAssertEqual(payload(try Normalise.normalForm(ns: .item, record: record(["totp": t])))["totp"], t)
        for bad: JSONValue in [.string("JBSWY3DP"), .int(1), .array([]),
                               .object(["secret": .int(1)]), .object(["digits": .int(9)]), .object(["period": .int(5)]),
                               .object(["secret": .object([:])])] {
            XCTAssertThrowsError(try Normalise.normalForm(ns: .item, record: record(["totp": bad])), "\(bad)")
        }
        XCTAssertTrue(ItemHistory.isSecret("payload.totp", kind: "app_login"))
        XCTAssertTrue(ItemHistory.isSecret("payload.totp.secret", kind: "app_login"))
    }
}
