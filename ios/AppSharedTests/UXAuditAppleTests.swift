import XCTest
import LocalAuthentication
@testable import AppShared

/// UX audit 2026-11-18 (second batch): the plain-words helpers shared by the app and its extensions.
final class UXAuditAppleTests: XCTestCase {
    func test_duress_duration_reads_in_plain_words() {
        XCTAssertEqual(DuressText.duration(hours: 1), "1 hour")
        XCTAssertEqual(DuressText.duration(hours: 12), "12 hours")
        XCTAssertEqual(DuressText.duration(hours: 24), "1 day")
        XCTAssertEqual(DuressText.duration(hours: 72), "3 days")
        XCTAssertEqual(DuressText.duration(hours: 168), "1 week")
        XCTAssertEqual(DuressText.duration(hours: 30), "30 hours")
        XCTAssertTrue(DuressText.confirmText(hours: 72).contains("for 3 days"))
    }

    func test_free_plan_counter_never_shows_more_than_the_limit() {
        XCTAssertEqual(ItemLimit.freeUsedText(3), "Free · 3 of \(ItemLimit.freeItems) items used")
        XCTAssertEqual(ItemLimit.freeUsedText(40), "Free · \(ItemLimit.freeItems) of \(ItemLimit.freeItems) items used")
    }

    /// Open point 1: AutoFill needs Face ID / Touch ID set up; a lockout still counts as set up.
    func test_biometry_set_up_from_the_policy_result() {
        func err(_ code: LAError.Code) -> NSError { NSError(domain: LAErrorDomain, code: code.rawValue) }
        XCTAssertTrue(Biometry.isSetUp(canEvaluate: true, error: nil))
        XCTAssertFalse(Biometry.isSetUp(canEvaluate: false, error: nil))
        XCTAssertFalse(Biometry.isSetUp(canEvaluate: false, error: err(.biometryNotEnrolled)))
        XCTAssertFalse(Biometry.isSetUp(canEvaluate: false, error: err(.biometryNotAvailable)))
        XCTAssertFalse(Biometry.isSetUp(canEvaluate: false, error: err(.passcodeNotSet)))
        XCTAssertTrue(Biometry.isSetUp(canEvaluate: false, error: err(.biometryLockout)))
    }

    func test_autofill_texts_name_the_right_biometry_and_what_to_do() {
        XCTAssertEqual(AutoFillBiometryText.extensionMessage(biometry: .touchID, setUp: true),
                       "To fill passwords here, open LocalGateKeys and turn on Touch ID unlock in Settings › Lock & security.")
        XCTAssertTrue(AutoFillBiometryText.extensionMessage(biometry: .faceID, setUp: false).contains("Set up Face ID in the Settings app"))
        XCTAssertTrue(AutoFillBiometryText.settingsNote(biometry: .faceID, setUp: true).hasPrefix("While Face ID unlock is off"))
        XCTAssertTrue(AutoFillBiometryText.settingsNote(biometry: .touchID, setUp: false).contains("only with Touch ID"))
        for text in [AutoFillBiometryText.extensionMessage(biometry: .none, setUp: false),
                     AutoFillBiometryText.settingsNote(biometry: .none, setUp: true)] {
            XCTAssertTrue(text.contains("no Face ID or Touch ID"), text)
            XCTAssertTrue(text.contains("copy the password"), text)
        }
    }
}
