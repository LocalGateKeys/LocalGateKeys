import XCTest
@testable import AppShared

/// The App Store rating prompt's rules (`ReviewPrompt`): a week of use, 5 successes, once per version, never in a
/// duress session, and 10 AutoFill fills count as one success.
@MainActor
final class ReviewPromptTests: XCTestCase {
    private let day: TimeInterval = 86_400
    private let start = Date(timeIntervalSince1970: 1_800_000_000)
    private var clock = Date(timeIntervalSince1970: 1_800_000_000)
    private var version = "1.4"
    private var duress = false

    private func fresh() -> AppSettings {
        AppSettings(defaults: UserDefaults(suiteName: "review-\(UUID().uuidString)")!)
    }

    private func prompt(_ settings: AppSettings, enabled: Bool = true, forced: Bool = false) -> ReviewPrompt {
        ReviewPrompt(settings: settings, now: { [unowned self] in clock }, version: { [unowned self] in version },
                     suspended: { [unowned self] in duress }, enabled: enabled, forced: forced)
    }

    func test_rules() {
        let t = start.timeIntervalSince1970, week = 7 * day
        XCTAssertTrue(ReviewPrompt.shouldAsk(firstUse: t, wins: 5, askedVersion: "", version: "1.4", now: start + week))
        XCTAssertFalse(ReviewPrompt.shouldAsk(firstUse: t, wins: 4, askedVersion: "", version: "1.4", now: start + week),
                       "fewer than 5 successes")
        XCTAssertFalse(ReviewPrompt.shouldAsk(firstUse: t, wins: 9, askedVersion: "", version: "1.4", now: start + week - 1),
                       "less than a week of use")
        XCTAssertFalse(ReviewPrompt.shouldAsk(firstUse: t, wins: 9, askedVersion: "1.4", version: "1.4", now: start + week),
                       "already asked in this version")
        XCTAssertTrue(ReviewPrompt.shouldAsk(firstUse: t, wins: 9, askedVersion: "1.3", version: "1.4", now: start + week))
        XCTAssertFalse(ReviewPrompt.shouldAsk(firstUse: 0, wins: 9, askedVersion: "", version: "1.4", now: start + week),
                       "first use never recorded")
        XCTAssertFalse(ReviewPrompt.shouldAsk(firstUse: t, wins: 9, askedVersion: "", version: "", now: start + week),
                       "unknown version")
    }

    func test_due_after_a_week_and_five_successes_then_once_per_version() {
        let s = fresh(), p = prompt(s)
        p.unlocked()
        XCTAssertEqual(s.reviewFirstUse, start.timeIntervalSince1970, "the week starts at the first unlock")
        for _ in 0..<5 { p.succeeded(.importFinished) }
        XCTAssertFalse(p.due, "five successes on day one: not yet")
        clock = start + 7 * day
        p.succeeded(.joinedSync)
        XCTAssertTrue(p.due)
        XCTAssertEqual(s.reviewAskedVersion, "1.4")
        p.consume()
        p.succeeded(.importFinished)
        XCTAssertFalse(p.due, "once per version")
        version = "1.5"
        p.succeeded(.importFinished)
        XCTAssertTrue(p.due, "asked again in the next version")
    }

    func test_ten_autofill_fills_are_one_success_at_the_next_unlock() {
        let s = fresh(), p = prompt(s)
        for _ in 0..<23 { ReviewPrompt.noteFill(settings: s) }
        p.unlocked()
        XCTAssertEqual(s.reviewWins, 1)
        XCTAssertEqual(s.reviewFills, 3, "the rest waits for the next ten")
        p.unlocked()
        XCTAssertEqual(s.reviewWins, 1)
    }

    func test_nothing_counts_or_asks_in_a_duress_session() {
        let s = fresh(), p = prompt(s)
        duress = true
        for _ in 0..<12 { ReviewPrompt.noteFill(settings: s) }
        p.unlocked()
        for _ in 0..<9 { p.succeeded(.importFinished) }
        clock = start + 30 * day
        p.succeeded(.joinedSync)
        XCTAssertFalse(p.due)
        XCTAssertEqual(s.reviewWins, 0)
        XCTAssertEqual(s.reviewFirstUse, 0)
        XCTAssertEqual(s.reviewAskedVersion, "")
    }

    func test_debug_builds_count_only_when_turned_on_and_now_asks_at_unlock() {
        let off = fresh(), p = prompt(off, enabled: false)
        p.unlocked(); p.succeeded(.importFinished)
        XCTAssertEqual(off.reviewWins, 0)
        XCTAssertEqual(off.reviewFirstUse, 0)
        let forced = prompt(fresh(), forced: true)
        forced.unlocked()
        XCTAssertTrue(forced.due)
    }

    func test_keys_are_app_wide_and_listed() {
        for key in [AppSettings.Key.reviewFirstUse, AppSettings.Key.reviewWins, AppSettings.Key.reviewFills,
                    AppSettings.Key.reviewAskedVersion] {
            XCTAssertTrue(AppSettings.Key.all.contains(key), key)
            XCTAssertFalse(ProfileScope.perVaultKeys.contains(key), "one count per device, not per profile: \(key)")
        }
    }

    func test_the_review_page_is_the_app_store_write_review_link() {
        XCTAssertEqual(ReviewPrompt.writeReviewURL.absoluteString,
                       "https://apps.apple.com/app/id6825488435?action=write-review")
        XCTAssertEqual(ReviewPrompt.writeReviewMacURL.scheme, "macappstore")
    }
}
