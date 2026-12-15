import Foundation
import Observation

/// Apple's "Enjoying LocalGateKeys?" rating prompt (StoreKit `requestReview`, the only prompt App Review guideline
/// 5.6.1 allows). Asked only right after something went well, on a device in use for a week with a few successes,
/// at most once per app version and never in a duress session. iOS and macOS then decide whether it shows at all
/// (at most 3 times a year, never in TestFlight) and tell the app nothing.
///
/// Successes: an import saved items, this device joined a sync group, and every 10 password fills by the AutoFill
/// extensions (they only count; the app turns the count into a success at the next unlock). `due` is then set and
/// `ReviewPromptPresenter` on the unlocked window asks StoreKit.
@MainActor
@Observable
public final class ReviewPrompt {
    public enum Moment: Sendable { case importFinished, joinedSync, autoFills }

    nonisolated public static let minimumDays = 7
    nonisolated public static let minimumWins = 5
    nonisolated public static let fillsPerWin = 10

    /// The App Store page's "Write a review" (Settings › About): opened by a button, which must never call the prompt
    /// (it may not show, and the tap would do nothing). The Mac opens it in the Mac App Store.
    public static let writeReviewURL = URL(string: "https://apps.apple.com/app/id6825488435?action=write-review")!
    public static let writeReviewMacURL = URL(string: "macappstore://apps.apple.com/app/id6825488435?action=write-review")!

    public static let shared = ReviewPrompt(settings: .shared)

    /// The prompt may be requested now; `ReviewPromptPresenter` asks StoreKit and calls `consume()`.
    public private(set) var due = false

    @ObservationIgnored private let settings: AppSettings
    @ObservationIgnored private let now: () -> Date
    @ObservationIgnored private let version: () -> String
    @ObservationIgnored private let suspended: () -> Bool
    @ObservationIgnored private let enabled: Bool
    @ObservationIgnored private let forced: Bool

    public init(settings: AppSettings, now: @escaping () -> Date = Date.init,
                version: @escaping () -> String = { Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "" },
                suspended: @escaping () -> Bool = { DuressSession.shared.isOpen },
                enabled: Bool = ReviewPrompt.launchEnabled, forced: Bool = ReviewPrompt.launchForced) {
        self.settings = settings; self.now = now; self.version = version; self.suspended = suspended
        self.enabled = enabled; self.forced = forced
    }

    /// Release builds always count. DEBUG builds (run from Xcode, where the prompt shows every time) only with
    /// `-LGKReviewPrompt YES`, so UI tests and screenshot runs never get the alert; `-LGKReviewPrompt now` asks at the
    /// next unlock whatever the counts.
    nonisolated public static var launchEnabled: Bool {
        #if DEBUG
        return ["YES", "now"].contains(UserDefaults.standard.string(forKey: "LGKReviewPrompt") ?? "")
        #else
        return true
        #endif
    }

    nonisolated public static var launchForced: Bool {
        #if DEBUG
        return UserDefaults.standard.string(forKey: "LGKReviewPrompt") == "now"
        #else
        return false
        #endif
    }

    /// Each unlock of the real vault: starts the week on first use, and turns every 10 AutoFill fills into a success.
    public func unlocked() {
        guard enabled, !suspended() else { return }
        startClock()
        if forced { due = true; return }
        let fills = settings.reviewFills
        if fills >= Self.fillsPerWin {
            settings.reviewFills = fills % Self.fillsPerWin
            succeeded(.autoFills)
        }
    }

    /// Something went well just now: counted, and the prompt becomes due when the rules allow.
    public func succeeded(_ moment: Moment) {
        guard enabled, !suspended() else { return }
        startClock()
        settings.reviewWins += 1
        let current = version()
        guard Self.shouldAsk(firstUse: settings.reviewFirstUse, wins: settings.reviewWins,
                             askedVersion: settings.reviewAskedVersion, version: current, now: now()) else { return }
        settings.reviewAskedVersion = current
        due = true
    }

    /// The presenter asked StoreKit (or the moment passed).
    public func consume() { due = false }

    /// A week since first use, at least 5 successes, and not yet asked in this version.
    nonisolated public static func shouldAsk(firstUse: Double, wins: Int, askedVersion: String, version: String,
                                             now: Date) -> Bool {
        firstUse > 0 && !version.isEmpty && askedVersion != version && wins >= minimumWins
            && now.timeIntervalSince1970 - firstUse >= Double(minimumDays) * 86_400
    }

    /// The AutoFill extensions, after a password went out (never in a duress session or hold, never a code or passkey).
    nonisolated public static func noteFill(settings: AppSettings) {
        settings.reviewFills += 1
    }

    private func startClock() {
        if settings.reviewFirstUse == 0 { settings.reviewFirstUse = now().timeIntervalSince1970 }
    }
}
