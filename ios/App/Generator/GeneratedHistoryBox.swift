import Foundation
import Observation
#if os(macOS)
import AppSharedMac
#else
import AppShared
#endif

/// Recently generated passwords on this device (contract 2026-12-01): the list in this unlock's `LocalData`
/// (`generatedHistory`, never synced, never exported, not in phone backups), read and written through the host the
/// app attaches at unlock (iPhone/iPad: `RootTabs`; Mac: the lock model). Locked, there is no host and nothing is
/// read or recorded. A duress session has its own local data, so its own list. Values are never logged.
@MainActor @Observable
final class GeneratedHistoryBox {
    static let shared = GeneratedHistoryBox()

    /// The unlocked vault's local data and the current password of each saved login (G2).
    struct Host {
        /// This unlock's local data; nil while locked.
        let load: @MainActor () -> LocalData?
        /// Validates and saves the local data (throws, changing nothing, when it can't).
        let commit: @MainActor (LocalData) throws -> Void
        /// The current password of every saved, not-deleted login in this vault (travel-hidden ones included).
        let savedPasswords: @MainActor () -> [String]
    }

    /// The list as last read, pruned (newest first). Empty while locked.
    private(set) var entries: [GeneratedHistory.Entry] = []

    @ObservationIgnored private var host: Host?
    @ObservationIgnored var clock: @MainActor () -> Int64 = { Int64(Date().timeIntervalSince1970) }
    @ObservationIgnored var random: any RandomSource = SystemRandomSource()

    init() {}

    /// The vault opened: its list is read from now on.
    func attach(_ host: Host) {
        self.host = host
        reload()
    }

    /// The vault locked: the list is dropped from memory.
    func detach() {
        host = nil
        entries = []
    }

    /// Reads the list again, pruned by age, saved logins and size; a list that changed is written back.
    func reload() {
        guard let host, let data = host.load() else { entries = []; return }
        let pruned = GeneratedHistory.prune(data.generatedHistory, now: clock(), savedPasswords: host.savedPasswords())
        entries = pruned
        guard pruned != data.generatedHistory else { return }
        var next = data
        next.generatedHistory = pruned
        try? host.commit(next)
    }

    /// The user took `value` from the generator (Copy, Use). Returns true when it is in the list now (false while
    /// locked, for a value a saved login already has, or when it can't be saved). `origin` is a page URL or origin,
    /// `label` the item title (left out when an origin is known).
    @discardableResult
    func record(_ value: String, origin: String? = nil, label: String? = nil) -> Bool {
        guard let host, let data = host.load() else { return false }
        let id = GeneratedHistory.newID(random)
        let next = GeneratedHistory.adding(value: value, origin: origin, label: label, id: id, now: clock(),
                                           to: data.generatedHistory, savedPasswords: host.savedPasswords())
        guard next != data.generatedHistory else { entries = next; return false }
        var updated = data
        updated.generatedHistory = next
        do {
            try host.commit(updated)
        } catch {
            return false
        }
        entries = next
        return next.contains { $0.id == id }
    }

    /// The password of entry `id`, or nil when it is gone.
    func value(of id: String) -> String? {
        entries.first { $0.id == id }?.value
    }

    /// Removes one entry (idempotent).
    func delete(_ id: String) {
        guard let host, let data = host.load() else { entries = []; return }
        let next = data.generatedHistory.filter { $0.id != id }
        guard next != data.generatedHistory else { reload(); return }
        var updated = data
        updated.generatedHistory = next
        try? host.commit(updated)
        reload()
    }

    /// Removes every entry.
    func clear() {
        guard let host, let data = host.load() else { entries = []; return }
        if !data.generatedHistory.isEmpty {
            var updated = data
            updated.generatedHistory = []
            try? host.commit(updated)
        }
        reload()
    }

    // MARK: - Text

    /// The row's site: the origin's host, else the label, else "No site".
    static func site(_ entry: GeneratedHistory.Entry) -> String {
        if let origin = entry.origin {
            if let h = URL(string: origin)?.host, !h.isEmpty { return h }
            return origin
        }
        if let label = entry.label { return label }
        return String(localized: "genHistory.noSite", defaultValue: "No site")
    }

    /// "For example.com" (or "No site").
    static func madeFor(_ entry: GeneratedHistory.Entry) -> String {
        guard entry.origin != nil || entry.label != nil else {
            return String(localized: "genHistory.noSite", defaultValue: "No site")
        }
        let name = site(entry)
        return String(localized: "genHistory.madeFor", defaultValue: "For \(name)")
    }

    /// "5 minutes ago", in the user's language.
    static func time(_ entry: GeneratedHistory.Entry, now: Date = Date()) -> String {
        let formatter = RelativeDateTimeFormatter()
        formatter.unitsStyle = .full
        return formatter.localizedString(for: Date(timeIntervalSince1970: TimeInterval(entry.createdAt)), relativeTo: now)
    }

    /// The row's VoiceOver label: never the value.
    static func rowLabel(_ entry: GeneratedHistory.Entry, now: Date = Date()) -> String {
        let name = site(entry)
        let when = time(entry, now: now)
        return String(localized: "genHistory.a11yRow", defaultValue: "Generated password for \(name), \(when). Hidden.")
    }

    static func revealLabel(_ entry: GeneratedHistory.Entry) -> String {
        let name = site(entry)
        return String(localized: "genHistory.revealFor", defaultValue: "Show password for \(name)")
    }

    static func hideLabel(_ entry: GeneratedHistory.Entry) -> String {
        let name = site(entry)
        return String(localized: "genHistory.hideFor", defaultValue: "Hide password for \(name)")
    }

    static func copyLabel(_ entry: GeneratedHistory.Entry) -> String {
        let name = site(entry)
        return String(localized: "genHistory.copyFor", defaultValue: "Copy password for \(name)")
    }

    static func deleteLabel(_ entry: GeneratedHistory.Entry) -> String {
        let name = site(entry)
        return String(localized: "genHistory.deleteFor", defaultValue: "Delete password for \(name)")
    }

    static let mask = "••••••••"
    static var title: String { String(localized: "genHistory.title", defaultValue: "Recently generated") }
    static var note: String {
        String(localized: "genHistory.note", defaultValue: "Passwords you used from the generator in the last 30 days, kept only on this device. They leave this list once saved in a login.")
    }
    static var revealText: String { String(localized: "genHistory.reveal", defaultValue: "Show") }
    static var hideText: String { String(localized: "genHistory.hide", defaultValue: "Hide") }
    static var copyText: String { String(localized: "genHistory.copy", defaultValue: "Copy") }
    static var deleteText: String { String(localized: "genHistory.delete", defaultValue: "Delete") }
    static var clearAllText: String { String(localized: "genHistory.clearAll", defaultValue: "Clear all") }
    static var clearConfirmText: String {
        String(localized: "genHistory.clearConfirm", defaultValue: "Delete all recently generated passwords?")
    }
    static var revealedAnnouncement: String { String(localized: "genHistory.a11yRevealed", defaultValue: "Password shown") }
}
