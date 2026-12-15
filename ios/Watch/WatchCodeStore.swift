import Foundation
import Security
import LGKCore

/// Where the watch keeps its pinned codes: one generic-password item in the watch Keychain, readable only
/// while the watch is unlocked and never migrated to another device. The code and its nonsecret pending marker sit
/// in the watch's own codes Keychain group (`LGKWatchCodesKeychainGroup`), shared only with its complication.
/// Nothing is written to files, defaults or an app group.
protocol WatchSecretStoring: Sendable {
    func load() -> [WatchCode]
    func apply(_ message: WatchMessage) throws
    func requiresRefresh() -> Bool
    func removeAll()
}

/// The code list's text with no code pinned. It names the iPhone's pin button, "Show in widgets and on Apple Watch"
/// since sub-plan 06 (it said "Show on Apple Watch" before; checked on the simulator 2026-11-16).
enum WatchText {
    static var emptyHint: String {
        String(localized: "Pin a 2FA code on your iPhone: open the item and choose Show in widgets and on Apple Watch.")
    }
}

/// What a read of the watch Keychain found.
enum WatchKeychainRead: Equatable, Sendable {
    case codes([WatchCode])
    /// No item: nothing pinned, forgotten on lock, erased, or an unreadable item.
    case nothing
    /// The watch is locked: the item opens when the watch is unlocked.
    case locked
}

struct KeychainWatchStore: WatchSecretStoring {
    static let service = "app.localgatekeys.watch.codes"
    static let account = "pinned"
    static let pendingAccount = "pinned.pending"

    private enum PendingState: Equatable { case clear, pending, locked, uncertain }

    /// The watch's codes Keychain group from Info.plist, or nil when it is missing or not expanded (unsigned
    /// builds, tests).
    static var codesAccessGroup: String? {
        guard let g = Bundle.main.object(forInfoDictionaryKey: "LGKWatchCodesKeychainGroup") as? String,
              !g.isEmpty, !g.hasPrefix("."), !g.contains("$(") else { return nil }
        return g
    }

    /// Before the complication, the watch app kept codes in its default bundle group. A new copy in the shared
    /// group must not leave that older item behind, where a later read could migrate it back after a Forget.
    static func legacyApplicationAccessGroup(codesGroup: String?, bundleIdentifier: String?) -> String? {
        guard let codesGroup, let separator = codesGroup.firstIndex(of: "."),
              let bundleIdentifier, !bundleIdentifier.isEmpty else { return nil }
        let teamPrefix = codesGroup[..<separator]
        let legacy = "\(teamPrefix).\(bundleIdentifier)"
        return legacy == codesGroup ? nil : legacy
    }

    private var legacyApplicationAccessGroup: String? {
        Self.legacyApplicationAccessGroup(codesGroup: accessGroup,
                                          bundleIdentifier: Bundle.main.bundleIdentifier)
    }

    /// The group the item is stored in and read from. nil: the app's own default group, as before the
    /// complication (which then shows nothing: it is entitled to the codes group only).
    let accessGroup: String?

    init(accessGroup: String? = KeychainWatchStore.codesAccessGroup) {
        self.accessGroup = accessGroup
    }

    /// The item in `group`, or in every group the caller is entitled to when `group` is nil.
    private func query(group: String?, account: String? = nil) -> [String: Any] {
        var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: Self.service,
                                kSecAttrAccount as String: account ?? Self.account]
        if let group { q[kSecAttrAccessGroup as String] = group }
        return q
    }

    private func read(group: String?) -> WatchKeychainRead {
        var q = query(group: group)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        if status == errSecInteractionNotAllowed { return .locked }
        guard status == errSecSuccess, let data = out as? Data,
              case .replace(let codes)? = try? WatchMessage.decode(data) else { return .nothing }
        return .codes(codes)
    }

    /// The app's read. A copy that a build before the complication left in the app's default group is moved
    /// into the codes group once, so the complication can show it. Never called by the complication.
    func load() -> [WatchCode] {
        guard pendingState(group: accessGroup) == .clear else { return [] }
        guard let group = accessGroup else {
            if case .codes(let codes) = read(group: nil) { return codes }
            return []
        }
        switch read(group: group) {
        case .codes(let codes):
            // Retry an interrupted legacy cleanup under the pending marker before declaring migration complete.
            if case .codes = read(group: legacyApplicationAccessGroup) {
                guard (try? apply(.replace(codes))) != nil else { return [] }
            }
            return codes
        case .locked:
            return []
        case .nothing:
            guard case .codes(let legacy) = read(group: legacyApplicationAccessGroup) else { return [] }
            // Migrate atomically. The pending marker hides both copies if writing or removing the old item fails.
            guard (try? apply(.replace(legacy))) != nil else { return [] }
            return legacy
        }
    }

    func apply(_ message: WatchMessage) throws {
        do {
            try writePendingMarker()
        } catch {
            // If even the independent, nonsecret marker cannot be made durable, revoke any old copy we can.
            // The marker is the normal protection against a failed deletion; this fallback covers marker failure.
            try? deleteCodeItems()
            throw error
        }
        switch message {
        case .forget:
            try deleteCodeItems()
        case .replace(let codes) where codes.isEmpty:
            try deleteCodeItems()
        case .replace(let codes):
            let data = try WatchMessage.replace(codes).encoded()
            try writeCodeItem(data)
            try deleteLegacyCodeItem()
        }
        try clearPendingMarker()
    }

    /// An interrupted or failed write hides the old Keychain item from both the app and complication.
    func requiresRefresh() -> Bool { pendingState(group: accessGroup) != .clear }

    /// Every copy, in the codes group and in the app's default group (an old build's copy). The complication
    /// reads the same group; the marker remains if clearing the secret item fails.
    func removeAll() { try? apply(.forget) }

    /// The complication's read (it never writes, moves or deletes anything): the pinned codes valid at `now`, in
    /// pin order, at most `PinnedCodeStore.maxShown`. Without a usable codes group: nothing.
    func codes(at now: Date) -> WatchKeychainRead {
        guard let group = accessGroup else { return .nothing }
        switch pendingState(group: group) {
        case .clear: break
        case .locked: return .locked
        case .pending, .uncertain: return .nothing
        }
        let found = read(group: group)
        guard case .codes(let all) = found else { return found }
        let t = now.timeIntervalSince1970
        guard t.isFinite, t >= 0, t < 1e15 else { return .nothing }
        let valid = all.filter { $0.period > 0 && $0.current(at: Int64(t)) != nil }
        return valid.isEmpty ? .nothing : .codes(Array(valid.prefix(PinnedCodeStore.maxShown)))
    }

    private func pendingState(group: String?) -> PendingState {
        var q = query(group: group, account: Self.pendingAccount)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        if status == errSecItemNotFound { return .clear }
        if status == errSecInteractionNotAllowed { return .locked }
        guard status == errSecSuccess, (out as? Data) == Data([1]) else { return .uncertain }
        return .pending
    }

    private func writePendingMarker() throws {
        let q = query(group: accessGroup, account: Self.pendingAccount)
        // This contains no secret. It must remain readable by the complication while the watch is locked so a
        // failed write cannot make the previous code item visible again on unlock.
        let value: [String: Any] = [kSecValueData as String: Data([1]),
                                    kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        let updated = SecItemUpdate(q as CFDictionary, value as CFDictionary)
        if updated == errSecSuccess { return }
        guard updated == errSecItemNotFound else { throw keychainError(updated) }
        var add = q
        add[kSecValueData as String] = Data([1])
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let inserted = SecItemAdd(add as CFDictionary, nil)
        if inserted == errSecSuccess { return }
        if inserted == errSecDuplicateItem {
            let retry = SecItemUpdate(q as CFDictionary, value as CFDictionary)
            if retry == errSecSuccess { return }
            throw keychainError(retry)
        }
        throw keychainError(inserted)
    }

    private func clearPendingMarker() throws {
        let status = SecItemDelete(query(group: accessGroup, account: Self.pendingAccount) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw keychainError(status) }
    }

    private func writeCodeItem(_ data: Data) throws {
        let q = query(group: accessGroup)
        let value: [String: Any] = [kSecValueData as String: data]
        let updated = SecItemUpdate(q as CFDictionary, value as CFDictionary)
        if updated == errSecSuccess { return }
        guard updated == errSecItemNotFound else { throw keychainError(updated) }
        var add = q
        add[kSecValueData as String] = data
        // The wrist-detection passcode lock guards codes: locked watch, unreadable item.
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let inserted = SecItemAdd(add as CFDictionary, nil)
        if inserted == errSecSuccess { return }
        if inserted == errSecDuplicateItem {
            let retry = SecItemUpdate(q as CFDictionary, value as CFDictionary)
            if retry == errSecSuccess { return }
            throw keychainError(retry)
        }
        throw keychainError(inserted)
    }

    private func deleteCodeItems() throws {
        let status = SecItemDelete(query(group: nil) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw keychainError(status) }
    }

    private func deleteLegacyCodeItem() throws {
        guard let group = legacyApplicationAccessGroup else { return }
        let status = SecItemDelete(query(group: group) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw keychainError(status) }
    }

    private func keychainError(_ status: OSStatus) -> NSError {
        NSError(domain: NSOSStatusErrorDomain, code: Int(status))
    }
}

/// Applies a message from the iPhone: `replace` stores exactly the pinned set (an unpinned code is gone),
/// `forget` deletes everything. A malformed message changes nothing. `lastSequence` is the send order of the last
/// message applied (updated here, `WatchMessage.ordering`): a code update not newer than it is ignored, so one
/// that lands after a later Forget on lock never brings the codes back; a forget is always applied.
enum WatchInbox {
    static func apply(_ userInfo: [String: Any], to store: any WatchSecretStoring,
                      lastSequence: inout Int64?, now: Date = Date(),
                      onPersistenceFailure: () -> Void = {}) -> [WatchCode]? {
        guard let decoded = try? WatchMessage.sequenced(from: userInfo) else { return nil }
        let order = WatchMessage.ordering(of: decoded.message, sequence: decoded.sequence,
                                          lastApplied: lastSequence, now: now)
        lastSequence = order.lastApplied
        guard order.apply else { return nil }
        switch decoded.message {
        case .forget:
            do { try store.apply(.forget) } catch { onPersistenceFailure(); return [] }
            return []
        case .replace(let codes):
            do { try store.apply(.replace(codes)) } catch { onPersistenceFailure(); return [] }
            return codes
        }
    }
}
