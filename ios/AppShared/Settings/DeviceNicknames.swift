import Foundation

/// Nicknames this device gives the other synced devices (design 2026-11-27 B): `[device id: nickname]`, kept on this
/// device only (`AppSettings.deviceNicknames`, per profile). Never synced, never written to the cloud folder, never
/// sent over Wi-Fi. A nickname wins over the name the device sends; a blank one clears it.
public enum DeviceNicknames {
    /// The name rules of `check_device_name`: 1..64 UTF-8 bytes, no character below U+0020, no U+007F.
    public static let maxBytes = 64

    public enum Check: Equatable {
        /// Blank after trimming: drop the nickname (the device's own name shows again).
        case clear
        /// The trimmed nickname to store.
        case valid(String)
        /// Too long or holds a control character: nothing is stored.
        case invalid
    }

    public static func check(_ raw: String) -> Check {
        let name = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if name.isEmpty { return .clear }
        if name.utf8.count > maxBytes { return .invalid }
        if name.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F }) { return .invalid }
        return .valid(name)
    }

    /// `map` with `raw` applied for `id` (set, or removed when blank); nil when `raw` is invalid.
    public static func applying(_ raw: String, for id: String, to map: [String: String]) -> [String: String]? {
        var out = map
        switch check(raw) {
        case .clear: out[id] = nil
        case .valid(let name): out[id] = name
        case .invalid: return nil
        }
        return out
    }

    /// What to show for device `id`: its nickname, else the name it sent, else `fallback`.
    public static func displayName(id: String, sent: String?, nicknames: [String: String], fallback: String? = nil) -> String? {
        if let nick = nicknames[id], !nick.isEmpty { return nick }
        if let sent, !sent.isEmpty { return sent }
        return fallback
    }
}
