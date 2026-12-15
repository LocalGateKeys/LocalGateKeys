import Foundation

/// The words of the duress password (sub-plan 08; Android `DuressText`, same English so the translations carry
/// over). Nothing here ever says "decoy".
public enum DuressText {
    public static let generic = String(localized: "Couldn't save the change. Try again later.")
    public static let section = String(localized: "Duress password")
    /// UX 2026-11: "master password" as on the Mac, and the device's own biometry (Face ID, Touch ID or Optic ID).
    public static var note: String {
        #if os(iOS)
        let name = Biometry.current.name
        #else
        let name = "Touch ID"
        #endif
        return String(localized: "A second master password for when someone forces you to unlock. It opens a separate vault with a few sample items. After it is used, this vault refuses its master password, \(name) unlock and the recovery phrase for the hours you choose.")
    }
    public static let statusOff = String(localized: "Not set up.")
    public static let setUp = String(localized: "Set up")
    public static let password = String(localized: "Duress password")
    public static let confirm = String(localized: "Repeat duress password")
    public static let current = String(localized: "Current master password")
    public static let hoursLabel = String(localized: "Hours to refuse the master password")
    public static let removeTitle = String(localized: "Remove the duress password?")
    public static let removeText = String(localized: "The second vault it opens is deleted. This cannot be undone.")
    public static let remove = String(localized: "Remove duress password")
    public static let removed = String(localized: "Duress password removed.")
    public static let needsAppPassword = String(localized: "Set up the master password first: the duress password is a second master password.")
    public static let proOnly = String(localized: "The duress password needs LocalGateKeys Pro.")
    public static let unavailable = String(localized: "This is not available right now.")

    /// UX audit 2026-11-18 #20: a picker choice in plain words ("1 hour", "12 hours", "1 day", "3 days", "1 week")
    /// instead of a bare number of hours. The stored value stays the number of hours.
    public static func duration(hours: Int) -> String {
        if hours == 168 { return String(localized: "1 week") }
        if hours >= 24, hours % 24 == 0 {
            let days = hours / 24
            return days == 1 ? String(localized: "1 day") : String(localized: "\(days) days")
        }
        return hours == 1 ? String(localized: "1 hour") : String(localized: "\(hours) hours")
    }

    /// The last check before a duress password is saved (UX audit #20): what typing it does, in plain words.
    public static let confirmTitle = String(localized: "duress.confirmTitle", defaultValue: "Set up the duress password?")
    public static func confirmText(hours: Int) -> String {
        let span = duration(hours: hours)
        return String(localized: "duress.confirmText", defaultValue: "If you or anyone types this password, your real vault stays closed for \(span), even with your recovery phrase. Only set it up if you need it.")
    }

    /// "Set up. ... for N hours." (Settings, real vault only).
    public static func statusOn(hours: Int) -> String {
        String(localized: "Set up. After the duress password is used, your vault refuses its master password for \(hours) hours.")
    }

    public static func message(_ e: DuressError) -> String {
        switch e.code {
        case "same": String(localized: "The duress password must be different from your master password.")
        case "close": String(localized: "The duress password is too close to your master password. Change more than one character.")
        case "near_duress": String(localized: "This master password is too close to your duress password. Choose one that differs in more than one character.")
        case "mismatch": String(localized: "The duress passwords do not match.")
        case "hours": String(localized: "Choose between \(PhoneDuress.minHours) and \(PhoneDuress.maxHours) hours.")
        case "exists": String(localized: "A duress password is already set up. Remove it first.")
        case "needs_password": needsAppPassword
        case "pro": proOnly
        case "unavailable": unavailable
        default: generic
        }
    }
}
