import Foundation

/// "What's new" after an update: one sheet per version, shown once after unlock on a device that already had items.
/// A new vault (no items yet) skips it, since the setup pages introduce the app instead.
public enum WhatsNew {
    public struct Item: Equatable, Sendable {
        public let symbol: String
        public let title: String
        public let detail: String
    }

    /// The version these notes describe. Bump it (and `items`) with each release that has something to show.
    public static let version = "1.4"

    public static let title = String(localized: "What's new in LocalGateKeys \(version)")

    public static let items: [Item] = [
        Item(symbol: "lock.shield", title: String(localized: "whatsNew.1.4.masterPassword.title", defaultValue: "Master password"),
             detail: String(localized: "whatsNew.1.4.masterPassword.detail", defaultValue: "LocalGateKeys now opens with a master password you choose, backed by a 24-word recovery phrase. Face ID or Touch ID stays as a shortcut.")),
        Item(symbol: "checkmark.circle", title: String(localized: "whatsNew.1.4.select.title", defaultValue: "Select many items"),
             detail: String(localized: "whatsNew.1.4.select.detail", defaultValue: "Delete, move to a collection, favourite or export many items at once: Select in the Vault.")),
        Item(symbol: "clock.arrow.circlepath", title: String(localized: "whatsNew.1.4.history.title", defaultValue: "Item history"),
             detail: String(localized: "whatsNew.1.4.history.detail", defaultValue: "See and restore earlier versions of an item.")),
        Item(symbol: "hand.raised", title: String(localized: "whatsNew.1.4.rules.title", defaultValue: "Access rules"),
             detail: String(localized: "whatsNew.1.4.rules.detail", defaultValue: "For each login: confirm it's you before revealing or copying, copy only once, or view only.")),
        Item(symbol: "airplane", title: String(localized: "whatsNew.1.4.travel.title", defaultValue: "Travel mode"),
             detail: String(localized: "whatsNew.1.4.travel.detail", defaultValue: "Hide the items you choose from this device until you turn it off.")),
        Item(symbol: "sparkles", title: String(localized: "whatsNew.1.4.cleanup.title", defaultValue: "Clean-up"),
             detail: String(localized: "whatsNew.1.4.cleanup.detail", defaultValue: "Find duplicate logins and merge them, or delete many at once.")),
        Item(symbol: "number", title: String(localized: "whatsNew.1.4.autofill2fa.title", defaultValue: "2FA codes in AutoFill"),
             detail: String(localized: "whatsNew.1.4.autofill2fa.detail", defaultValue: "AutoFill fills 2FA codes, and 2FA setup links open in LocalGateKeys.")),
        Item(symbol: "square.and.arrow.down", title: String(localized: "whatsNew.1.4.import.title", defaultValue: "Better imports"),
             detail: String(localized: "whatsNew.1.4.import.detail", defaultValue: "NordPass, Keeper, Enpass and RoboForm, a choice when one login has different passwords, and Undo this import. Up to 20,000 items, much faster.")),
        Item(symbol: "arrow.triangle.2.circlepath", title: String(localized: "whatsNew.1.4.sync.title", defaultValue: "Sync by name"),
             detail: String(localized: "whatsNew.1.4.sync.detail", defaultValue: "Devices show by name, a device keeps its place when it joins again, and Sync automatically can be turned off. Update LocalGateKeys on all your devices.")),
    ]

    /// Show the sheet now? Not twice for one version, not over the setup pages, not on a vault with no items.
    public static func shouldShow(seen: String, itemCount: Int, setupPagesOpen: Bool) -> Bool {
        seen != version && itemCount > 0 && !setupPagesOpen
    }

    /// A new vault never sees this version's sheet later (it learns the app from the setup pages).
    public static func skipsForever(seen: String, itemCount: Int) -> Bool {
        seen != version && itemCount == 0
    }
}
