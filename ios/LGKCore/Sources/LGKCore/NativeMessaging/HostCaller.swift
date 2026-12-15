import Foundation

/// Who started the native host, from its arguments (the same rules as `native_host._verify_caller`).
/// Chrome and Edge pass the extension's origin as the first argument; Firefox passes the manifest path, then the
/// extension id. Fails closed: no argument, or an origin that is not one of ours.
public enum HostCaller {
    public static let storeOrigins = [
        "chrome-extension://fcilinmkccknaoeobcdnploacggajbdg/",   // Chrome Web Store
        "chrome-extension://oclkjglnfefdmhddgicmbadaoehakbjj/",   // Edge Add-ons
    ]
    /// The unpacked developer extension, accepted only by Debug builds.
    public static let developerOrigin = "chrome-extension://hojebpmbiibhbhhkohgongojilojijmb/"
    public static let firefoxID = "localgatekeys@localgatekeys.app"

    public static func verify(argv: [String], debugIDs: Bool) -> Bool {
        caller(argv: argv, debugIDs: debugIDs) != nil
    }

    /// The extension origin or Firefox id that started the host, nil when the caller is not allowed.
    public static func caller(argv: [String], debugIDs: Bool) -> String? {
        guard argv.count >= 2 else { return nil }
        let allowed = storeOrigins + (debugIDs ? [developerOrigin] : [])
        if allowed.contains(argv[1]) { return argv[1] }
        if argv.count >= 3, argv[2] == firefoxID { return firefoxID }
        return nil
    }
}
