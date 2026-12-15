import Foundation
import Darwin

// Registers the native-messaging host (`lgk-native-host`) with the browsers that have a profile on this Mac: one
// manifest file `com.localgatekeys.app.json` in each browser's NativeMessagingHosts directory. A browser that is not
// installed (its support folder is missing) is left alone and its directory is not created. The Mac sandbox allows
// writes to exactly these seven directories (Mac.entitlements).

enum MacBrowser: String, CaseIterable {
    case chrome, chromeBeta, edge, firefox, brave, vivaldi, opera

    /// Home-relative.
    var manifestDirectory: String {
        switch self {
        case .chrome: "Library/Application Support/Google/Chrome/NativeMessagingHosts"
        case .chromeBeta: "Library/Application Support/Google/Chrome Beta/NativeMessagingHosts"
        case .edge: "Library/Application Support/Microsoft Edge/NativeMessagingHosts"
        case .firefox: "Library/Application Support/Mozilla/NativeMessagingHosts"
        // Brave, Vivaldi and Opera install the Chrome Web Store extension (Chrome id).
        case .brave: "Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts"
        case .vivaldi: "Library/Application Support/Vivaldi/NativeMessagingHosts"
        case .opera: "Library/Application Support/com.operasoftware.Opera/NativeMessagingHosts"
        }
    }

    var isFirefox: Bool { self == .firefox }
}

struct BrowserManifestRegistrar {
    enum Status: Equatable {
        /// The browser has no support folder on this Mac.
        case notInstalled
        /// The manifest is there and names this app's host.
        case registered
        /// A manifest is there but differs (another path, other origins).
        case stale
        /// The browser is installed and has no manifest.
        case missing
        case failed(String)
    }

    static let hostName = "com.localgatekeys.app"
    static let fileName = "com.localgatekeys.app.json"
    static let chromeOrigin = "chrome-extension://fcilinmkccknaoeobcdnploacggajbdg/"
    static let edgeOrigin = "chrome-extension://oclkjglnfefdmhddgicmbadaoehakbjj/"
    static let developerOrigin = "chrome-extension://hojebpmbiibhbhhkohgongojilojijmb/"
    static let firefoxID = "localgatekeys@localgatekeys.app"
    /// Settings › Allow browser extensions (default on).
    static let enabledKey = "browserExtensionsEnabled"

    let home: URL
    let hostPath: String
    let debugIDs: Bool

    /// The user's real home folder (the sandbox container's `NSHomeDirectory()` is not it).
    static func realHome() -> URL {
        if let entry = getpwuid(getuid()), let dir = entry.pointee.pw_dir { return URL(fileURLWithPath: String(cString: dir)) }
        return URL(fileURLWithPath: NSHomeDirectory())
    }

    /// The setting, read from the standard defaults.
    static var isEnabled: Bool {
        get { UserDefaults.standard.object(forKey: enabledKey) as? Bool ?? true }
        set { UserDefaults.standard.set(newValue, forKey: enabledKey) }
    }

    /// The registrar for the running app: the host inside this bundle, the developer id in debug builds only.
    static func forRunningApp() -> BrowserManifestRegistrar {
        #if DEBUG
        let debug = true
        #else
        let debug = false
        #endif
        return BrowserManifestRegistrar(
            home: realHome(), hostPath: Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/lgk-native-host").path,
            debugIDs: debug)
    }

    func status() -> [MacBrowser: Status] {
        Dictionary(uniqueKeysWithValues: MacBrowser.allCases.map { ($0, status(of: $0)) })
    }

    /// Writes or repairs the manifest for every installed browser.
    @discardableResult
    func install() -> [MacBrowser: Status] {
        var result: [MacBrowser: Status] = [:]
        for browser in MacBrowser.allCases {
            let current = status(of: browser)
            switch current {
            case .missing, .stale:
                do {
                    try FileManager.default.createDirectory(at: directory(of: browser), withIntermediateDirectories: true)
                    try write(browser)
                    result[browser] = .registered
                } catch {
                    result[browser] = .failed(error.localizedDescription)
                }
            default:
                result[browser] = current
            }
        }
        return result
    }

    /// Deletes our manifest from every browser; other files stay.
    func remove() {
        for browser in MacBrowser.allCases {
            try? FileManager.default.removeItem(at: file(of: browser))
        }
    }

    // MARK: - Files

    private func directory(of browser: MacBrowser) -> URL {
        home.appendingPathComponent(browser.manifestDirectory, isDirectory: true)
    }

    private func file(of browser: MacBrowser) -> URL {
        directory(of: browser).appendingPathComponent(Self.fileName)
    }

    private func status(of browser: MacBrowser) -> Status {
        var isDirectory: ObjCBool = false
        let supportFolder = directory(of: browser).deletingLastPathComponent()
        guard FileManager.default.fileExists(atPath: supportFolder.path, isDirectory: &isDirectory), isDirectory.boolValue else {
            return .notInstalled
        }
        guard let data = try? Data(contentsOf: file(of: browser)) else { return .missing }
        guard let found = try? JSONSerialization.jsonObject(with: data) as? NSDictionary,
              found == (manifest(for: browser) as NSDictionary) else { return .stale }
        return .registered
    }

    private func manifest(for browser: MacBrowser) -> [String: Any] {
        var manifest: [String: Any] = ["name": Self.hostName, "description": "LocalGateKeys", "path": hostPath, "type": "stdio"]
        if browser.isFirefox {
            manifest["allowed_extensions"] = [Self.firefoxID]
        } else {
            var origins = [browser == .edge ? Self.edgeOrigin : Self.chromeOrigin]
            if debugIDs { origins.append(Self.developerOrigin) }
            manifest["allowed_origins"] = origins
        }
        return manifest
    }

    private func write(_ browser: MacBrowser) throws {
        let data = try JSONSerialization.data(withJSONObject: manifest(for: browser), options: [.prettyPrinted, .sortedKeys])
        let target = file(of: browser)
        let temp = directory(of: browser).appendingPathComponent(".\(Self.fileName).tmp")
        try data.write(to: temp)
        do {
            try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: temp.path)
            _ = try FileManager.default.replaceItemAt(target, withItemAt: temp)
        } catch {
            try? FileManager.default.removeItem(at: temp)
            throw error
        }
    }
}
