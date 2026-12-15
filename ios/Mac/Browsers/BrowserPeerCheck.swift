import Foundation
import Darwin
import Security
import os

/// Who is on `browser.sock`: only this app's `lgk-native-host` (signed by this app's team) is admitted; its parent
/// chain is then searched for a browser signed by Google, Microsoft, Mozilla, Brave, Vivaldi or Opera. Fails closed (unsigned build, no team,
/// no audit token). Debug builds only: `LGKBrowserPeerCheckDisabled` (environment or user default) admits every peer,
/// because an unsigned build cannot pass the own-host requirement.
enum BrowserPeerCheck {
    /// Each browser's signing identifier and team; the host's direct parent must meet one of them (Chrome, Edge and
    /// Firefox start native hosts from the main browser process).
    static let browsers: [(browser: MacBrowser, identifier: String, team: String)] = [
        (.chrome, "com.google.Chrome", "EQHXZ8M8AV"),
        (.chromeBeta, "com.google.Chrome.beta", "EQHXZ8M8AV"),
        (.edge, "com.microsoft.edgemac", "UBF8T346G9"),
        (.firefox, "org.mozilla.firefox", "43AQ936H96"),
        (.brave, "com.brave.Browser", "KL8N8XSYF4"),
        (.vivaldi, "com.vivaldi.Vivaldi", "4XF3XNRN6Y"),
        (.opera, "com.operasoftware.Opera", "A2P9LX4JPN"),
    ]

    /// The system checks, injectable for tests.
    struct Checks: Sendable {
        var isOwnHost: @Sendable (AgentPeer) -> Bool
        /// The process meets `anchor apple generic`, leaf OU `team` and `identifier`.
        var signed: @Sendable (_ pid: Int32, _ identifier: String, _ team: String) -> Bool
        /// The process's parent, nil at launchd.
        var parent: @Sendable (_ pid: Int32) -> Int32?

        static let system = Checks(isOwnHost: BrowserPeerCheck.isOwnHost, signed: BrowserPeerCheck.signed,
                                   parent: BrowserPeerCheck.parent)
    }

    /// `<app bundle id>.nativehost` (project.yml: `$(BUNDLE_PREFIX).app.nativehost`).
    static var hostID: String? { Bundle.main.bundleIdentifier.map { $0 + ".nativehost" } }

    private static let log = Logger(subsystem: "app.localgatekeys", category: "browser")

    static var checkDisabled: Bool {
        #if DEBUG
        let disabled = ProcessInfo.processInfo.environment["LGKBrowserPeerCheckDisabled"] != nil
            || UserDefaults.standard.bool(forKey: "LGKBrowserPeerCheckDisabled")
        if disabled { log.warning("LGKBrowserPeerCheckDisabled: browser.sock admits every peer (Debug only)") }
        return disabled
        #else
        return false
        #endif
    }

    /// The `browser.sock` admission check.
    static func admits(_ peer: AgentPeer) -> Bool { checkDisabled || isOwnHost(peer) }

    /// Computed once per connection (`AgentLineServer` serves one request per connection).
    static func peer(_ peer: AgentPeer, checks: Checks = .system, disabled: Bool = checkDisabled) -> BrowserPeer {
        let own = checks.isOwnHost(peer)
        let none = BrowserPeer(isOwnHost: own, browser: nil, browserVerified: false)
        guard own || disabled, let pid = peer.pid, let parent = peer.parentPid, parent > 1,
              let match = browsers.first(where: { checks.signed(parent, $0.identifier, $0.team) }),
              checks.parent(pid) == parent   // the parent did not change (exit and pid reuse) during the check
        else {
            // Debug opt-out: local development without a signed browser parent reaches the broker.
            return disabled ? BrowserPeer(isOwnHost: own, browser: nil, browserVerified: true) : none
        }
        return BrowserPeer(isOwnHost: own, browser: match.browser, browserVerified: true)
    }

    // MARK: System checks

    private static func isSafe(_ text: String) -> Bool {
        !text.isEmpty && text.allSatisfy { $0.isLetter || $0.isNumber || $0 == "." || $0 == "-" }
    }

    private static func requirement(team: String, identifier: String? = nil) -> SecRequirement? {
        guard isSafe(team), identifier.map(isSafe) ?? true else { return nil }
        var text = "anchor apple generic and certificate leaf[subject.OU] = \"\(team)\""
        if let identifier { text += " and identifier \"\(identifier)\"" }
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess else { return nil }
        return requirement
    }

    private static func code(_ attributes: [String: Any]) -> SecCode? {
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, [], &code) == errSecSuccess else { return nil }
        return code
    }

    static func isOwnHost(_ peer: AgentPeer) -> Bool {
        guard let token = peer.auditToken, let team = AgentPeerCheck.ownTeam, let id = hostID,
              let requirement = requirement(team: team, identifier: id),
              let code = code([kSecGuestAttributeAudit as String: token]) else { return false }
        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
    }

    static func signed(_ pid: Int32, _ identifier: String, _ team: String) -> Bool {
        guard let requirement = requirement(team: team, identifier: identifier),
              let code = code([kSecGuestAttributePid as String: NSNumber(value: pid)]) else { return false }
        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
    }

    static func parent(_ pid: Int32) -> Int32? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size, info.pbi_ppid > 1 else { return nil }
        return Int32(info.pbi_ppid)
    }
}
