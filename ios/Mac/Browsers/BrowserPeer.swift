import Foundation

/// The program at the other end of a `browser.sock` connection, as far as `BrowserPeerCheck` verified it.
struct BrowserPeer: Equatable, Sendable {
    /// The peer is this app's own `lgk-native-host`, signed by this app's team.
    let isOwnHost: Bool
    /// The browser that started the host.
    let browser: MacBrowser?
    /// `browser` was checked by its code signature (Google, Microsoft or Mozilla).
    let browserVerified: Bool

    init(isOwnHost: Bool, browser: MacBrowser?, browserVerified: Bool) {
        self.isOwnHost = isOwnHost
        self.browser = browser
        self.browserVerified = browserVerified
    }

    init(_ peer: AgentPeer) { self = BrowserPeerCheck.peer(peer) }
}
