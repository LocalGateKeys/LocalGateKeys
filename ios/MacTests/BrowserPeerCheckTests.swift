import Darwin
import XCTest
import LGKCore
@testable import AppSharedMac

final class BrowserPeerCheckTests: XCTestCase {
    /// Host pid 100, parent 101, grandparent 102; `signers` maps a pid to its (identifier, team).
    private func checks(own: Bool, signers: [Int32: (String, String)], parentNow: Int32 = 101) -> BrowserPeerCheck.Checks {
        BrowserPeerCheck.Checks(isOwnHost: { _ in own },
                                signed: { pid, id, team in signers[pid].map { $0 == (id, team) } ?? false },
                                parent: { $0 == 100 ? parentNow : ($0 == 101 ? 102 : nil) })
    }

    private let host = AgentPeer(pid: 100, path: "/x/lgk-native-host", parentPath: nil, parentPid: 101, auditToken: nil)

    private func peer(own: Bool = true, _ signers: [Int32: (String, String)], parentNow: Int32 = 101) -> BrowserPeer {
        BrowserPeerCheck.peer(host, checks: checks(own: own, signers: signers, parentNow: parentNow), disabled: false)
    }

    @MainActor
    func testUnsignedParentGetsOnlyPing() async {
        let peer = peer([:])
        XCTAssertEqual(peer, BrowserPeer(isOwnHost: true, browser: nil, browserVerified: false))
        let vault = FakeBrowserVault()
        vault.items = [FakeBrowserVault.login("a", url: BrokerTest.origin)]
        let broker = MacBrowserBroker(vault: vault, ui: FakeBrowserPrompt(), settings: { true }, version: "1")
        let ping = await broker.dispatch(["action": "ping"], peer: peer)
        XCTAssertEqual(ping["ok"] as? Bool, true)
        let begin = await broker.dispatch(BrokerTest.request("begin_browser", ["user_gesture": true]), peer: peer)
        XCTAssertEqual(begin["error"] as? String, "caller_not_browser")
        XCTAssertEqual(begin["stage"] as? String, "peer")
    }

    func testDisabledCheckTreatsPeerAsBrowser() {
        let peer = BrowserPeerCheck.peer(host, checks: checks(own: false, signers: [:]), disabled: true)
        XCTAssertTrue(peer.browserVerified)
    }

    func testGoogleSignedParentVerifies() {
        XCTAssertEqual(peer([101: ("com.google.Chrome", "EQHXZ8M8AV")]),
                       BrowserPeer(isOwnHost: true, browser: .chrome, browserVerified: true))
        XCTAssertEqual(peer([101: ("com.google.Chrome.beta", "EQHXZ8M8AV")]).browser, .chromeBeta)
        XCTAssertEqual(peer([101: ("com.microsoft.edgemac", "UBF8T346G9")]).browser, .edge)
        XCTAssertEqual(peer([101: ("org.mozilla.firefox", "43AQ936H96")]).browser, .firefox)
        XCTAssertEqual(peer([101: ("com.brave.Browser", "KL8N8XSYF4")]).browser, .brave)
        XCTAssertEqual(peer([101: ("com.vivaldi.Vivaldi", "4XF3XNRN6Y")]).browser, .vivaldi)
        XCTAssertEqual(peer([101: ("com.operasoftware.Opera", "A2P9LX4JPN")]).browser, .opera)
        // A browser parent does not help a peer that is not our host.
        XCTAssertEqual(peer(own: false, [101: ("com.google.Chrome", "EQHXZ8M8AV")]),
                       BrowserPeer(isOwnHost: false, browser: nil, browserVerified: false))
    }

    func testGrandparentBrowserBehindOtherParentNotVerified() {
        XCTAssertFalse(peer([102: ("com.google.Chrome", "EQHXZ8M8AV")]).browserVerified)
    }

    func testRightTeamOtherProgramNotVerified() {
        XCTAssertFalse(peer([101: ("com.google.drivefs", "EQHXZ8M8AV")]).browserVerified)
        XCTAssertFalse(peer([101: ("com.microsoft.VSCode", "UBF8T346G9")]).browserVerified)
        XCTAssertFalse(peer([101: ("org.mozilla.thunderbird", "43AQ936H96")]).browserVerified)
    }

    func testParentChangedDuringCheckNotVerified() {
        XCTAssertFalse(peer([101: ("com.google.Chrome", "EQHXZ8M8AV")], parentNow: 1).browserVerified)
    }

    func testThisProcessIsNotOurHost() {
        let me = AgentPeer(pid: getpid(), path: nil, parentPath: nil, auditToken: nil)
        XCTAssertFalse(BrowserPeerCheck.isOwnHost(me))
    }

    /// A program that is not our signed host (this test process) connects and gets no byte back.
    func testForeignSocketPeerRejected() throws {
        guard !BrowserPeerCheck.checkDisabled else { throw XCTSkip("LGKBrowserPeerCheckDisabled is set") }
        let dir = URL(fileURLWithPath: "/tmp").appendingPathComponent("lgkp-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { MacBrowserSocket.stop(); try? FileManager.default.removeItem(at: dir) }
        let path = dir.appendingPathComponent("browser.sock").path
        XCTAssertEqual(MacBrowserSocket.start(path: path, handler: BrokerTest.pingOnly(version: "1") { false }), .running)

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(fd, 0)
        defer { close(fd) }
        var timeout = timeval(tv_sec: 5, tv_usec: 0)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        var address = AgentLineServer.address(path)
        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        XCTAssertEqual(connected, 0)
        let line = Array(#"{"action":"ping"}"#.utf8) + [0x0A]
        _ = line.withUnsafeBytes { write(fd, $0.baseAddress!, line.count) }
        var got: [UInt8] = []
        var chunk = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = chunk.withUnsafeMutableBytes { read(fd, $0.baseAddress!, $0.count) }
            if n <= 0 { break }
            got += chunk[0..<n]
        }
        XCTAssertEqual(got, [], "a program that is not our host gets no reply")
    }
}
