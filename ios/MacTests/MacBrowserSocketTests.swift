import XCTest
import LGKCore
@testable import AppSharedMac

final class MacBrowserSocketTests: XCTestCase {
    private var directory: URL!

    override func setUpWithError() throws {
        // Short: a Unix socket path must stay under 104 bytes.
        directory = URL(fileURLWithPath: "/tmp").appendingPathComponent("lgkb-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    override func tearDown() {
        MacBrowserSocket.stop()
        try? FileManager.default.removeItem(at: directory)
    }

    private var socketPath: String { directory.appendingPathComponent("browser.sock").path }

    /// `lgk-native-host` next to the test bundle in the build products.
    private func hostURL() throws -> URL {
        let products = Bundle(for: Self.self).bundleURL.deletingLastPathComponent()
        let url = products.appendingPathComponent("lgk-native-host")
        guard FileManager.default.isExecutableFile(atPath: url.path) else {
            // On CI a missing host is a build problem, not a reason to turn the whole suite into skips.
            let env = ProcessInfo.processInfo.environment
            if env["CI"] != nil || env["LGK_REQUIRE_NATIVE_HOST"] != nil {
                XCTFail("lgk-native-host not built next to the test bundle")
                throw CocoaError(.fileNoSuchFile)
            }
            throw XCTSkip("lgk-native-host not built")
        }
        return url
    }

    /// Runs the host with one request frame and returns the reply frames' JSON objects.
    /// Ends `process` after `seconds` so a hanging host fails the test instead of stalling it. The hang is recorded
    /// and asserted by the test itself (XCTFail from the timer could land after the test has ended); cancel the
    /// returned item once the host has exited.
    private func watchdog(_ process: Process, hung: Locked<Bool>, seconds: Double = 10) -> DispatchWorkItem {
        let item = DispatchWorkItem {
            if process.isRunning { hung.set(true); process.terminate() }
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + seconds, execute: item)
        return item
    }

    private func runHost(_ request: String, origin: String = HostCaller.storeOrigins[0],
                         environment: [String: String] = [:]) throws -> [[String: Any]] {
        let process = Process()
        process.executableURL = try hostURL()
        process.arguments = [origin]
        process.environment = ["LGK_NATIVE_SOCKET": socketPath].merging(environment) { $1 }
        let input = Pipe(), output = Pipe()
        process.standardInput = input
        process.standardOutput = output
        try process.run()
        let hung = Locked(false)
        let timer = watchdog(process, hung: hung)
        let body = Data(request.utf8)
        var length = UInt32(body.count)
        input.fileHandleForWriting.write(withUnsafeBytes(of: &length) { Data($0) } + body)
        try input.fileHandleForWriting.close()
        var replies: [[String: Any]] = []
        while let frame = try NativeFrame.read(from: output.fileHandleForReading) {
            replies.append(try XCTUnwrap(JSONSerialization.jsonObject(with: frame) as? [String: Any]))
        }
        process.waitUntilExit()
        timer.cancel()
        XCTAssertFalse(hung.get(), "lgk-native-host did not finish")
        return replies
    }

    func testHostAnswersAgentOfflineWhenNoSocket() throws {
        let replies = try runHost(#"{"action":"ping"}"#)
        XCTAssertEqual(replies.count, 1)
        XCTAssertEqual(replies.first?["ok"] as? Bool, false)
        XCTAssertEqual(replies.first?["error"] as? String, "agent_offline")
        XCTAssertEqual(replies.first?["stage"] as? String, "app")
    }

    func testHostRefusesUnknownCaller() throws {
        let replies = try runHost(#"{"action":"ping"}"#, origin: "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/")
        XCTAssertEqual(replies.first?["error"] as? String, "caller_not_allowed")
    }

    func testHostForwardsWithCallerAndPingAnswers() throws {
        let seen = Locked<[String: Any]>([:])
        let ping = BrokerTest.pingOnly(version: "9.9") { true }
        XCTAssertEqual(MacBrowserSocket.start(path: socketPath, admit: { _ in true }) { request, peer in
            seen.set(request)
            XCTAssertFalse(peer.isOwnHost)
            return ping(request, peer)
        }, .running)
        var info = stat()
        XCTAssertEqual(lstat(socketPath, &info), 0)
        XCTAssertEqual(info.st_mode & 0o777, 0o600)
        let replies = try runHost(#"{"action":"ping"}"#)
        XCTAssertEqual(replies.first?["ok"] as? Bool, true)
        XCTAssertEqual(replies.first?["version"] as? String, "9.9")
        XCTAssertEqual(replies.first?["locked"] as? Bool, true)
        XCTAssertEqual(seen.get()["caller"] as? String, HostCaller.storeOrigins[0])
        XCTAssertEqual(try runHost(#"{"action":"fill"}"#).first?["error"] as? String, "unsupported_action")
    }

    func testOversizeReplyBecomesSmallError() throws {
        let big = String(repeating: "x", count: NativeFrame.maxLength)
        MacBrowserSocket.start(path: socketPath, admit: { _ in true }) { _, _ in ["ok": true, "blob": big] }
        let replies = try runHost(#"{"action":"ping"}"#)
        XCTAssertEqual(replies.count, 1)
        XCTAssertEqual(replies.first?["ok"] as? Bool, false)
        XCTAssertEqual(replies.first?["error"] as? String, "response_too_large")
    }

    func testReplyTimeoutAnswersTimeout() throws {
        MacBrowserSocket.start(path: socketPath, admit: { _ in true }) { _, _ in Thread.sleep(forTimeInterval: 4); return ["ok": true] }
        let replies = try runHost(#"{"action":"ping"}"#, environment: ["LGK_NATIVE_TIMEOUT": "1"])
        XCTAssertEqual(replies.first?["ok"] as? Bool, false)
        XCTAssertEqual(replies.first?["error"] as? String, "timeout")
    }

    func testBadFrameAnswersBeforeExit() throws {
        let process = Process()
        process.executableURL = try hostURL()
        process.arguments = [HostCaller.storeOrigins[0]]
        let input = Pipe(), output = Pipe()
        process.standardInput = input
        process.standardOutput = output
        try process.run()
        let hung = Locked(false)
        let timer = watchdog(process, hung: hung)
        var length = UInt32(NativeFrame.maxLength + 1)
        input.fileHandleForWriting.write(withUnsafeBytes(of: &length) { Data($0) })
        let frame = try XCTUnwrap(NativeFrame.read(from: output.fileHandleForReading))
        let reply = try XCTUnwrap(JSONSerialization.jsonObject(with: frame) as? [String: Any])
        XCTAssertEqual(reply["error"] as? String, "bad_frame")
        process.waitUntilExit()
        timer.cancel()
        XCTAssertFalse(hung.get(), "lgk-native-host did not finish")
        XCTAssertNotEqual(process.terminationStatus, 0)
    }
}

private final class Locked<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T
    init(_ value: T) { self.value = value }
    func get() -> T { lock.lock(); defer { lock.unlock() }; return value }
    func set(_ new: T) { lock.lock(); value = new; lock.unlock() }
}
