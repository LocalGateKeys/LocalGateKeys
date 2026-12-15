import Foundation
import Darwin
import LGKCore

// `lgk-native-host` in LocalGateKeys.app/Contents/MacOS: the native-messaging host the Chrome, Edge and Firefox
// extension starts. It reads length-prefixed JSON frames on stdin (LGKCore `NativeFrame`), adds the calling
// extension as "caller" and forwards each request to the app over `browser.sock` in the app group (one JSON line
// each way), then writes the reply frame. It reads no vault file, never logs a request body and opens no network port.

#if DEBUG
let debugIDs = true
#else
let debugIDs = false
#endif

/// `<app group container>/browser.sock` (the group from the Info.plist embedded in this binary, project.yml:
/// `LGKAppGroup`). Debug builds take `LGK_NATIVE_SOCKET` instead (tests).
func socketPath() -> String? {
    #if DEBUG
    if let path = ProcessInfo.processInfo.environment["LGK_NATIVE_SOCKET"], !path.isEmpty { return path }
    #endif
    guard let group = Bundle.main.object(forInfoDictionaryKey: "LGKAppGroup") as? String, !group.isEmpty else { return nil }
    if let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) {
        return container.appendingPathComponent("browser.sock", isDirectory: false).path
    }
    guard let entry = getpwuid(getuid()), let home = entry.pointee.pw_dir else { return nil }
    return URL(fileURLWithPath: String(cString: home)).appendingPathComponent("Library/Group Containers/\(group)/browser.sock").path
}

func reply(_ object: [String: JSONValue]) -> Data {
    Data((try? CanonicalJSON.encode(.object(object), dialect: .utf8)) ?? Array(#"{"ok":false}"#.utf8))
}

func failure(_ error: String) -> Data { reply(["ok": .bool(false), "error": .string(error)]) }
let offline = reply(["ok": .bool(false), "error": .string("agent_offline"), "stage": .string("app")])

/// Seconds to wait for the app's reply (an approval takes up to 120 s). Debug builds take `LGK_NATIVE_TIMEOUT` (tests).
let replyTimeout: Int = {
    #if DEBUG
    if let value = ProcessInfo.processInfo.environment["LGK_NATIVE_TIMEOUT"].flatMap(Int.init), value > 0 { return value }
    #endif
    return 120
}()

/// Connects to `path`, giving up after 5 s.
func connectSocket(_ path: String) -> Int32? {
    guard path.utf8.count < 104 else { return nil }
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { return nil }
    var on: Int32 = 1
    _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
    let flags = fcntl(fd, F_GETFL)
    _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
    var address = sockaddr_un()
    address.sun_family = sa_family_t(AF_UNIX)
    address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
    let bytes = Array(path.utf8)
    withUnsafeMutableBytes(of: &address.sun_path) { raw in
        for (i, byte) in bytes.enumerated() where i < raw.count - 1 { raw[i] = byte }
    }
    var result = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
    }
    if result != 0 && errno == EINPROGRESS {
        var poller = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        var error: Int32 = 0
        var size = socklen_t(MemoryLayout<Int32>.size)
        if poll(&poller, 1, 5000) == 1, getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) == 0, error == 0 { result = 0 }
    }
    guard result == 0 else { close(fd); return nil }
    _ = fcntl(fd, F_SETFL, flags & ~O_NONBLOCK)
    var timeout = timeval(tv_sec: replyTimeout, tv_usec: 0)
    _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
    _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
    return fd
}

/// One request over `browser.sock`; the reply as it goes to the browser.
func forward(_ request: [String: JSONValue], path: String?) -> Data {
    guard let path, let fd = connectSocket(path) else { return offline }
    defer { close(fd) }
    guard let encoded = try? CanonicalJSON.encode(.object(request), dialect: .utf8) else { return failure("bad_request") }
    let line = encoded + [0x0A]
    var sent = 0
    while sent < line.count {
        let n = line.withUnsafeBytes { write(fd, $0.baseAddress! + sent, line.count - sent) }
        if n < 0 && errno == EINTR { continue }
        if n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) { return failure("timeout") }
        guard n > 0 else { return offline }
        sent += n
    }
    var answer: [UInt8] = []
    var chunk = [UInt8](repeating: 0, count: 64 * 1024)
    while true {
        let n = chunk.withUnsafeMutableBytes { read(fd, $0.baseAddress!, $0.count) }
        if n < 0 && errno == EINTR { continue }
        if n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) { return failure("timeout") }
        guard n >= 0 else { return offline }
        if n == 0 { break }
        if let newline = chunk[0..<n].firstIndex(of: 0x0A) { answer += chunk[0..<newline]; break }
        answer += chunk[0..<n]
        if answer.count > NativeFrame.maxLength { return failure("response_too_large") }
    }
    if answer.count > NativeFrame.maxLength { return failure("response_too_large") }
    guard case .object? = try? CanonicalJSON.parse(answer) else { return offline }
    return Data(answer)
}

signal(SIGPIPE, SIG_IGN)   // the browser closed its pipe: the write fails and the host exits
let output = FileHandle.standardOutput
guard let caller = HostCaller.caller(argv: CommandLine.arguments, debugIDs: debugIDs) else {
    try? NativeFrame.write(failure("caller_not_allowed"), to: output)
    exit(1)
}
let path = socketPath()
do {
    while let frame = try NativeFrame.read(from: FileHandle.standardInput) {
        let answer: Data
        if case .object(var request)? = try? CanonicalJSON.parse(Array(frame)) {
            request["caller"] = .string(caller)
            answer = forward(request, path: path)
        } else {
            answer = failure("bad_request")
        }
        try NativeFrame.write(answer, to: output)
    }
} catch NativeFrame.Error.tooLarge, NativeFrame.Error.truncated {
    try? NativeFrame.write(failure("bad_frame"), to: output)
    exit(1)
} catch {
    exit(1)
}
