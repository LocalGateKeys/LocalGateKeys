import Foundation
import LGKCore

/// `browser.sock` in the app group: `lgk-native-host` forwards each Chrome, Edge or Firefox request here (one JSON line
/// each way, `AgentLineServer` framing). It runs whatever the AI-agents setting; the handler answers for the
/// "Allow browser extensions" setting.
enum MacBrowserSocket {
    typealias Handler = @Sendable ([String: Any], BrowserPeer) -> [String: Any]

    private static let lock = NSLock()
    nonisolated(unsafe) private static var server: AgentLineServer?

    /// Starts listening at `path` (default: the app group's `browser.sock`); stops a server already running. Only
    /// this app's signed `lgk-native-host` is admitted (`BrowserPeerCheck`).
    @discardableResult
    static func start(path: String? = AgentSocketNames.browserURL()?.path,
                      admit: @escaping @Sendable (AgentPeer) -> Bool = BrowserPeerCheck.admits,
                      handler: @escaping Handler) -> AgentSocketServer.Status {
        stop()
        guard let path else { return .unavailable }
        let server = AgentLineServer(label: "app.localgatekeys.browser", admit: admit) { request, peer in
            let answer = handler(request.mapValues(\.anyValue), BrowserPeer(peer))
            return answer.compactMapValues(JSONValue.init(any:))
        }
        lock.lock(); self.server = server; lock.unlock()
        return server.start(path: path)
    }

    static func stop() {
        lock.lock(); let running = server; server = nil; lock.unlock()
        running?.stop()
    }
}

extension JSONValue {
    /// Foundation types: `NSNull`, `Bool`, `Int64`, `Double`, `String`, arrays and dictionaries.
    var anyValue: Any {
        switch self {
        case .null: return NSNull()
        case .bool(let value): return value
        case .int(let value): return value
        case .float(let value): return value
        case .string(let value): return value
        case .array(let values): return values.map(\.anyValue)
        case .object(let values): return values.mapValues(\.anyValue)
        }
    }

    /// nil for a value JSON cannot hold.
    init?(any value: Any) {
        switch value {
        case is NSNull: self = .null
        case let number as NSNumber where CFGetTypeID(number) == CFBooleanGetTypeID(): self = .bool(number.boolValue)
        case let value as Bool: self = .bool(value)
        case let value as Int: self = .int(Int64(value))
        case let value as Int64: self = .int(value)
        case let value as Double: self = .float(value)
        case let value as String: self = .string(value)
        case let values as [Any]: self = .array(values.compactMap(JSONValue.init(any:)))
        case let values as [String: Any]: self = .object(values.compactMapValues(JSONValue.init(any:)))
        default: return nil
        }
    }
}
