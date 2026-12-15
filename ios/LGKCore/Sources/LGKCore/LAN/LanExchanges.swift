import Foundation

/// At most one Wi-Fi exchange at a time per pair of devices (desktop `lan_sync.PeerExchanges`, 2026-11-21).
///
/// Two exchanges in opposite directions at once let a view built before a save arrive after a newer generation of the
/// same device was seen, which reads as a rollback. So, per (own id, peer id): while this device's own exchange with a
/// peer is in flight it answers that peer's requests with `error` `busy`, and while it serves a peer (a request within
/// `serveQuietSeconds`) it starts none to it (the run is skipped; the next scheduled one goes ahead). A new initiator ends
/// its run quietly on `busy`; an older build reports "refused" once. Thread-safe.
public final class LanExchanges: @unchecked Sendable {
    /// The `error` reason sent while this device's own exchange with the requesting peer is in flight.
    public static let busyReason = "busy"
    /// After serving a peer's request, no own exchange with it starts for this long (desktop `SERVE_QUIET_SECONDS`).
    public static let serveQuietSeconds: Double = 10
    /// The process-wide record (keys include the own device id).
    public static let shared = LanExchanges()

    private let lock = NSLock()
    private var flight: Set<String> = []
    private var served: [String: Double] = [:]
    private let monotonic: @Sendable () -> Double
    private let quiet: Double

    public init(quietSeconds: Double = LanExchanges.serveQuietSeconds,
                monotonic: @escaping @Sendable () -> Double = { ProcessInfo.processInfo.systemUptime }) {
        self.quiet = quietSeconds; self.monotonic = monotonic
    }

    private func key(_ own: String, _ peer: String) -> String { own + "\u{0}" + peer }

    /// Starts this device's own exchange with `peer`; false (skip the run) while one is in flight or `peer` was served
    /// within the quiet time.
    public func begin(own: String, peer: String) -> Bool {
        let k = key(own, peer)
        return lock.withLock {
            if flight.contains(k) { return false }
            if let last = served[k], monotonic() - last < quiet { return false }
            flight.insert(k)
            return true
        }
    }

    public func end(own: String, peer: String) { _ = lock.withLock { flight.remove(key(own, peer)) } }

    /// Notes a request from `peer`; false when this device's own exchange with it is in flight (answer `busy`).
    public func serve(own: String, peer: String) -> Bool {
        let k = key(own, peer)
        return lock.withLock {
            if flight.contains(k) { return false }
            served[k] = monotonic()
            if served.count > 4 * LanPeers.maxPeers, let oldest = served.min(by: { $0.value < $1.value })?.key {
                served.removeValue(forKey: oldest)
            }
            return true
        }
    }

    /// Forgets every serve time (tests).
    public func reset() { lock.withLock { flight.removeAll(); served.removeAll() } }
}
