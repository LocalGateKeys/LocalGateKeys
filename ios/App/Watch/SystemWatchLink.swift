import Foundation
import WatchConnectivity
import AppShared

/// WatchConnectivity on the iPhone (UX workstream 12). Each message replaces the last: any transfer still
/// queued is cancelled first, so an older set of secrets is never delivered after a newer one (or a forget).
/// `transferUserInfo` delivers once, in order, even when the watch app is not running.
final class SystemWatchLink: NSObject, WCSessionDelegate, WatchSending, @unchecked Sendable {
    @MainActor static let shared = SystemWatchLink()

    /// The last send order used (not secret; `UserDefaults.standard`, main actor only).
    @MainActor private static var lastSequence: Int64 {
        get { (UserDefaults.standard.object(forKey: "watch.messageSequence") as? NSNumber)?.int64Value ?? 0 }
        set { UserDefaults.standard.set(NSNumber(value: newValue), forKey: "watch.messageSequence") }
    }

    /// The message waiting for activation to finish (main actor only).
    @MainActor private var pending: WatchMessage?
    @MainActor private var refreshHandler: (@MainActor () -> Void)?

    override init() {
        super.init()
        if WCSession.isSupported() {
            WCSession.default.delegate = self
            WCSession.default.activate()
        }
    }

    @MainActor var isAvailable: Bool {
        guard WCSession.isSupported() else { return false }
        let s = WCSession.default
        return s.activationState == .activated && s.isPaired && s.isWatchAppInstalled
    }

    @MainActor func send(_ message: WatchMessage) {
        guard WCSession.isSupported() else { return }
        let s = WCSession.default
        guard s.activationState == .activated else { pending = message; return }
        // Activation may already have queued a replay task. An activated send supersedes that pending message even
        // when there is no paired or installed watch, so the task cannot later replay stale secrets.
        pending = nil
        guard s.isPaired, s.isWatchAppInstalled else { return }
        // Each message carries a rising send order, so the watch ignores one that arrives after a newer one
        // (an update still in transit when a forget goes ahead of it on the complication path).
        let sequence = WatchMessage.nextSequence(after: Self.lastSequence, now: Date())
        guard let info = try? message.userInfo(sequence: sequence) else { return }
        Self.lastSequence = sequence
        for t in s.outstandingUserInfoTransfers where t.userInfo[WatchMessage.key] != nil { t.cancel() }
        // With the code complication on the face, a forget goes as complication info: same message and same
        // watch delegate, but the watch is woken to apply it at once, so the face stops showing the code
        // (limited daily budget, so a forget only; otherwise the ordinary transfer).
        if message == .forget, s.isComplicationEnabled, s.remainingComplicationUserInfoTransfers > 0 {
            s.transferCurrentComplicationUserInfo(info)
        } else {
            s.transferUserInfo(info)
        }
    }

    @MainActor func setRefreshHandler(_ handler: (@MainActor () -> Void)?) { refreshHandler = handler }

    // MARK: WCSessionDelegate (delivered on a background queue)

    nonisolated func session(_ session: WCSession, activationDidCompleteWith state: WCSessionActivationState, error: Error?) {
        guard state == .activated else { return }
        Task { @MainActor in
            guard let m = self.pending else { return }
            self.pending = nil
            self.send(m)
        }
    }

    nonisolated func sessionDidBecomeInactive(_ session: WCSession) {}

    /// Switching to another watch: activate again for the new one.
    nonisolated func sessionDidDeactivate(_ session: WCSession) { WCSession.default.activate() }

    /// The watch's recovery request contains no secrets. Republish only from the iPhone's currently unlocked model.
    nonisolated func session(_ session: WCSession, didReceiveUserInfo userInfo: [String: Any]) {
        guard userInfo["lgk.watch.refresh.request.v1"] as? Bool == true else { return }
        Task { @MainActor in self.refreshHandler?() }
    }
}
