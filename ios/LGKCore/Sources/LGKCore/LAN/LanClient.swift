import Foundation
/// The only I/O seam of LAN sync: one TCP connection to the peer. A `LanConnector` opens a new
/// connection for every request; the client calls `exchange` exactly twice on it (its hello, then
/// the sealed request) and drops it. Frames carry their 4-byte length prefix both ways.
public protocol LanConnection: Sendable {
    func exchange(_ frame: [UInt8]) async throws -> [UInt8]
}

/// Thrown by a connector or connection when the peer did not answer before anything of the request
/// was sent: the connect failed, or the hello exchange failed (desktop `transport.PeerNotAnswering`).
/// `LanClient` retries such a request once, with a NEW hello (new session id, higher counter).
public struct LanPeerNotAnswering: Error, Equatable, Sendable, CustomStringConvertible {
    public let detail: String
    /// The peer took the connection and the hello, then closed it without a word: a host does that only to a hello
    /// it will not accept (this device was removed there, or the host left or reset sync). Never true for a failed
    /// connect or a timeout.
    public let closedByPeer: Bool
    public init(_ detail: String, closedByPeer: Bool = false) { self.detail = detail; self.closedByPeer = closedByPeer }
    public var description: String { "peer did not answer: \(detail)" }
}

public protocol LanConnector: Sendable {
    func connect(to peer: PinnedPeer) async throws -> any LanConnection
}

/// Persistent hello-counter state, implemented by the app (encrypted store); tests use memory.
///
/// Contract: reserving a block (`persistHelloCounter`) must be atomic and durable before any counter
/// of the block is used, so a crash can never lead to a reused counter. Only the main app performs LAN
/// sync and writes this store; the AutoFill extension never does.
public protocol CounterStore: AnyObject, Sendable {
    /// The last hello counter reserved and saved (0 when none).
    func persistedHelloCounter() throws -> Int64
    /// Saves the last counter of a newly reserved block; must be durable before it returns.
    func persistHelloCounter(_ last: Int64) throws
    /// The last hello counter accepted from `peer` (0 when none).
    func lastAcceptedCounter(peer: String) throws -> Int64
    /// Saves the last hello counter accepted from `peer`.
    func setLastAcceptedCounter(_ counter: Int64, peer: String) throws
}

/// Hello counters handed out from blocks persisted before use (desktop `lan_sync.transport_state`):
/// a block of `blockSize` starts at `max(persisted + 1, clock in microseconds, previous block end + 1)`
/// and its last value is saved before any of it is used, so a counter is never reused, also across
/// restarts and a clock set backwards. Thread-safe: block state and store access are serialized by a lock.
public final class HelloCounterSource: @unchecked Sendable {
    public static let blockSize: Int64 = 64
    let store: any CounterStore
    let clock: any UnixClock
    private var next: Int64 = 1
    private var last: Int64 = 0
    private let lock = NSLock()

    public init(store: any CounterStore, clock: any UnixClock) { self.store = store; self.clock = clock }

    public func nextCounter() throws -> Int64 {
        lock.lock(); defer { lock.unlock() }
        if next > last {
            let persisted = try store.persistedHelloCounter()
            let (micro, overflow) = clock.now.multipliedReportingOverflow(by: 1_000_000)
            let start = max(persisted &+ 1, overflow ? Int64.max : micro, last &+ 1)
            guard persisted < Int64.max, start <= Int64.max - Self.blockSize else {
                throw LanTransportError.replay("Outbound sync counter is exhausted")
            }
            let end = start + Self.blockSize - 1
            try store.persistHelloCounter(end)
            next = start; last = end
        }
        defer { next += 1 }
        return next
    }

    /// Accepts `counter` from `peer` only when it is above the last accepted one, and saves it.
    public func acceptInbound(_ counter: Int64, peer: String) throws {
        lock.lock(); defer { lock.unlock() }
        guard counter > (try store.lastAcceptedCounter(peer: peer)) else {
            throw LanTransportError.replay("Session hello counter did not increase")
        }
        try store.setLastAcceptedCounter(counter, peer: peer)
    }
}

/// The initiator of LAN sync (desktop `lan_sync.sync_with` and `SyncTransport.request`).
/// Immutable after init and `Sendable`; counter state lives in the lock-protected `HelloCounterSource`.
public final class LanClient: Sendable {
    public let identity: DeviceIdentity
    public let groupKey: GroupKey
    let counters: HelloCounterSource
    let random: any RandomSource
    let clock: any UnixClock
    let retryDelayNanos: UInt64
    let sleep: @Sendable (UInt64) async -> Void

    /// Desktop `lan_sync.CHUNK_RETRY_DELAY = 0.05` s.
    public static let defaultRetryDelayNanos: UInt64 = 50_000_000

    public init(identity: DeviceIdentity, groupKey: GroupKey, counters: HelloCounterSource,
                random: any RandomSource, clock: any UnixClock, retryDelayNanos: UInt64 = LanClient.defaultRetryDelayNanos,
                sleep: @escaping @Sendable (UInt64) async -> Void = { try? await Task.sleep(nanoseconds: $0) }) {
        self.identity = identity; self.groupKey = groupKey; self.counters = counters
        self.random = random; self.clock = clock; self.retryDelayNanos = retryDelayNanos; self.sleep = sleep
    }

    /// One connection (LAN protocol version 3): seal a version-3 hello to `peer`'s pinned exchange key (fresh
    /// 16-byte session id, then a 32-byte hello nonce, a 32-byte ephemeral X25519 key and the 32-byte sealing
    /// key from `random`; a clear-text hello is never sent), open the responder's sealed hello and check it
    /// (pinned keys, same session id, increasing counter), send one sealed request and open the one sealed
    /// response. A responder of another protocol version (its version refusal) throws `LanSyncError`
    /// `peer-update-needed` (it is older) or `lan-update-needed` (this device is older); nothing is derived and
    /// no other version is ever tried.
    public func request(_ plaintext: [UInt8], peer: PinnedPeer, connection: any LanConnection) async throws -> [UInt8] {
        let sessionID = random.bytes(count: LanTransport.sessionIDBytes)
        let localHello = try SessionHello.make(identity: identity, groupID: groupKey.groupID, sessionID: sessionID,
                                               counter: try counters.nextCounter(), random: AnyRandom(random),
                                               version: LanTransport.version)
        defer { localHello.ephemeralSecret?.wipe() }   // unused after a failed handshake: dropped all the same
        let sealed = try SealedHello.sealInitiator(localHello, responderExchangePublic: peer.exchangePublic, random: AnyRandom(random))
        defer { sealed.context.wipe() }
        let helloFrame = try await connection.exchange(try LanTransport.encodeFrame(sealed.payload))
        let helloPayload = try LanTransport.decodeFrame(helloFrame)
        if let announced = LanTransport.parseVersionRefusal(helloPayload) {
            throw Self.versionMismatch(announced, peer: peer)
        }
        let remoteHello = try SealedHello.openResponder(helloPayload, context: sealed.context)
        guard remoteHello.deviceID == peer.deviceID else {
            throw LanTransportError.authentication("Session peer is not the expected paired device")
        }
        try SessionHello.verify(remoteHello, pinned: peer, groupID: groupKey.groupID)
        guard remoteHello.sessionID == sessionID else { throw LanTransportError.authentication("Session hello is bound to another session") }
        // The peer's counter is stored only for a reply that passed every check above.
        try counters.acceptInbound(remoteHello.counter, peer: peer.deviceID)
        var channel = try SecureChannel(local: identity, remote: peer, groupID: groupKey.groupID, sessionID: sessionID,
                                        role: .initiator, localHello: localHello, remoteHello: remoteHello)
        let response = try await connection.exchange(try channel.seal(plaintext))
        return try channel.open(response)
    }

    /// One request on a new connection (desktop `sync_with.call`). With `retry`, a request the peer did
    /// not answer (`LanPeerNotAnswering`: nothing was sent) is made again once after `retryDelayNanos`,
    /// on a new connection with a newly minted hello.
    private func call(_ m: LanMessage, peer: PinnedPeer, connector: any LanConnector, retry: Bool = true) async throws -> LanMessage {
        let plain = try LanMessages.encode(m)
        let raw: [UInt8]
        do {
            raw = try await request(plain, peer: peer, connection: try await connector.connect(to: peer))
        } catch is LanPeerNotAnswering where retry {
            await sleep(retryDelayNanos)
            raw = try await request(plain, peer: peer, connection: try await connector.connect(to: peer))
        }
        do { return try LanMessages.parse(raw) } catch let e as LanSyncError {
            throw LanSyncError(e.reason == "bad-message" ? "bad-reply" : e.reason)
        }
    }

    /// Desktop `PeerVersionMismatch` as its sync issue (`lan_sync.sync_with`): the peer announced
    /// another LAN protocol version. Lower: the peer needs an update; higher: this device does.
    static func versionMismatch(_ announced: Int64, peer: PinnedPeer) -> LanSyncError {
        let older = announced < LanTransport.version
        let who = older ? "the other device" : "this device"
        return LanSyncError(older ? "peer-update-needed" : "lan-update-needed",
                            "\(peer.deviceID): update needed: \(who) runs an older LocalGateKeys (Wi-Fi sync version "
                                + "\(min(announced, LanTransport.version)) instead of \(max(announced, LanTransport.version)))")
    }

    /// `_reply_issue`: a responder error or an unexpected message.
    static func replyIssue(_ m: LanMessage, peerID: String = "") -> LanSyncError {
        if case .error(let reason) = m {
            // Removal v2: the views are of the same epoch under different keys; named by the peer (desktop
            // `lan_sync` key-mismatch with `peer_id`).
            if reason == "key-mismatch" { return LanSyncError("key-mismatch", peerID) }
            let mapped = ["epoch-behind": "epoch-behind", "peer-epoch-behind": "peer-epoch-behind",
                          "rejoin-required": "peer-rejoin-required", "not-joined": "peer-not-joined"]
            if let kind = mapped[reason] { return LanSyncError(kind) }
            return LanSyncError("peer-refused", reason)
        }
        // Only the message type: a message's text can carry key material (`key-update`) or vault data (`view`).
        return LanSyncError("bad-reply", "unexpected \(m.typeName)")
    }

    /// One LAN sync with `peer`: send this device's view in chunks (each acknowledged but the
    /// last), receive the peer's view (first chunk as the answer to the last one, the rest with
    /// `next`) and return the peer's decoded states for the caller to merge. Refusals throw
    /// `LanSyncError` with the desktop's issue codes. `ownCounter` is the stored view header counter
    /// (informational on LAN, never reserved).
    public func sync(peer: PinnedPeer, localStates: [ItemState], ownCounter: Int64,
                     connector: any LanConnector) async throws -> [ItemState] {
        try await exchange(peer: peer, localStates: localStates, ownCounter: ownCounter, connector: connector).states
    }

    /// `sync`, returning the peer's view header too (its generation and witness when it is format 2). With
    /// `vaultGeneration` the own view is sent as format 2 (2026-10-29 rollback witnesses); send that only to a
    /// peer listed in `witnessPeers`. A refusal of the view throws `LanSyncError` `peer-refused` (detail: the
    /// responder's reason, `bad-view` when it could not read the view).
    ///
    /// `removal` (removal v2; nil for a licence-only run, as the desktop): the store holding this device's group
    /// state. The reply to the first chunk goes through `LanRemoval.initiatorHandover` (the peer's epoch is noted, a
    /// key handover in either direction ends the exchange by throwing `LanHandoverStop`), and the peer's view that
    /// came after more chunks has its epoch noted too. `removalHost`: the phone's QR-paired host when `peer` is it and
    /// it is not listed in `lanPeers` (`LanRemoval` treats it as a listed peer).
    public func exchange(peer: PinnedPeer, localStates: [ItemState], ownCounter: Int64, connector: any LanConnector,
                         vaultGeneration: Int64? = nil, witness: [String: Int64]? = nil,
                         removal: (any ItemStore)? = nil, removalHost: String? = nil) async throws -> LanExchange {
        let raw: [UInt8]
        do {
            raw = try ViewFile.encode(key: groupKey, deviceID: identity.deviceID, counter: ownCounter,
                                      states: localStates, now: AnyClock(clock), random: AnyRandom(random),
                                      vaultGeneration: vaultGeneration, witness: vaultGeneration == nil ? nil : (witness ?? [:]))
        } catch let e as SyncFormatError { throw LanSyncError("too-large", e.reason) }
        let parts = LanMessages.splitView(raw)
        guard !parts.isEmpty, raw.count <= LanMessages.maxViewBytes, Int64(parts.count) <= LanMessages.maxChunks else {
            throw LanSyncError("too-large", "view exceeds the LAN bound")
        }
        let transfer = lowerHex(random.bytes(count: 16))
        func chunk(_ seq: Int) -> LanMessage {
            .view(groupID: groupKey.groupID, epoch: groupKey.epoch, transfer: transfer, seq: Int64(seq),
                  total: Int64(parts.count), size: Int64(raw.count), view: Base64.encode(parts[seq]))
        }
        var reply = try await call(chunk(0), peer: peer, connector: connector, retry: false)  // unreachable: reported at once
        let removalState = removal.flatMap { try? $0.load().sync }
        if let removal, let removalState, reply != .error(reason: LanExchanges.busyReason),
           let report = await LanRemoval.initiatorHandover(client: self, peer: peer, connector: connector, store: removal,
                                                           state: removalState, reply: reply, host: removalHost) {
            throw LanHandoverStop(report: report)
        }
        for seq in 1..<max(parts.count, 1) {
            guard reply == .ack(transfer: transfer, seq: Int64(seq - 1)) else { throw Self.replyIssue(reply, peerID: peer.deviceID) }
            reply = try await call(chunk(seq), peer: peer, connector: connector)
        }
        if parts.count > 1, let removal, let removalState, case let .view(group, epoch, _, _, _, _, _) = reply,
           group == removalState.groupID {
            // The peer's view came after the chunks.
            LanRemoval.notePeerEpoch(peer.deviceID, epoch: epoch, store: removal, host: removalHost)
        }
        return try await receiveView(reply, peer: peer, connector: connector,
                                     rekeyPeer: removalState?.rekeyPeers.contains(peer.deviceID) ?? false)
    }

    /// After a format-1 exchange: sends this device's witness file (`Witness.lanWitnessFile`) in one `witness`
    /// message and returns the answer (a `witness` message from a responder of this version; an older one
    /// answers `error` `bad-message`, which the caller ignores).
    public func sendWitness(_ raw: [UInt8], peer: PinnedPeer, connector: any LanConnector) async throws -> LanMessage {
        try await call(.witness(groupID: groupKey.groupID, epoch: groupKey.epoch, view: Base64.encode(raw)),
                       peer: peer, connector: connector)
    }

    /// Attachment sync: fetches the blob of `ref` chunk by chunk (`blob-get`), checks every chunk and the
    /// content address, and opens it against `ref` (nothing is returned that would not import). Throws
    /// `LanSyncError` `no-blob` (the peer lacks it), `peer-refused` / `bad-message` (an older peer),
    /// `attachment-refused` (a tampered or malformed blob) or the transport's errors.
    public func fetchBlob(_ ref: AttachmentRef, peer: PinnedPeer, connector: any LanConnector) async throws -> [UInt8] {
        var download = BlobDownload(ref: ref)
        var seq: Int64 = 0
        while true {
            let reply = try await call(.blobGet(blob: ref.blob, seq: seq), peer: peer, connector: connector)
            if case .error(let reason) = reply {
                throw reason == "no-blob" ? LanSyncError("no-blob", ref.attachmentID) : LanSyncError("peer-refused", reason)
            }
            do {
                if let blob = try download.add(reply) {
                    _ = try AttachmentSync.openBlob(blob, ref: ref)
                    return blob
                }
            } catch let e as AttachmentSyncError {
                throw LanSyncError("attachment-refused", "\(ref.attachmentID): \(e.reason)")
            }
            seq = download.nextSeq
        }
    }

    /// The capability probe (`blob-get` of the zero id): true when the peer knows `blob-get` (`no-blob` or a
    /// well-formed chunk), false when it is an older build (`bad-message`), nil for any other answer (unchanged).
    public func probeAttachments(peer: PinnedPeer, connector: any LanConnector) async throws -> Bool? {
        let reply = try await call(.blobGet(blob: AttachmentSync.probeBlob, seq: 0), peer: peer, connector: connector)
        switch reply {
        case .blob: return true
        case .error("no-blob"): return true
        case .error("bad-message"): return false
        default: return nil
        }
    }

    /// Personal collections (desktop `_exchange_features`): after the view exchange and before the witness exchange,
    /// tells a peer not yet in `SyncGroupState.collectionPeers` what this version reads. True: the peer reads
    /// collection states; false: an older app (`bad-message`); nil: any other answer (nothing learnt, the next
    /// exchange asks again). The caller records true or false (`LanFeatures.peers`) and treats a thrown error as nil.
    public func exchangeFeatures(peer: PinnedPeer, connector: any LanConnector) async throws -> Bool? {
        try await exchangeFeatureList(peer: peer, connector: connector).map(LanFeatures.readsCollections)
    }

    /// The features a peer answered to this version's list (desktop `_exchange_features`): its list, empty for an older
    /// app (`bad-message`), nil for any other answer (nothing learnt). Record it with `LanRemoval.recordFeatures`
    /// (`collectionPeers` and `rekeyPeers`); ask when `LanRemoval.featuresDue`. As the `first` request of an exchange
    /// (before the view, desktop `_before_view`) it is sent once (no retry) and a `busy` answer throws `peer-refused`
    /// `busy` (the peer's own exchange with this device is in flight).
    public func exchangeFeatureList(peer: PinnedPeer, connector: any LanConnector,
                                    first: Bool = false) async throws -> [String]? {
        let reply = try await call(.features(LanFeatures.ours), peer: peer, connector: connector, retry: !first)
        switch reply {
        case .features(let list): return list
        case .error("bad-message"): return []
        case .error(LanExchanges.busyReason) where first: throw LanSyncError("peer-refused", LanExchanges.busyReason)
        default: return nil
        }
    }

    /// Removal v2: one `removals` or `key-update` request (`LanRemoval.exchangeRemovals`, `initiatorHandover`).
    func removalCall(_ m: LanMessage, peer: PinnedPeer, connector: any LanConnector, retry: Bool) async throws -> LanMessage {
        try await call(m, peer: peer, connector: connector, retry: retry)
    }

    /// Device names (desktop `_exchange_names`): after a view exchange, sends this device's `name` and returns the name
    /// the peer answered about itself; nil for an older app (`bad-message`), a reply naming another device, or no answer.
    public func exchangeName(_ name: String, peer: PinnedPeer, connector: any LanConnector) async -> String? {
        guard let own = try? Enrollment.checkName(name),
              let reply = try? await call(.name(deviceID: identity.deviceID, name: own), peer: peer, connector: connector,
                                          retry: false),
              case let .name(id, theirs) = reply, id == peer.deviceID else { return nil }
        return theirs
    }

    /// After a view exchange, asks a peer not yet known to read the emergency access plan (desktop `_probe_heir`):
    /// true when it answers `heir-hello` (it gets the plan from now on), false when it refuses the message
    /// (`bad-message`: an older app), nil when nothing told.
    public func probeHeir(peer: PinnedPeer, connector: any LanConnector) async -> Bool? {
        guard let reply = try? await call(.heirHello, peer: peer, connector: connector, retry: false) else { return nil }
        switch reply {
        case .heirHello: return true
        case .error("bad-message"): return false
        default: return nil
        }
    }

    /// The peer's view, from its first chunk `first`. `rekeyPeer`: the peer is in `rekeyPeers`, so a view that fails
    /// authentication is of this epoch under another key (`key-mismatch`, removal v2).
    private func receiveView(_ first: LanMessage, peer: PinnedPeer, connector: any LanConnector,
                             rekeyPeer: Bool = false) async throws -> LanExchange {
        guard case let .view(group, epoch, transfer, _, total, size, _) = first else { throw Self.replyIssue(first, peerID: peer.deviceID) }
        guard group == groupKey.groupID else { throw LanSyncError("group-mismatch", peer.deviceID) }
        guard epoch == groupKey.epoch else {
            throw LanSyncError(epoch > groupKey.epoch ? "epoch-behind" : "peer-epoch-behind", peer.deviceID)
        }
        var parts: [[UInt8]] = []
        var received = 0
        var message = first
        while true {
            guard case let .view(g, e, t, seq, tot, sz, text) = message else { throw Self.replyIssue(message, peerID: peer.deviceID) }
            guard t == transfer, seq == Int64(parts.count) else { throw LanSyncError("bad-reply", "chunk order") }
            guard g == groupKey.groupID, e == groupKey.epoch else { throw LanSyncError("bad-reply", "chunk group") }
            guard tot == total, sz == size else { throw LanSyncError("bad-chunk") }
            guard let data = try? Base64.decodeStrict(text) else { throw LanSyncError("bad-reply") }
            if data.isEmpty { throw LanSyncError("bad-chunk") }
            if data.count > LanMessages.chunkLimit { throw LanSyncError("too-large") }
            parts.append(data)
            received += data.count
            if received > size { throw LanSyncError("bad-chunk") }
            if seq == total - 1 { break }
            message = try await call(.next(transfer: transfer, seq: Int64(parts.count)), peer: peer, connector: connector)
        }
        guard received == size else { throw LanSyncError("bad-chunk") }
        do {
            let view = try ViewFile.decode(parts.flatMap { $0 }, key: groupKey, expectedDeviceID: peer.deviceID)
            return LanExchange(states: view.states, header: view.header)
        } catch let e as SyncFormatError {
            if e.reason == "auth-failed" && rekeyPeer { throw LanSyncError("key-mismatch", peer.deviceID) }
            throw LanSyncError(e.reason == "device-mismatch" ? "device-mismatch" : "bad-peer-data", "\(peer.deviceID): \(e.reason)")
        }
    }
}

/// The peer's answer to one LAN view exchange: its states and its view header (format, generation, witness).
public struct LanExchange: Equatable, Sendable {
    public var states: [ItemState]
    public var header: ViewHeader?
    public init(states: [ItemState], header: ViewHeader? = nil) { self.states = states; self.header = header }
}

private struct AnyClock: UnixClock {
    let now: Int64
    init(_ c: any UnixClock) { now = c.now }
}

private struct AnyRandom: RandomSource {
    let base: any RandomSource
    init(_ b: any RandomSource) { base = b }
    func bytes(count: Int) -> [UInt8] { base.bytes(count: count) }
}
