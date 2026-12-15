import XCTest
import Foundation
@testable import LGKCore

// Custom item icon sync (contract docs/superpowers/specs/2026-11-30-custom-item-icons.md I2-I4): one `ic:<item id>`
// state per item travels only between devices that read icons (a folder member's signed `.lgkicon`, a Wi-Fi peer that
// listed `icons`); it waits for its item, goes with the item's deletion, and never reaches a share, a backup or a
// device that does not read it. Item records keep their shape, so an older peer gets exactly today's view.

private func o(_ v: JSONValue?) -> [String: JSONValue] { if case .object(let x)? = v { return x }; return [:] }
private func s(_ v: JSONValue?) -> String { if case .string(let x)? = v { return x }; return "" }

/// One of a person's devices, in memory.
private final class Dev {
    let id: String
    var snap = StoreSnapshot()
    init(_ id: String) { self.id = id }
}

final class IconSyncTests: XCTestCase {
    static let now: Int64 = 1_800_000_000
    static let n1 = "11111111-1111-4111-8111-111111111111"
    static let n2 = "55555555-5555-4555-8555-555555555555"
    /// A real 2 x 2 PNG (tests/vectors/item_icons/picture.json `real_2x2`).
    static let png: [UInt8] = try! Base64.decodeStrict(
        "iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAYAAABytg0kAAAAHUlEQVR4AQESAO3/AB9v0P8fb9D/AB9v0P8fb9D/TyQJdd/XeRAAAAAASUVORK5CYII=")

    // MARK: helpers

    static func ic(_ item: String) -> String { IconStates.prefix + item }

    func note(_ snap: inout StoreSnapshot, _ id: String, _ title: String = "Cabin", at: Int64 = 1) {
        snap.records[id] = CollectionCatalogTests.item(id, title: title, extra: ["updated_at": .int(at)])
    }

    func setIcon(_ snap: inout StoreSnapshot, _ item: String, _ choice: IconStates.Choice?, at: Int64) throws {
        if let change = try ItemIcons.set(itemID: item, to: choice, in: snap, now: at) {
            snap.records = change.records
            snap.meta = change.meta
        }
    }

    func choice(_ snap: StoreSnapshot, _ item: String) -> IconStates.Choice? { ItemIcons.icon(of: item, in: snap)?.choice }

    func iconIDs(_ ids: some Sequence<String>) -> Set<String> { Set(ids.filter(IconStates.isStateID)) }

    @discardableResult
    fileprivate func view(_ dev: Dev, icons: Bool = true) throws -> [String: ItemState] {
        let v = try SyncMeta.localView(records: dev.snap.records, meta: dev.snap.meta, device: dev.id, now: Self.now,
                                       icons: icons)
        dev.snap.meta = v.meta
        return v.states
    }

    @discardableResult
    fileprivate func run(_ dst: Dev, _ peer: PeerView, icons: Bool = true) -> RunReport {
        let report = SyncRunner.run(store: dst.snap, views: [peer], device: dst.id, now: Self.now, icons: icons)
        if let records = report.records { dst.snap.records = records }
        if let meta = report.meta { dst.snap.meta = meta }
        return report
    }

    @discardableResult
    fileprivate func pull(_ dst: Dev, _ src: Dev, icons: Bool = true, srcIcons: Bool? = nil) throws -> RunReport {
        let theirs = try view(src, icons: srcIcons ?? icons)
        return run(dst, PeerView(deviceID: src.id, states: theirs.values.sorted { $0.itemID < $1.itemID }), icons: icons)
    }

    fileprivate func sync(_ a: Dev, _ b: Dev, rounds: Int = 2, icons: Bool = true) throws {
        for _ in 0..<rounds {
            XCTAssertEqual(try pull(b, a, icons: icons).issues, [])
            XCTAssertEqual(try pull(a, b, icons: icons).issues, [])
        }
    }

    // MARK: between two devices of this version

    func test_set_change_and_clear_sync_between_new_devices() throws {
        let a = Dev("dev-a"), b = Dev("dev-b")
        note(&a.snap, Self.n1)
        note(&a.snap, Self.n2, "Boat")
        try setIcon(&a.snap, Self.n1, .glyph("key"), at: Self.now)
        try sync(a, b)
        XCTAssertEqual(choice(b.snap, Self.n1), .glyph("key"))
        XCTAssertNil(choice(b.snap, Self.n2))
        XCTAssertEqual(b.snap.records[Self.ic(Self.n1)], a.snap.records[Self.ic(Self.n1)], "stored verbatim")
        XCTAssertEqual(Set(b.snap.itemRecords.keys), [Self.n1, Self.n2], "an icon state is never an item")

        try setIcon(&b.snap, Self.n1, .png(Self.png), at: Self.now + 10)
        try sync(a, b)
        XCTAssertEqual(choice(a.snap, Self.n1), .png(Self.png))

        try setIcon(&a.snap, Self.n1, nil, at: Self.now + 20)
        XCTAssertNil(a.snap.records[Self.ic(Self.n1)])
        let published = try view(a)
        XCTAssertEqual(published[Self.ic(Self.n1)]?.deleted, true, "clearing travels as a tombstone")
        try sync(a, b)
        XCTAssertNil(b.snap.records[Self.ic(Self.n1)])
        XCTAssertNil(choice(b.snap, Self.n1))
        XCTAssertEqual(b.snap.meta[Self.ic(Self.n1)]?.deleted, true)
        XCTAssertNotNil(b.snap.records[Self.n1], "the item stays")
    }

    func test_two_devices_change_one_icon_at_once_and_the_newest_wins_without_a_copy() throws {
        let a = Dev("dev-a"), b = Dev("dev-b")
        note(&a.snap, Self.n1)
        try setIcon(&a.snap, Self.n1, .glyph("key"), at: Self.now)
        try sync(a, b)
        try setIcon(&a.snap, Self.n1, .glyph("bank"), at: Self.now + 20)
        try setIcon(&b.snap, Self.n1, .logo("zzlogo2099"), at: Self.now + 30)
        try sync(a, b)
        XCTAssertEqual(choice(a.snap, Self.n1), .logo("zzlogo2099"))
        XCTAssertEqual(choice(b.snap, Self.n1), .logo("zzlogo2099"))
        for dev in [a, b] {
            XCTAssertEqual(Set(dev.snap.itemRecords.keys), [Self.n1], "\(dev.id): no conflict copy")
            XCTAssertEqual(iconIDs(dev.snap.records.keys), [Self.ic(Self.n1)], dev.id)
        }
    }

    func test_an_unknown_logo_or_symbol_is_kept_and_passed_on_unchanged() throws {
        let a = Dev("dev-a"), b = Dev("dev-b"), c = Dev("dev-c")
        note(&a.snap, Self.n1)
        note(&a.snap, Self.n2, "Boat")
        try setIcon(&a.snap, Self.n1, .logo("zzlogo2099"), at: Self.now)
        try setIcon(&a.snap, Self.n2, .glyph("rocket_ship"), at: Self.now)
        try sync(a, b)
        try sync(b, c)
        for item in [Self.n1, Self.n2] {
            XCTAssertEqual(c.snap.records[Self.ic(item)], a.snap.records[Self.ic(item)], item)
            XCTAssertEqual(try view(b)[Self.ic(item)]?.item, try view(a)[Self.ic(item)]?.item, item)
        }
        XCTAssertEqual(choice(c.snap, Self.n1), .logo("zzlogo2099"))
        XCTAssertEqual(choice(c.snap, Self.n2), .glyph("rocket_ship"))
    }

    // MARK: lifecycle

    func test_an_icon_that_arrives_before_its_item_waits() throws {
        let a = Dev("dev-a"), b = Dev("dev-b")
        note(&a.snap, Self.n1)
        try setIcon(&a.snap, Self.n1, .glyph("key"), at: Self.now)
        let states = try view(a)
        let onlyIcon = states.values.filter { IconStates.isStateID($0.itemID) }
        XCTAssertEqual(onlyIcon.count, 1)
        let report = run(b, PeerView(deviceID: a.id, states: onlyIcon))
        XCTAssertEqual(report.issues, [])
        XCTAssertNil(b.snap.records[Self.ic(Self.n1)], "waits for its item")
        XCTAssertNil(b.snap.meta[Self.ic(Self.n1)], "no meta: it is taken again next time")
        XCTAssertEqual(try pull(b, a).issues, [])
        XCTAssertEqual(choice(b.snap, Self.n1), .glyph("key"))
    }

    func test_deleting_the_item_takes_its_icon_with_it() throws {
        let a = Dev("dev-a"), b = Dev("dev-b")
        note(&a.snap, Self.n1)
        try setIcon(&a.snap, Self.n1, .glyph("key"), at: Self.now)
        try sync(a, b)
        // A deletes the item; its stale icon record is not published any more.
        a.snap.records[Self.n1] = nil
        let published = try view(a)
        XCTAssertEqual(published[Self.n1]?.deleted, true)
        XCTAssertEqual(published[Self.ic(Self.n1)]?.deleted, true, "an icon of a deleted item is a tombstone")
        XCTAssertEqual(try pull(b, a).issues, [])
        XCTAssertNil(b.snap.records[Self.n1])
        XCTAssertNil(b.snap.records[Self.ic(Self.n1)])
        XCTAssertEqual(b.snap.meta[Self.ic(Self.n1)]?.deleted, true)
    }

    func test_a_remote_item_delete_removes_the_local_icon_even_before_its_tombstone() throws {
        let a = Dev("dev-a"), b = Dev("dev-b")
        note(&a.snap, Self.n1)
        try setIcon(&a.snap, Self.n1, .glyph("key"), at: Self.now)
        try sync(a, b)
        a.snap.records[Self.n1] = nil
        let onlyItem = try view(a).values.filter { $0.itemID == Self.n1 }
        XCTAssertEqual(run(b, PeerView(deviceID: a.id, states: onlyItem)).issues, [])
        XCTAssertNil(b.snap.records[Self.n1])
        XCTAssertNil(b.snap.records[Self.ic(Self.n1)])
    }

    func test_setting_an_icon_checks_the_item_and_the_picture_cap() throws {
        var snap = StoreSnapshot()
        XCTAssertThrowsError(try ItemIcons.set(itemID: Self.n1, to: .glyph("key"), in: snap, now: Self.now)) {
            XCTAssertEqual($0 as? ItemIcons.Failure, .notFound)
        }
        note(&snap, Self.n1)
        XCTAssertThrowsError(try ItemIcons.set(itemID: Self.n1, to: .logo("Bad-Name"), in: snap, now: Self.now)) {
            XCTAssertEqual($0 as? ItemIcons.Failure, .invalid)
        }
        XCTAssertNil(try ItemIcons.set(itemID: Self.n1, to: nil, in: snap, now: Self.now), "nothing to clear")
        try setIcon(&snap, Self.n1, .glyph("key"), at: Self.now)
        XCTAssertNil(try ItemIcons.set(itemID: Self.n1, to: .glyph("key"), in: snap, now: Self.now + 5), "unchanged")
        // A clock behind the stored icon still moves updated_at forward.
        try setIcon(&snap, Self.n1, .glyph("bank"), at: Self.now - 100)
        XCTAssertEqual(ItemIcons.icon(of: Self.n1, in: snap)?.updatedAt, Self.now + 1)

        // The cap: 300 pictures; a 301st is refused, a logo or symbol is not, and replacing a picture is fine.
        var full = StoreSnapshot()
        var ids: [String] = []
        for n in 0..<(IconStates.maxPictures + 1) {
            let id = String(format: "%08x-0000-4000-8000-000000000000", n)
            ids.append(id)
            note(&full, id)
        }
        for id in ids.prefix(IconStates.maxPictures) { try setIcon(&full, id, .png(Self.png), at: Self.now) }
        XCTAssertEqual(ItemIcons.pictureCount(in: full), IconStates.maxPictures)
        let last = ids[IconStates.maxPictures]
        XCTAssertThrowsError(try ItemIcons.set(itemID: last, to: .png(Self.png), in: full, now: Self.now)) {
            XCTAssertEqual($0 as? ItemIcons.Failure, .tooManyPictures)
        }
        XCTAssertNotNil(try ItemIcons.set(itemID: last, to: .glyph("key"), in: full, now: Self.now))
        var other = Self.png
        other[other.count - 5] ^= 1   // still passes the header checks
        XCTAssertNotNil(try ItemIcons.set(itemID: ids[0], to: .png(other), in: full, now: Self.now + 1))
    }

    // MARK: reserved ids, older devices

    func test_an_icon_record_is_never_an_item_and_is_not_published_without_icons() throws {
        let a = Dev("dev-a")
        note(&a.snap, Self.n1)
        try setIcon(&a.snap, Self.n1, .glyph("key"), at: Self.now)
        XCTAssertEqual(Set(a.snap.itemRecords.keys), [Self.n1])
        XCTAssertTrue(CollectionStates.isReserved(Self.ic(Self.n1), a.snap.records[Self.ic(Self.n1)]))
        let off = try view(a, icons: false)
        XCTAssertEqual(iconIDs(off.keys), [])
        XCTAssertNil(a.snap.meta[Self.ic(Self.n1)], "no meta made for it either")
        let on = try view(a, icons: true)
        XCTAssertEqual(iconIDs(on.keys), [Self.ic(Self.n1)])
        let meta = a.snap.meta
        XCTAssertEqual(iconIDs(try view(a, icons: false).keys), [], "a run without icons never tombstones them")
        XCTAssertEqual(a.snap.meta, meta)
    }

    func test_an_older_device_never_gets_icon_states_and_a_new_one_keeps_its_icons() throws {
        let a = Dev("dev-a"), old = Dev("dev-old")
        note(&a.snap, Self.n1)
        try setIcon(&a.snap, Self.n1, .glyph("key"), at: Self.now)
        // The older device merges a view that (wrongly) carries the icon: it is dropped, never stored.
        XCTAssertEqual(try pull(old, a, icons: false, srcIcons: true).issues, [])
        XCTAssertNotNil(old.snap.records[Self.n1])
        XCTAssertEqual(iconIDs(old.snap.records.keys), [])
        XCTAssertEqual(iconIDs(old.snap.meta.keys), [])
        // It edits the item; the new device takes the edit and keeps its icon (no tombstone, no change).
        note(&old.snap, Self.n1, "Cabin (new)", at: 5)
        XCTAssertEqual(try pull(a, old, icons: true, srcIcons: false).issues, [])
        XCTAssertEqual(s(o(o(a.snap.records[Self.n1])["record"])["title"]), "Cabin (new)")
        XCTAssertEqual(choice(a.snap, Self.n1), .glyph("key"))
        XCTAssertEqual(try view(a)[Self.ic(Self.n1)]?.deleted, false)
    }

    // MARK: Wi-Fi

    /// One Wi-Fi sync as the app's initiator runs it (SyncCoordinator.lanRun): icons only with a listed peer, then
    /// `features` when due. `older`: an initiator from before icons (never sends them, never asks).
    func lanSync(_ store: MemoryStore, client: LanClient, connector: LanTests.FakeConnector, peer: PinnedPeer,
                 asked: LanRemoval.FeaturesAsked, older: Bool = false) async throws -> (RunReport, [ItemState]) {
        let snap = store.snapshot
        let state = try XCTUnwrap(snap.sync)
        let withIcons = !older && state.iconPeers.contains(peer.deviceID)
        let local = try SyncMeta.localView(records: snap.records, meta: snap.meta, device: state.deviceID, now: Self.now,
                                           icons: withIcons)
        let found = try await client.exchange(peer: peer, localStates: local.states.values.sorted { $0.itemID < $1.itemID },
                                              ownCounter: 1, connector: connector)
        let report = SyncRunner.run(store: snap, views: [PeerView(deviceID: peer.deviceID, states: found.states)],
                                    device: state.deviceID, now: Self.now, icons: withIcons)
        try store.commit(StoreChange(baseRevision: snap.revision, records: report.records ?? snap.records,
                                     meta: report.meta ?? snap.meta, sync: snap.sync))
        if !older, LanRemoval.featuresDue(state, peer.deviceID, asked: asked),
           let list = try? await client.exchangeFeatureList(peer: peer, connector: connector) {
            LanRemoval.recordFeatures(list, peerID: peer.deviceID, store: store, asked: asked)
        }
        return (report, found.states)
    }

    final class Sent: @unchecked Sendable {
        var views: [[ItemState]] = []
        var features = 0
    }

    /// B's responder behind a fake connection. `icons` false stands for a build from before icons: it answers
    /// `features` with only collections and removal v2.
    func lanPair(icons: Bool) throws -> (MemoryStore, LanResponder, LanClient, LanTests.FakeConnector, Sent) {
        let gk = try LanTests().groupKey()
        let peerA = try LanResponderTests().lanPeer("A")
        let bStore = try LanResponderTests().storeB(peers: [peerA])
        let responder = LanResponder(store: bStore, installID: LanResponderTests.install,
                                     counters: HelloCounterSource(store: MemoryCounterStore(), clock: FixedClock(now: 0)),
                                     random: SystemRandomSource(), clock: FixedClock(now: Self.now), collections: true,
                                     icons: icons)
        let sent = Sent()
        let b = try KeyringTests.identity("B"), pinnedA = try LanTests().pinned("A"), aID = try KeyringTests.identity("A").deviceID
        let connector = LanTests.FakeConnector { n in
            LanTests.FakeConnection(b: b, pinnedA: pinnedA, counter: Int64(n + 1), nonce: nil) { request in
                if case let .view(_, _, _, 0, 1, _, text) = try LanMessages.parse(request) {
                    sent.views.append(try ViewFile.decode(try Base64.decodeStrict(text), key: gk, expectedDeviceID: aID).states)
                }
                if case .features = try LanMessages.parse(request) {
                    sent.features += 1
                    if !icons { return try LanMessages.encode(.features([LanFeatures.collections, LanFeatures.removalV2])) }
                }
                return responder.serve(peer: peerA, request: request)
            }
        }
        let client = LanClient(identity: try KeyringTests.identity("A"), groupKey: gk,
                               counters: HelloCounterSource(store: MemoryCounterStore(), clock: FixedClock(now: Self.now)),
                               random: SystemRandomSource(), clock: FixedClock(now: Self.now))
        return (bStore, responder, client, connector, sent)
    }

    func test_lan_learns_icons_after_the_first_exchange_then_syncs_them_both_ways() async throws {
        let aStore = try CollectionSyncTests().initiatorStore()
        note(&aStore.snapshot, Self.n1)
        try setIcon(&aStore.snapshot, Self.n1, .glyph("key"), at: Self.now)
        let (bStore, responder, client, connector, sent) = try lanPair(icons: true)
        let peerB = try LanTests().pinned("B")
        let aID = try KeyringTests.identity("A").deviceID, bID = peerB.deviceID
        let asked = LanRemoval.FeaturesAsked()

        let (first, _) = try await lanSync(aStore, client: client, connector: connector, peer: peerB, asked: asked)
        XCTAssertEqual(first.issues, [])
        XCTAssertEqual(aStore.snapshot.sync?.iconPeers, [bID])
        XCTAssertEqual(bStore.snapshot.sync?.iconPeers, [aID])
        XCTAssertEqual(iconIDs(sent.views[0].map(\.itemID)), [], "nothing of the icons before the features answer")
        XCTAssertNotNil(bStore.snapshot.records[Self.n1])
        XCTAssertNil(choice(bStore.snapshot, Self.n1))

        let (second, _) = try await lanSync(aStore, client: client, connector: connector, peer: peerB, asked: asked)
        XCTAssertEqual(second.issues, [])
        XCTAssertEqual(sent.features, 1, "a peer listed for everything is not asked again")
        XCTAssertEqual(choice(bStore.snapshot, Self.n1), .glyph("key"))

        // B changes it; A follows on the next exchange.
        try setIcon(&bStore.snapshot, Self.n1, .png(Self.png), at: Self.now + 10)
        let (third, _) = try await lanSync(aStore, client: client, connector: connector, peer: peerB, asked: asked)
        XCTAssertEqual(third.issues, [])
        XCTAssertEqual(choice(aStore.snapshot, Self.n1), .png(Self.png))
        XCTAssertNil(responder.lastReport?.issues.first)

        // A peer whose list does not name icons is recorded as not reading them.
        let reply = responder.serve(peer: try LanResponderTests().lanPeer("A"),
                                    request: try LanMessages.encode(.features([LanFeatures.collections])))
        XCTAssertEqual(try LanMessages.parse(reply), .features(LanFeatures.ours))
        XCTAssertEqual(bStore.snapshot.sync?.iconPeers, [])
    }

    func test_lan_older_responder_never_gets_icon_states() async throws {
        let aStore = try CollectionSyncTests().initiatorStore()
        note(&aStore.snapshot, Self.n1)
        try setIcon(&aStore.snapshot, Self.n1, .glyph("key"), at: Self.now)
        let (bStore, _, client, connector, sent) = try lanPair(icons: false)
        let peerB = try LanTests().pinned("B")
        let asked = LanRemoval.FeaturesAsked()
        for _ in 0..<3 {
            let (report, _) = try await lanSync(aStore, client: client, connector: connector, peer: peerB, asked: asked)
            XCTAssertEqual(report.issues, [])
        }
        XCTAssertEqual(sent.features, 1, "asked once per process while it lacks icons")
        XCTAssertEqual(aStore.snapshot.sync?.collectionPeers, [peerB.deviceID])
        XCTAssertEqual(aStore.snapshot.sync?.iconPeers, [])
        XCTAssertEqual(sent.views.count, 3)
        XCTAssertTrue(sent.views.allSatisfy { iconIDs($0.map(\.itemID)).isEmpty }, "no view with icon states")
        XCTAssertEqual(iconIDs(bStore.snapshot.records.keys), [])
        XCTAssertNotNil(bStore.snapshot.records[Self.n1])
        XCTAssertEqual(choice(aStore.snapshot, Self.n1), .glyph("key"), "kept here")
    }

    func test_lan_new_responder_sends_no_icons_to_an_older_initiator() async throws {
        let aStore = try CollectionSyncTests().initiatorStore()
        let (bStore, responder, client, connector, _) = try lanPair(icons: true)
        note(&bStore.snapshot, Self.n1)
        try setIcon(&bStore.snapshot, Self.n1, .glyph("key"), at: Self.now)
        // The older initiator's features list (collections and removal v2, no icons).
        let peerA = try LanResponderTests().lanPeer("A")
        _ = responder.serve(peer: peerA, request: try LanMessages.encode(.features([LanFeatures.collections,
                                                                                   LanFeatures.removalV2])))
        XCTAssertEqual(bStore.snapshot.sync?.iconPeers, [])
        let peerB = try LanTests().pinned("B")
        let (report, received) = try await lanSync(aStore, client: client, connector: connector, peer: peerB,
                                                   asked: LanRemoval.FeaturesAsked(), older: true)
        XCTAssertEqual(report.issues, [])
        XCTAssertTrue(received.contains { $0.itemID == Self.n1 })
        XCTAssertEqual(iconIDs(received.map(\.itemID)), [], "the reply carries no icon state")
        XCTAssertEqual(choice(bStore.snapshot, Self.n1), .glyph("key"))
    }

    // MARK: folder

    static var gk1: GroupKey { try! FolderSyncTests.epoch1() }

    /// The seeded epoch-1 folder; `readers` of the vector members (A, B, C) wrote a signed `.lgkicon`.
    func folder(readers: [String] = ["A", "B", "C"]) throws -> MemoryFolder {
        let folder = try FolderSyncTests.seededFolder()
        for who in readers {
            try FolderBlobs(access: folder).writeCapability(Self.gk1, identity: try KeyringTests.identity(who),
                                                            clock: FixedClock(now: EngineTests.T0),
                                                            random: DetRand("icon|\(who)"), feature: .icons)
        }
        return folder
    }

    func phone(_ folder: MemoryFolder, _ label: String, icons: Bool) throws -> (store: MemoryStore, id: String) {
        let store = MemoryStore()
        let pw = try KeyringTests.pwKey("1")
        _ = try FolderSync(access: folder, installID: "ios-\(label)", icons: icons)
            .join(store: store, deviceName: label, random: DetRand("ic|\(label)"),
                  clock: FixedClock(now: EngineTests.T0 + 1000)) { _ in pw }
        return (store, try XCTUnwrap(store.snapshot.sync).deviceID)
    }

    var clock = EngineTests.T0 + 2000

    @discardableResult
    func runPhone(_ folder: MemoryFolder, _ phone: (store: MemoryStore, id: String), _ label: String,
                  icons: Bool = true) throws -> RunReport {
        clock += 10
        let report = try FolderSync(access: folder, installID: "ios-\(label)", icons: icons)
            .runOnce(store: phone.store, random: DetRand("run|\(label)|\(clock)"), clock: FixedClock(now: clock))
        let bad: Set<String> = ["bad-peer-record", "apply-failed", "local-data", "write-failed", "busy", "bad-peer-data"]
        XCTAssertEqual(report.issues.filter { bad.contains($0.kind) }, [])
        return report
    }

    func published(_ folder: MemoryFolder, _ id: String) throws -> [String] {
        try ViewFile.decode(try XCTUnwrap(folder.files[FolderSyncTests.devPath(id)]), key: Self.gk1, expectedDeviceID: id)
            .states.map(\.itemID)
    }

    func test_folder_icons_sync_between_new_members() throws {
        let folder = try folder()
        let p1 = try phone(folder, "p1", icons: true), p2 = try phone(folder, "p2", icons: true)
        note(&p1.store.snapshot, Self.n1)
        try setIcon(&p1.store.snapshot, Self.n1, .glyph("key"), at: EngineTests.T0 + 1500)
        for _ in 0..<2 {
            try runPhone(folder, p1, "p1")
            try runPhone(folder, p2, "p2")
        }
        for p in [p1, p2] {
            let signer = Base64.encode(try XCTUnwrap(p.store.snapshot.sync).identity.signingPublicKey)
            XCTAssertTrue(FolderBlobs(access: folder).capable(Self.gk1, deviceID: p.id, signer: signer, feature: .icons),
                          "each phone wrote its signed .lgkicon")
        }
        XCTAssertEqual(iconIDs(try published(folder, p1.id)), [Self.ic(Self.n1)])
        XCTAssertEqual(choice(p2.store.snapshot, Self.n1), .glyph("key"))
        try setIcon(&p2.store.snapshot, Self.n1, nil, at: EngineTests.T0 + 1600)
        for _ in 0..<2 {
            try runPhone(folder, p2, "p2")
            try runPhone(folder, p1, "p1")
        }
        XCTAssertNil(choice(p1.store.snapshot, Self.n1))
        XCTAssertNotNil(p1.store.snapshot.records[Self.n1])
    }

    func test_folder_older_member_gets_no_icon_states_and_the_new_one_keeps_its_icon() throws {
        let folder = try folder()
        let p1 = try phone(folder, "p1", icons: true), p2 = try phone(folder, "p2", icons: false)
        XCTAssertNil(folder.files["\(FolderBlobs.dir)/\(p2.id).lgkicon"], "an older app writes no icons file")
        note(&p1.store.snapshot, Self.n1)
        try setIcon(&p1.store.snapshot, Self.n1, .glyph("key"), at: EngineTests.T0 + 1500)
        try runPhone(folder, p1, "p1")
        try runPhone(folder, p2, "p2", icons: false)
        XCTAssertEqual(iconIDs(try published(folder, p1.id)), [], "an older member never reads an icon state")
        XCTAssertEqual(iconIDs(p2.store.snapshot.records.keys), [])
        XCTAssertNotNil(p2.store.snapshot.records[Self.n1])
        note(&p2.store.snapshot, Self.n1, "Cabin (new)", at: 5)
        try runPhone(folder, p2, "p2", icons: false)
        try runPhone(folder, p1, "p1")
        XCTAssertEqual(s(o(o(p1.store.snapshot.records[Self.n1])["record"])["title"]), "Cabin (new)")
        XCTAssertEqual(choice(p1.store.snapshot, Self.n1), .glyph("key"), "the newer member keeps its icon")
    }

    func test_folder_member_without_a_valid_lgkicon_blocks_icons_for_everyone() throws {
        // Vector member C never wrote `.lgkicon` (an older desktop): no member publishes icon states.
        let folder = try folder(readers: ["A", "B"])
        let p1 = try phone(folder, "p1", icons: true)
        note(&p1.store.snapshot, Self.n1)
        try setIcon(&p1.store.snapshot, Self.n1, .glyph("key"), at: EngineTests.T0 + 1500)
        try runPhone(folder, p1, "p1")
        XCTAssertEqual(iconIDs(try published(folder, p1.id)), [])
        XCTAssertEqual(choice(p1.store.snapshot, Self.n1), .glyph("key"))
    }

    // MARK: shares and backups

    func test_icon_states_never_reach_a_share() throws {
        let share = try ShareRunnerTests.Share()
        try ShareRunnerTests.put(share.owner, ShareRunnerTests.itemA, "A", body: "shared", in: [share.cid])
        let snap = try share.owner.store.load()
        try share.owner.store.commit(try XCTUnwrap(try ItemIcons.set(itemID: ShareRunnerTests.itemA, to: .glyph("key"),
                                                                     in: snap, now: ShareRunnerTests.t0 + 5)))
        let view = try ShareItemStore(base: share.owner.store, groupID: share.gid, trash: ShareTrash(count: 0)).load()
        XCTAssertEqual(Set(view.records.keys), [ShareRunnerTests.itemA])
        try share.connect()
        try share.run(share.owner)
        try share.run(share.member)
        let member = try share.member.store.load()
        XCTAssertNotNil(member.records[ShareRunnerTests.itemA])
        XCTAssertEqual(iconIDs(member.records.keys), [], "the member's vault gets the item, not the owner's icon")
        XCTAssertEqual(choice(try share.owner.store.load(), ShareRunnerTests.itemA), .glyph("key"))
    }

    func test_a_backup_holds_no_icon_state_and_a_full_restore_keeps_icons_of_live_items() throws {
        let a = Dev("dev-a")
        note(&a.snap, Self.n1)
        try setIcon(&a.snap, Self.n1, .glyph("key"), at: Self.now)
        _ = try view(a, icons: true)   // synced once: the icon has live meta
        // What an export reads (VaultExporter: localView without icons).
        XCTAssertEqual(iconIDs(try view(a, icons: false).keys), [])
        // A full restore keeps the icon of a live item.
        let item = try XCTUnwrap(a.snap.records[Self.n1])
        XCTAssertNotNil(CollectionCatalog.carriedOver(from: a.snap.records, into: [Self.n1: item])[Self.ic(Self.n1)])
        // ...and drops it when the restored vault does not hold the item.
        XCTAssertNil(CollectionCatalog.carriedOver(from: a.snap.records, into: [:])[Self.ic(Self.n1)])
    }
}
