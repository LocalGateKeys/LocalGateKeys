import XCTest
@testable import LGKCore

// Seeded random convergence of field merge (contract 2026-12-01, F6 and F10), a port of the desktop's
// `tests/test_sync_field_merge_convergence.py` with SplitMix64 seeds (so the runs are not the desktop's runs, but
// the same kinds of runs).
//
// 2 or 3 simulated devices hold engine states, a base store each (`SyncBases`) and a published folder file each. In
// random order they edit units of the same logins, delete, create, sync over Wi-Fi (both sides merge the other's
// view) and through the folder (fold every other file, then publish), lose bases, restore an old backup (states and
// bases roll back; with or without a reported rollback), and one device may join late with no bases and its own copy
// of the seed items. Some devices run today's rule (no bases). After the random steps, quiet rounds run until nothing
// changes. Asserted: every device holds identical states; one more full round changes nothing; every value an edit
// wrote, unless a causally later edit of the same unit (or a delete) replaced it, is in the final item or in a
// conflict copy of it.

private let maxQuietRounds = 4

private func o(_ v: JSONValue?) -> [String: JSONValue] { if case .object(let x)? = v { return x }; return [:] }
private func a(_ v: JSONValue?) -> [JSONValue] { if case .array(let x)? = v { return x }; return [] }
private func canon(_ v: JSONValue?) -> [UInt8] {
    guard let v, let bytes = try? CanonicalJSON.encode(v, dialect: .utf8) else { return Array("null".utf8) }
    return bytes
}

/// Desktop `_seed_item`.
private func seedItem(_ id: String, _ n: Int, _ stamp: Int64) -> JSONValue {
    let record: [String: JSONValue] = [
        "id": .string(id), "kind": .string("web"), "created_at": .int(1000), "updated_at": .int(stamp),
        "label": .string("Site \(n)"), "username": .string("u-" + id), "password": .string("p0"), "notes": .string(""),
        "tags": .array([]), "favorite": .bool(false), "password_history": .array([]), "custom_fields": .array([]),
        "policy": .object(["fill": .string("click")]), "scope": .object(["origin": .string("https://s\(n).example")]),
    ]
    return .object(["ns": .string("entry"), "schema": .int(1), "updated_at": .int(stamp), "record": .object(record)])
}

/// What an edit wrote to a unit: a value, or a removal (supersedes, never checked).
private enum Written: Equatable {
    case removed
    case value(JSONValue)
}

private struct Event {
    let itemID: String
    let unit: [String]   // ["DELETE"] for a delete
    let value: Written
    let author: String
    let vv: [String: Int64]
}

/// Toggles are edited but not checked: a two-valued unit cannot tell "set back" from "unchanged".
private let twoValued: Set<[String]> = [["favorite"], ["ai"]]

private final class Device {
    let dev: String
    var newRule: Bool
    var states: [String: ItemState] = [:]
    var store: SyncBases.Items = [:]
    var active = true
    var snapshot: ([String: ItemState], SyncBases.Items)?
    var skew: Int64
    /// Restored and a peer's witness showed it: today's rule only, no edits, until acknowledged after a catch-up.
    var suspect = false

    init(dev: String, newRule: Bool, skew: Int64) {
        self.dev = dev; self.newRule = newRule; self.skew = skew
    }
}

private final class Sim {
    var rng: SplitMix64
    let seed: UInt64
    let steps: Int
    var clock: Int64 = 2000
    var counter = 0
    var events: [Event] = []
    var files: [String: [ItemState]] = [:]
    var devices: [Device] = []
    var late: Device?
    var ids: [String] = []
    var merged = 0
    var copies = 0

    init(seed: UInt64, steps: Int) throws {
        rng = SplitMix64(seed: seed)
        self.seed = seed
        self.steps = steps
        let n = rng.int(2...3)
        for i in 0..<n {
            let newRule = rng.chance(0.7)
            devices.append(Device(dev: "dev\(i)", newRule: newRule, skew: Int64(rng.int(-3...3))))
        }
        if devices.allSatisfy({ !$0.newRule }) { devices[0].newRule = true }
        if n >= 3 && rng.chance(0.5) {
            late = devices[n - 1]
            late?.active = false
        }
        ids = (0..<rng.int(1...3)).map { "item-\($0)" }
        let first = devices[0]
        for (k, id) in ids.enumerated() {
            first.states[id] = try ItemState(itemID: id, vv: [first.dev: 1], deleted: false, deletedAt: nil,
                                             item: seedItem(id, k, 1500))
        }
    }

    // MARK: helpers

    func tick(_ d: Device) -> Int64 {
        clock += 1
        return Swift.max(1, clock + d.skew)
    }

    func now() -> Int64 { clock * 60 }

    func activeDevices() -> [Device] { devices.filter(\.active) }

    func change(_ d: Device, _ state: ItemState) {
        if d.newRule, let old = d.states[state.itemID], !old.deleted, old != state, let item = old.item {
            SyncBases.remember(&d.store, old.itemID, item, old.vv, now: now())  // R1 / R2
        }
        d.states[state.itemID] = state
    }

    func prune(_ d: Device) {
        let states = d.states
        SyncBases.prune(&d.store, now: now()) { id in states[id].map { !$0.deleted } ?? false }
    }

    // MARK: operations

    func edit(_ d: Device) throws {
        let live = ids.filter { d.states[$0].map { !$0.deleted } ?? false }
        if live.isEmpty { return }
        let id = rng.pick(live)
        let old = d.states[id]!
        var wrapper = o(old.item)
        var rec = o(wrapper["record"])
        let stamp = tick(d)
        let vv = try VersionVector.bump(old.vv, device: d.dev)
        var written: [([String], Written)] = []
        let kinds = ["label", "password", "notes", "tag", "untag", "field", "unfield", "fill", "ai", "origin", "favorite"]
        let count = rng.int(1...2)
        for kind in rng.sample(kinds, count) {
            counter += 1
            let n = counter
            switch kind {
            case "label":
                rec["label"] = .string("label-\(n)")
                written.append((["label"], .value(rec["label"]!)))
            case "password":
                let row: JSONValue = .object(["changed_at": .int(stamp), "password": rec["password"] ?? .string("")])
                rec["password_history"] = .array(Array(([row] + a(rec["password_history"])).prefix(10)))
                rec["password"] = .string("pw-\(n)")
                written.append((["password"], .value(rec["password"]!)))
            case "notes":
                rec["notes"] = .string("note-\(n)")
                written.append((["notes"], .value(rec["notes"]!)))
            case "tag":
                rec["tags"] = .array(a(rec["tags"]) + [JSONValue.string("t\(n)")])
                written.append((["tag", "t\(n)"], .value(.bool(true))))
            case "untag":
                let tags = a(rec["tags"])
                if tags.isEmpty { continue }
                let gone = rng.pick(tags)
                rec["tags"] = .array(tags.filter { $0 != gone })
                if case .string(let name) = gone { written.append((["tag", name], .removed)) }
            case "field":
                let name = rng.pick(["PIN", "Door", "Code"])
                let rows = a(rec["custom_fields"]).filter { o($0)["name"] != .string(name) }
                rec["custom_fields"] = .array(rows + [JSONValue.object(["name": .string(name), "value": .string("v\(n)")])])
                written.append((["field", name], .value(.string("v\(n)"))))
            case "unfield":
                let rows = a(rec["custom_fields"])
                if rows.isEmpty { continue }
                let picked = o(rng.pick(rows))["name"]
                rec["custom_fields"] = .array(rows.filter { o($0)["name"] != picked })
                if case .string(let name)? = picked { written.append((["field", name], .removed)) }
            case "fill":
                var policy = o(rec["policy"])
                policy["fill"] = .string("f\(n)")
                rec["policy"] = .object(policy)
                written.append((["fill"], .value(.string("f\(n)"))))
            case "ai":
                var scope = o(rec["scope"])
                let on = scope["ai_agents"] == .bool(true)
                scope["ai_agents"] = .bool(!on)
                rec["scope"] = .object(scope)
                written.append((["ai"], .value(.bool(!on))))
            case "origin":
                var scope = o(rec["scope"])
                scope["origin"] = .string("https://o\(n).example")
                rec["scope"] = .object(scope)
                written.append((["origin"], .value(.string("https://o\(n).example"))))
            default:  // favorite
                let on = rec["favorite"] == .bool(true)
                rec["favorite"] = .bool(!on)
                written.append((["favorite"], .value(.bool(!on))))
            }
        }
        if written.isEmpty { return }
        rec["updated_at"] = .int(stamp)
        wrapper["updated_at"] = .int(stamp)
        wrapper["record"] = .object(rec)
        change(d, try ItemState(itemID: id, vv: vv, deleted: false, deletedAt: nil, item: .object(wrapper)))
        // A later write of the same unit in this edit wins.
        var last: [[String]: Written] = [:]
        var order: [[String]] = []
        for (unit, value) in written {
            if last[unit] == nil { order.append(unit) }
            last[unit] = value
        }
        for unit in order { events.append(Event(itemID: id, unit: unit, value: last[unit]!, author: d.dev, vv: vv)) }
    }

    func delete(_ d: Device) throws {
        let live = ids.filter { d.states[$0].map { !$0.deleted } ?? false }
        if live.isEmpty || rng.chance(0.6) { return }
        let id = rng.pick(live)
        let vv = try VersionVector.bump(d.states[id]!.vv, device: d.dev)
        change(d, try ItemState(itemID: id, vv: vv, deleted: true, deletedAt: tick(d), item: nil))
        prune(d)
        events.append(Event(itemID: id, unit: ["DELETE"], value: .removed, author: d.dev, vv: vv))
    }

    func create(_ d: Device) throws {
        let id = "item-\(ids.count)"
        ids.append(id)
        d.states[id] = try ItemState(itemID: id, vv: [d.dev: 1], deleted: false, deletedAt: nil,
                                     item: seedItem(id, ids.count, tick(d)))
    }

    func fold(_ d: Device, _ views: [PeerView]) throws {
        if views.isEmpty { return }
        let fieldOn = d.newRule && !d.suspect
        let outcome: MergeOutcome
        if fieldOn {
            let inputs = FieldMergeInputs(bases: SyncBases.candidates(SyncBases.encode(d.store)), accept: { _ in true })
            outcome = Engine.fold(local: d.states, views: views, ownDeviceID: d.dev, fieldMerge: inputs).outcome
        } else {
            outcome = Engine.fold(local: d.states, views: views).outcome
        }
        for s in outcome.upserts + outcome.deletes + outcome.copies { change(d, s) }
        merged += outcome.merged.count
        copies += outcome.copies.count
        if fieldOn {
            for (loc, remote) in outcome.conflicts + outcome.merged {  // R3
                for side in [loc, remote] where !side.deleted {
                    if let item = side.item { SyncBases.remember(&d.store, side.itemID, item, side.vv, now: now()) }
                }
            }
            prune(d)
        }
    }

    func view(_ d: Device) -> PeerView {
        PeerView(deviceID: d.dev, states: d.states.values.sorted { $0.itemID < $1.itemID })
    }

    func wifi(_ x: Device, _ y: Device) throws {
        let vx = view(x), vy = view(y)
        try fold(x, [vy])
        try fold(y, [vx])
    }

    func folder(_ d: Device) throws {
        let views = files.keys.sorted().filter { $0 != d.dev }.map { PeerView(deviceID: $0, states: files[$0]!) }
        try fold(d, views)
        files[d.dev] = view(d).states
    }

    func loseBases(_ d: Device) {
        for id in d.store.keys.sorted() where rng.chance(0.5) { d.store[id] = nil }
    }

    func others(_ d: Device) -> [PeerView] { activeDevices().filter { $0 !== d }.map(view) }

    func restore(_ d: Device) throws {
        guard let snap = d.snapshot else { return }
        d.states = snap.0
        d.store = snap.1
        // Edits nobody holds any more were undone by the restore itself, not by sync.
        let holders = activeDevices()
        events = events.filter { e in
            holders.contains { other in
                guard let s = other.states[e.itemID] else { return false }
                return (s.vv[e.author] ?? 0) >= (e.vv[e.author] ?? 0)
            }
        }
        files[d.dev] = view(d).states
        if rng.chance(0.5) {
            // A peer's witness reports the rollback: syncs go on with today's rule, edits wait for the user.
            d.suspect = true
        } else {
            // Not reported: a catch-up from every peer with field merge on; the rolled-back guard keeps the merge
            // from reusing a published counter.
            try fold(d, others(d))
            files[d.dev] = view(d).states
        }
    }

    func acknowledge(_ d: Device) throws {
        try fold(d, others(d))
        d.suspect = false
        files[d.dev] = view(d).states
    }

    func joinLate() throws {
        guard let d = late else { return }
        d.active = true
        for (k, id) in ids.prefix(2).enumerated() where rng.chance(0.5) {
            // The same source item, restamped by an import on this device.
            d.states[id] = try ItemState(itemID: id, vv: [d.dev: 1], deleted: false, deletedAt: nil,
                                         item: seedItem(id, k, 1500 + Int64(rng.int(0...9))))
        }
    }

    func step() throws {
        if let late, !late.active, rng.chance(0.08) { try joinLate() }
        let devs = activeDevices()
        let d = rng.pick(devs)
        let roll = rng.unit()
        if d.suspect && roll < 0.46 {
            if rng.chance(0.3) { try acknowledge(d) }
        } else if roll < 0.38 {
            try edit(d)
        } else if roll < 0.43 {
            try delete(d)
        } else if roll < 0.46 {
            try create(d)
        } else if roll < 0.66 && devs.count > 1 {
            try wifi(d, rng.pick(devs.filter { $0 !== d }))
        } else if roll < 0.86 {
            try folder(d)
        } else if roll < 0.91 {
            loseBases(d)
        } else if roll < 0.95 {
            d.snapshot = (d.states, d.store)
        } else {
            try restore(d)
        }
    }

    // MARK: the end

    func fingerprint(_ d: Device) -> [String: [UInt8]] {
        d.states.mapValues { s in
            let vv = s.vv.keys.sorted().map { "\($0)=\(s.vv[$0]!)" }.joined(separator: ",")
            var at = "nil"
            if let t = s.deletedAt { at = String(t) }
            return Array("\(vv)|\(s.deleted)|\(at)|".utf8) + (s.item == nil ? Array("none".utf8) : canon(s.item))
        }
    }

    func fullRound() throws {
        let devs = activeDevices()
        for d in devs { try folder(d) }
        for i in devs.indices {
            for j in devs.indices where j > i { try wifi(devs[i], devs[j]) }
        }
    }

    /// The number of quiet rounds it took; fails the test (and returns nil) when it does not converge.
    func run() throws -> Int? {
        for _ in 0..<steps { try step() }
        if let late, !late.active { try joinLate() }
        for d in devices {
            d.skew = 0
            if d.suspect { try acknowledge(d) }
        }
        for rounds in 1...maxQuietRounds {
            try fullRound()
            let prints = devices.map(fingerprint)
            if prints.allSatisfy({ $0 == prints[0] }) {
                try fullRound()  // no ping-pong: nothing moves any more
                XCTAssertEqual(devices.map(fingerprint), prints, "seed \(seed): ping-pong")
                return rounds
            }
        }
        XCTFail("seed \(seed): no convergence in \(maxQuietRounds) quiet rounds")
        return nil
    }

    func holds(_ record: [String: JSONValue], _ e: Event) -> Bool {
        guard case .value(let value) = e.value else { return false }
        switch e.unit[0] {
        case "tag": return a(record["tags"]).contains(.string(e.unit[1]))
        case "field":
            return a(record["custom_fields"]).contains(.object(["name": .string(e.unit[1]), "value": value]))
        case "fill": return o(record["policy"])["fill"] == value
        case "ai": return (o(record["scope"])["ai_agents"] ?? .bool(false)) == value
        case "origin": return o(record["scope"])["origin"] == value
        default: return record[e.unit[0]] == value
        }
    }

    func checkNoSilentLoss() {
        let final = devices[0].states
        for e in events {
            if e.value == .removed || twoValued.contains(e.unit) { continue }
            let replaced = events.contains { other in
                other.itemID == e.itemID && (other.unit == e.unit || other.unit == ["DELETE"])
                    && (try? VersionVector.compare(other.vv, e.vv)) == .a
            }
            if replaced { continue }  // a causally later edit of the unit (or a delete) replaced it
            let holders = final.values.compactMap { s -> [String: JSONValue]? in
                guard !s.deleted else { return nil }
                let record = o(o(s.item)["record"])
                return record["username"] == .string("u-" + e.itemID) ? record : nil
            }
            XCTAssertTrue(holders.contains { holds($0, e) },
                          "seed \(seed): \(e.unit)=\(e.value) by \(e.author) at \(e.vv) on \(e.itemID) lost")
        }
    }
}

private func seedLogin(_ label: String, tags: [String] = [], password: String = "p0", stamp: Int64 = 1500) -> JSONValue {
    var w = o(seedItem("item-0", 0, stamp))
    var r = o(w["record"])
    r["label"] = .string(label)
    r["tags"] = .array(tags.map { JSONValue.string($0) })
    r["password"] = .string(password)
    w["record"] = .object(r)
    return .object(w)
}

final class FieldMergeConvergenceTests: XCTestCase {
    static let fastRuns: UInt64 = 40
    static let fastSteps = 45

    func test_random_devices_converge_without_silent_loss() throws {
        var merged = 0
        for seed in 0..<Self.fastRuns {
            let sim = try Sim(seed: seed, steps: Self.fastSteps)
            _ = try sim.run()
            sim.checkNoSilentLoss()
            merged += sim.merged
        }
        XCTAssertGreaterThan(merged, 0)  // the runs do exercise field merge
    }

    /// Spec R2 defence: a store or fold that saw two contents at the meet never field-merges.
    func test_two_contents_under_one_vector_make_no_base() throws {
        let baseA = seedItem("item-0", 0, 1500)
        var bodyB = o(seedItem("item-0", 0, 1501))
        var recB = o(bodyB["record"])
        recB["notes"] = .string("other content at the same vector")
        bodyB["record"] = .object(recB)
        let baseB = JSONValue.object(bodyB)
        var loc = o(baseA), rem = o(baseA)
        var locRec = o(loc["record"]), remRec = o(rem["record"])
        locRec["label"] = .string("L")
        loc["record"] = .object(locRec)
        remRec["password"] = .string("R")
        remRec["updated_at"] = .int(1600)
        rem["record"] = .object(remRec)
        rem["updated_at"] = .int(1600)
        let meetVV: [String: Int64] = ["dev0": 1, "dev1": 1]
        let out = try Engine.merge(
            local: ["item-0": try ItemState(itemID: "item-0", vv: ["dev0": 2, "dev1": 1], deleted: false, deletedAt: nil,
                                            item: .object(loc))],
            remote: [try ItemState(itemID: "item-0", vv: ["dev0": 1, "dev1": 2], deleted: false, deletedAt: nil,
                                   item: .object(rem))],
            bases: ["item-0": [(meetVV, baseA), (meetVV, baseB)]], deviceID: "dev0")
        XCTAssertTrue(out.merged.isEmpty)  // today's rule
        XCTAssertEqual(out.copies.count, 1)
    }

    /// Guard 2 (desktop `test_a_rolled_back_device_never_reuses_a_published_counter`): restored dev0 folds dev1 (no
    /// trace of its lost edit), then dev2 (holds it); the lost edit survives. Without the rolled-back guard the first
    /// merge bumps dev0 to 2, the counter of the lost edit dev2 holds, and dev2's version then looks dominated.
    func test_a_rolled_back_device_never_reuses_a_published_counter() throws {
        let base = seedLogin("Site 0")
        let restored = try ItemState(itemID: "item-0", vv: ["dev0": 1, "dev1": 4, "dev2": 1], deleted: false, deletedAt: nil,
                                     item: seedLogin("Mine", stamp: 1600))
        let fromDev1 = try ItemState(itemID: "item-0", vv: ["dev1": 5, "dev2": 2], deleted: false, deletedAt: nil,
                                     item: seedLogin("Site 0", password: "new", stamp: 1700))
        let fromDev2 = try ItemState(itemID: "item-0", vv: ["dev0": 2, "dev1": 4, "dev2": 2], deleted: false, deletedAt: nil,
                                     item: seedLogin("Mine", tags: ["lost-edit"], stamp: 1800))
        let views = [PeerView(deviceID: "dev1", states: [fromDev1]), PeerView(deviceID: "dev2", states: [fromDev2])]
        XCTAssertEqual(Engine.rolledBackIDs(["item-0": restored], views, "dev0"), ["item-0"])
        let inputs = FieldMergeInputs(bases: ["item-0": [(["dev1": 4, "dev2": 1], base)]], accept: { _ in true })
        let outcome = Engine.fold(local: ["item-0": restored], views: views, ownDeviceID: "dev0", fieldMerge: inputs).outcome
        let held = (outcome.upserts + outcome.copies).filter { !$0.deleted }.map { o(o($0.item)["record"]) }
        XCTAssertTrue(held.contains { a($0["tags"]).contains(.string("lost-edit")) })
        XCTAssertTrue(outcome.merged.isEmpty)  // today's rule for this id in this run
    }
}
