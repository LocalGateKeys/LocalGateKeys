/// Custom item icon sync (contract 2026-11-30 "custom item icons" I3/I4; module docs of `IconStates`). The store holds
/// each `ic:<item id>` state as a record holding its wrapper, so:
///
/// - Published (`addStates`): the stored icon of every live item (`ns` `item` or `entry`), exactly as stored. An icon
///   whose item is not live here (trashed or gone), or that is no longer stored, becomes a tombstone; a stored record
///   that does not check is left alone (no state, meta untouched). Icon states never push the view past the record
///   cap: then none is published and their meta stays (they wait; everything else still syncs).
/// - Applied (`Applier`), after the items: an upsert waits (no meta) until its item is live here; a delete removes the
///   stored icon (only the tombstone meta when none is stored); the engine's conflict copy of an icon state is dropped
///   without a word. Received states are stored verbatim (a picture is never re-encoded: its bytes are in the digest).
enum IconSync {
    /// An icon state, or a conflict copy of one (its id is a plain uuid).
    static func isIconState(_ state: ItemState) -> Bool {
        IconStates.isStateID(state.itemID) || IconStates.isIconWrapper(state.item)
    }

    /// The checked record of the stored icon state `id`, nil when it does not check.
    static func checked(_ id: String, _ wrapper: JSONValue) -> [String: JSONValue]? {
        guard let state = try? ItemState(itemID: id, vv: [:], deleted: false, deletedAt: nil, item: wrapper) else { return nil }
        return try? IconStates.unwrap(state, isCopy: false)
    }

    /// The item id of the icon state id `id`.
    static func itemID(_ id: String) -> String { String(id.dropFirst(IconStates.prefix.count)) }

    // MARK: - local view

    /// Adds the icon states to `states` and returns the meta to keep: `meta` as it was when the view would exceed the
    /// record cap.
    static func addStates(records: [String: JSONValue], skipped: [String: String], meta: [String: SyncMeta],
                          states: inout [String: ItemState], device: String, now: Int64) throws -> [String: SyncMeta] {
        var own: [String: JSONValue] = [:]   // icons of live items, published as stored
        var quiet = Set<String>()            // unreadable here: no state, meta untouched
        for (id, wrapper) in records where IconStates.isStateID(id) {
            guard Identifier.isValid(id), checked(id, wrapper) != nil else { quiet.insert(id); continue }
            let item = itemID(id)
            if skipped[item] != nil { quiet.insert(id); continue }
            // The icon of an item that is not live here (trashed or gone) is not published: it becomes a tombstone.
            if CollectionSync.isLiveItem(item, records) { own[id] = wrapper }
        }
        var work = meta
        var found: [String: ItemState] = [:]
        for (id, wrapper) in own {
            var m = work[id]
            let d = try SyncMeta.digest(wrapper)
            if m == nil || m!.deleted || m!.digest != d {
                guard let vv = try SyncMeta.bumped(m?.vv ?? [:], device: device) else { continue }
                m = try SyncMeta.live(wrapper, vv: vv)
                work[id] = m
            }
            found[id] = try ItemState(itemID: id, vv: m!.vv, deleted: false, deletedAt: nil, item: wrapper)
        }
        for (id, m) in work where IconStates.isStateID(id) && own[id] == nil && !quiet.contains(id) {
            guard Identifier.isValid(id) else { continue }
            var t = m
            if !m.deleted {
                guard let vv = try SyncMeta.bumped(m.vv, device: device) else { continue }
                t = SyncMeta.tomb(vv: vv, deletedAt: now)
                work[id] = t
            }
            found[id] = try ItemState(itemID: id, vv: t.vv, deleted: true, deletedAt: t.deletedAt, item: nil)
        }
        if states.count + found.count > SyncMeta.maxRecords || work.count > SyncMeta.maxRecords { return meta }
        states.merge(found) { _, new in new }
        return work
    }

    // MARK: - apply

    /// Applies the icon states of one personal-group outcome. Pure: works on its own copies of the records and meta,
    /// which the caller takes back.
    struct Applier {
        var records: [String: JSONValue]
        var meta: [String: SyncMeta]
        let device: String
        let now: Int64

        init(records: [String: JSONValue], meta: [String: SyncMeta], device: String, now: Int64) {
            self.records = records; self.meta = meta; self.device = device; self.now = now
        }

        func room(_ id: String) -> Bool { meta[id] != nil || meta.count < SyncMeta.maxRecords }

        /// What this device publishes now for the icon state `id` (nil: nothing, a tombstone).
        func current(_ id: String) -> JSONValue? {
            guard CollectionSync.isLiveItem(IconSync.itemID(id), records), let w = records[id],
                  IconSync.checked(id, w) != nil else { return nil }
            return w
        }

        /// A stored icon this device cannot read: incoming states for it are left out.
        func unreadable(_ id: String) -> Bool {
            guard let w = records[id] else { return false }
            return IconSync.checked(id, w) == nil
        }

        /// `vault-changed` when the icon `id` changed since the view was taken. Without meta there is nothing to
        /// compare (a quiet icon, e.g. of an item the view skipped): a change made since then still fails the commit
        /// on the store's revision.
        func checkFresh(_ id: String) throws {
            guard let m = meta[id] else { return }
            let published = self.current(id)
            let fresh: Bool
            if m.deleted {
                fresh = published == nil
            } else {
                fresh = try published.map { try SyncMeta.digest($0) == m.digest } ?? false
            }
            if !fresh { throw RecordError("vault-changed", id, "The vault changed since the sync view was taken; sync again") }
        }

        /// Stores a checked remote icon state; it waits (no meta) while its item is not live here.
        mutating func upsert(_ s: ItemState) throws -> Bool {
            let sid = s.itemID
            guard let stored = s.item else { throw RecordError(nil, nil, "malformed icon state") }
            guard CollectionSync.isLiveItem(IconSync.itemID(sid), records), room(sid) else { return false }
            let changed = try records[sid].map { try SyncMeta.digest($0) != SyncMeta.digest(stored) } ?? true
            records[sid] = stored
            meta[sid] = try SyncMeta.live(stored, vv: s.vv)
            return changed
        }

        /// The icon goes back to automatic: removed if stored, the tombstone meta written either way.
        mutating func delete(_ s: ItemState, at: Int64) throws -> Bool {
            let sid = s.itemID
            guard room(sid) else { return false }
            let changed = records.removeValue(forKey: sid) != nil
            meta[sid] = SyncMeta.tomb(vv: s.vv, deletedAt: at)
            return changed
        }
    }
}
