import Foundation
#if os(macOS)
import AppSharedMac
#else
import AppShared
#endif

/// A backup this device made, restored into a vault that has data: what it leaves alone.
struct OwnBackupCounts: Equatable, Sendable {
    /// Live in the backup and live here with the same content.
    var alreadyHere = 0
    /// Live in the backup and live here with different content: this vault's copy is kept, never overwritten.
    var keptLocal = 0
}

/// The add-only restore of a device's own backup, shared by the iPhone and the Mac (UX audit 2026-11-18, open
/// point 2; moved from the iPhone's `ImportExportModel` unchanged). No format changes: the backup is read as it is.
enum OwnBackupRestore {
    /// The backup as it is merged here. Another device's backup is merged like a sync. A backup this device made
    /// (same device id) is restored under a stable id derived from its own ("restored:"), so it reads as another
    /// device: into an empty vault (the app was reinstalled, or the vault erased) all of it; into a vault that has
    /// data only what is missing here (add-only): its live items that are not live here, each with a vector that
    /// wins over this vault's deletion of it. Its deletions never come back, and an item live here is never
    /// touched, even when the backup's copy differs (`OwnBackupCounts` counts both).
    static func restorable(_ payload: BackupPayload, into snapshot: StoreSnapshot, device: String,
                           now: Int64) throws -> (payload: BackupPayload, own: OwnBackupCounts?) {
        guard payload.deviceID == device else { return (payload, nil) }
        var copy = payload
        copy.deviceID = UUID5.string(UUID5.make(namespace: VaultExporter.deviceNamespace, name: "restored:" + payload.deviceID))
        // Empty: no item and no licence (collection states alone, e.g. the starters, don't count).
        if snapshot.itemRecords.isEmpty { return (copy, nil) }
        let local: [String: ItemState]
        do { local = try SyncMeta.localView(records: snapshot.records, meta: snapshot.meta, device: device, now: now).states }
        catch { throw PhoneBackup.RestoreError.failed("local-data") }
        var own = OwnBackupCounts()
        var states: [BackupState] = []
        for s in payload.states where !s.deleted && !CollectionStates.isStateID(s.id) && !IconStates.isStateID(s.id) {
            guard let item = s.item else { continue }
            if let here = local[s.id], !here.deleted, let current = here.item {
                if sameContent(current, item) { own.alreadyHere += 1 } else { own.keptLocal += 1 }
                continue
            }
            var state = s
            // Deleted here (a tombstone): one edit by the restored id over both vectors, so the backup's copy wins
            // instead of becoming a conflict copy or losing to the deletion.
            if let tomb = local[s.id] {
                guard let vv = try? VersionVector.bump(VersionVector.max(tomb.vv, s.vv), device: copy.deviceID) else { continue }
                state.vv = vv
            }
            states.append(state)
        }
        copy.states = states
        return (copy, own)
    }

    /// The same item, compared as stored (canonical digest; plain equality when it cannot be encoded).
    static func sameContent(_ a: JSONValue, _ b: JSONValue) -> Bool {
        if let da = try? SyncMeta.digest(a), let db = try? SyncMeta.digest(b) { return da == db }
        return a == b
    }
}
