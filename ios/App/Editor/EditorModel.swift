import Foundation
import Observation
#if os(macOS)
import AppSharedMac
#else
import AppShared
#endif

/// `needsOwner`: the change loosens an access rule (feature pack §4) and needs the owner check first.
enum SaveResult: Equatable { case saved, unchanged, needsPro, needsPunycode, invalid, failed, needsOwner }

/// One custom field row in the editor (contract 2026-11-18 F4): `{name, value, hidden}`, hidden by default as on
/// Windows and the Mac. Two rows are equal when their name, value and hidden flag are; `id` only keeps a row's place
/// on screen.
struct EditorCustomField: Identifiable, Equatable, Sendable {
    let id: UUID
    var name: String
    var value: String
    var hidden: Bool

    init(id: UUID = UUID(), name: String = "", value: String = "", hidden: Bool = true) {
        self.id = id; self.name = name; self.value = value; self.hidden = hidden
    }

    static func == (a: EditorCustomField, b: EditorCustomField) -> Bool {
        a.name == b.name && a.value == b.value && a.hidden == b.hidden
    }
}

/// Create, edit and delete one record. Records go through LGKCore `Normalise.normalForm` and `Wrapper.make`,
/// and are committed through the store; deletes write a `SyncMeta` tombstone.
@MainActor
@Observable
final class EditorModel {
    let kind: EditorKind
    let isNew: Bool
    private(set) var values: [String: String] = [:]
    private(set) var error: String?
    private(set) var needsPunycode = false
    /// Inline error for the 2FA secret field.
    private(set) var totpError: String?
    /// 2FA lock (spec 2026-12-02): the person pressed Remove on a sealed 2FA secret; the save drops it.
    private(set) var sealedTOTPRemoved = false
    /// 2FA lock: the save has a new 2FA secret to seal but the 2FA codes are locked; the view asks for the 2FA
    /// password and saves again.
    private(set) var needsTOTPUnlock = false
    /// Inline error for the Website field (`WebsiteInput` wording, never the normaliser's).
    private(set) var websiteError: String?
    /// Inline error for the Amount field.
    private(set) var amountError: String?
    var showUpgrade = false
    /// The Mac's tags field: when set, replaces the record's `tags` (already normalised). nil leaves them as stored.
    var tags: [String]?
    /// The id the last successful save wrote (a new item's generated id).
    private(set) var savedID: String?
    /// Delete found the item gone already (a sync removed it): the view says so and closes.
    private(set) var alreadyRemoved = false
    /// Collections (sub-plan 07): the catalog and the item's memberships as the picker shows them, read once by
    /// `loadCollections()`. A save writes the memberships in the same commit as the record, and only when they changed.
    private(set) var collections: [CollectionCatalog.Collection] = []
    /// Collections that are view only here: the picker shows them locked.
    private(set) var readOnlyCollections: Set<String> = []
    var memberships: Set<String> = []
    @ObservationIgnored private var originalMemberships: Set<String> = []
    @ObservationIgnored private var collectionsLoaded = false
    /// The item is in a collection shared with this vault as view only: it opens read-only and every save or delete is
    /// refused (`readOnlyItemText`).
    private(set) var isReadOnly = false
    /// Custom fields (contract 2026-11-18 F4): a web login's `custom_fields`, a typed item's `payload.fields`. A save
    /// writes them only when they changed, so opening and saving an item leaves its stored rows as they were.
    private(set) var customFields: [EditorCustomField] = []
    /// Inline errors under the custom field rows (by row id), and under the section (more than 50 rows).
    private(set) var customFieldErrors: [UUID: String] = [:]
    private(set) var customFieldsError: String?
    @ObservationIgnored private var originalCustomFields: [EditorCustomField] = []

    @ObservationIgnored private let store: any ItemStore
    @ObservationIgnored private let pro: ProModel
    @ObservationIgnored private let clock: any UnixClock
    @ObservationIgnored private let random: any RandomSource
    @ObservationIgnored private let id: String?
    /// The record as stored, untouched, so an unchanged save writes nothing.
    @ObservationIgnored private let original: [String: JSONValue]?
    /// Commits run inside a background task (the store holds a flock in the app-group container).
    @ObservationIgnored private let background: any BackgroundTasking
    /// The Mac records a login's replaced password in `password_history` like the desktop (`vault.py`);
    /// off by default, so the iPhone keeps the stored history untouched.
    @ObservationIgnored private let keepsPasswordHistory: Bool
    /// A stored wrapper of this item that differs from `original` and may still be saved over: the one the last
    /// `changedWhileEditingText` warned about ("Save again to keep your version"), or the one this editor last wrote.
    /// Any other change that arrived since the editor opened warns first.
    @ObservationIgnored private var acceptedStored: JSONValue?

    init(store: any ItemStore, pro: ProModel, editing item: VaultItem?, kind: EditorKind,
         clock: any UnixClock, random: any RandomSource, background: (any BackgroundTasking)? = nil,
         keepsPasswordHistory: Bool = false) {
        self.store = store; self.pro = pro; self.clock = clock; self.random = random
        self.keepsPasswordHistory = keepsPasswordHistory
        self.background = background ?? PlatformBackgroundTasks.make()
        self.kind = item.flatMap { EditorKind(kind: $0.kind) } ?? kind
        isNew = item == nil; id = item?.id; original = item?.record
        if let r = item?.record { values = Self.values(of: r, kind: self.kind) } else { values = self.kind.defaults }
        if let r = item?.record { customFields = Self.customFields(of: r, kind: self.kind) }
        originalCustomFields = customFields
    }

    /// Reads the collections and this item's memberships once (a second call, e.g. after the picker closes, keeps what
    /// was picked), and whether the item is read-only here.
    func loadCollections() {
        guard !collectionsLoaded, let snap = try? store.load() else { return }
        collectionsLoaded = true
        collections = CollectionCatalog.collections(in: snap)
        readOnlyCollections = Self.readOnlyCollectionIDs(in: snap)
        if let id {
            let current = Set(CollectionCatalog.memberships(of: id, in: snap))
            originalMemberships = current
            memberships = current
            isReadOnly = Self.itemIsReadOnly(id, in: snap)
        }
    }

    /// The picked collections' names ("None" for none); ids of collections this device does not know are not shown.
    var membershipSummary: String {
        let names = collections.filter { memberships.contains($0.id) }.map(\.name)
        return names.isEmpty ? String(localized: "None") : names.joined(separator: ", ")
    }

    /// The edited item's id (nil: a new item) and its record as stored, for the unsaved draft (EditorDraft.swift).
    var editingID: String? { id }
    var originalRecord: [String: JSONValue]? { original }

    /// A restored draft's form replaces the values shown (Task 6, EditorDraft.swift). `customFields` nil (a draft written
    /// before custom fields) keeps the rows the editor opened with.
    func restore(_ form: [String: String], customFields rows: [EditorCustomField]? = nil) {
        values = form; error = nil; needsPunycode = false; totpError = nil; websiteError = nil; amountError = nil
        if let rows { customFields = rows }
        customFieldErrors = [:]; customFieldsError = nil
    }

    // MARK: custom fields

    nonisolated static let maxCustomFields = Normalise.maxCustomFields
    nonisolated static let maxCustomFieldName = Normalise.maxCustomFieldName
    nonisolated static let maxCustomFieldValue = Normalise.maxCustomFieldValue
    nonisolated static let customFieldsHelp = String(localized: "Hidden fields are masked on screen and treated like passwords when exported.")

    /// The rows as stored: a login's `custom_fields` (a row without `hidden` is hidden, as `LoginExtrasModel` reads it),
    /// a typed item's `payload.fields`.
    nonisolated static func customFields(of r: [String: JSONValue], kind: EditorKind) -> [EditorCustomField] {
        let rows = kind == .web ? (r["custom_fields"]?.arrayValue ?? []) : (r["payload"]?.objectValue?["fields"]?.arrayValue ?? [])
        return rows.compactMap { row in
            guard case .object(let o) = row else { return nil }
            let hidden = kind == .web ? (o["hidden"] == nil || o["hidden"] == .bool(true)) : o["hidden"] == .bool(true)
            return EditorCustomField(name: o["name"]?.stringValue ?? "", value: o["value"]?.stringValue ?? "", hidden: hidden)
        }
    }

    /// The rows a save writes: names trimmed, rows with neither name nor value dropped (`LoginExtrasModel.filledFields`).
    nonisolated static func filledCustomFields(_ rows: [EditorCustomField]) -> [EditorCustomField] {
        rows.filter { !$0.name.trimmingCharacters(in: .whitespaces).isEmpty || !$0.value.isEmpty }
            .map { EditorCustomField(id: $0.id, name: $0.name.trimmingCharacters(in: .whitespaces), value: $0.value, hidden: $0.hidden) }
    }

    /// The limits of F1, checked the way the normaliser counts (code points): an error per row (by id) and one for the
    /// section. Empty rows are never saved, so they are never wrong.
    nonisolated static func customFieldProblems(_ rows: [EditorCustomField]) -> (rows: [UUID: String], section: String?) {
        let filled = filledCustomFields(rows)
        var out: [UUID: String] = [:]
        for f in filled {
            if f.name.isEmpty {
                out[f.id] = String(localized: "Give this field a name")
            } else if f.name.unicodeScalars.count > maxCustomFieldName {
                out[f.id] = String(localized: "Name is longer than \(maxCustomFieldName) characters")
            } else if f.value.unicodeScalars.count > maxCustomFieldValue {
                out[f.id] = String(localized: "Value is longer than \(maxCustomFieldValue) characters")
            }
        }
        let section = filled.count > maxCustomFields ? String(localized: "At most \(maxCustomFields) custom fields") : nil
        return (out, section)
    }

    /// The rows differ from what the editor opened with (empty rows do not count).
    var customFieldsChanged: Bool {
        Self.filledCustomFields(customFields) != Self.filledCustomFields(originalCustomFields)
    }

    var canAddCustomField: Bool { customFields.count < Self.maxCustomFields }

    func customField(_ id: UUID) -> EditorCustomField? { customFields.first { $0.id == id } }

    /// A new empty row, hidden by default; none past 50.
    func addCustomField() {
        guard canAddCustomField else { customFieldsError = String(localized: "At most \(Self.maxCustomFields) custom fields"); return }
        customFields.append(EditorCustomField())
        customFieldsError = nil; error = nil
    }

    func updateCustomField(_ id: UUID, _ change: (inout EditorCustomField) -> Void) {
        guard let i = customFields.firstIndex(where: { $0.id == id }) else { return }
        change(&customFields[i])
        customFieldErrors[id] = nil; customFieldsError = nil; error = nil
    }

    func removeCustomField(_ id: UUID) {
        customFields.removeAll { $0.id == id }
        customFieldErrors[id] = nil; customFieldsError = nil; error = nil
    }

    /// The stored shape of `rows`: `{name, value, hidden}` objects.
    nonisolated static func customFieldsJSON(_ rows: [EditorCustomField]) -> JSONValue {
        .array(filledCustomFields(rows).map { .object(["name": .string($0.name), "value": .string($0.value), "hidden": .bool($0.hidden)]) })
    }

    var titleKey: String { kind == .web ? "label" : "title" }
    /// Free plan: an existing 2FA code stays (and can be cleared); adding or changing one needs Pro.
    var totpNeedsPro: Bool { (kind == .web || kind == .appLogin) && !pro.isPro }
    func value(_ key: String) -> String { values[key] ?? "" }
    func set(_ key: String, _ v: String) {
        values[key] = v; error = nil
        if key == "origin" || key == "url" { needsPunycode = false; websiteError = nil }
        if key == "totp" { totpError = nil }
        if key == "amount_minor" || key == "currency" { amountError = nil }
    }

    static let migrationQRMessage = String(localized: "This QR code moves several accounts out of an authenticator app. Use Scan QR code (next to New item) to add them all.")
    static let notTOTPQRMessage = String(localized: "This QR code is not a 2FA setup code.")
    static let totpCameraMessage = String(localized: "The camera is not available. Paste the setup key instead.")

    /// A QR code scanned for the 2FA field: a setup code (otpauth link or Base32 secret) fills the field,
    /// anything else leaves it as it was and explains why.
    func scanTOTP(_ code: String) {
        let text = code.trimmingCharacters(in: .whitespacesAndNewlines)
        let isOtpauth = text.lowercased().hasPrefix("otpauth")
        if text.lowercased().hasPrefix("otpauth-migration:") {
            // An authenticator export with one account fills the field; several go through Scan QR code.
            guard let batch = try? OTPMigration.parse(text), batch.batchSize == 1, batch.accounts.count == 1,
                  batch.skipped.isEmpty else { totpError = Self.migrationQRMessage; return }
            set("totp", batch.accounts[0].uri)
            return
        }
        do {
            guard try TOTP.parseField(text) != nil else { totpError = Self.notTOTPQRMessage; return }
            set("totp", text)
        } catch let e as TOTPError where isOtpauth {
            totpError = TOTP.message(for: e)
        } catch { totpError = Self.notTOTPQRMessage }
    }

    func totpCameraUnavailable() { totpError = Self.totpCameraMessage }

    /// A QR image (Photos, or an image file on the Mac) had no usable 2FA code: fixed text, never the payload.
    func totpScanFailed(_ message: String) { totpError = message }

    static func values(of r: [String: JSONValue], kind: EditorKind) -> [String: String] {
        var out: [String: String] = [:]
        let payload = r["payload"]?.objectValue ?? [:]
        for f in kind.fields {
            switch (kind, f.key) {
            case (.web, "origin"): out[f.key] = r["scope"]?.objectValue?["origin"]?.stringValue
            case (.web, "totp"): out[f.key] = r["totp"]?.objectValue?["secret"]?.stringValue
            case (.appLogin, "totp"): out[f.key] = payload["totp"]?.objectValue?["secret"]?.stringValue
            case (.web, _), (_, "title"): out[f.key] = r[f.key]?.stringValue
            default:
                switch payload[f.key] {
                case .bool(let b)?: out[f.key] = b ? "true" : "false"
                default: out[f.key] = payload[f.key]?.stringValue
                }
            }
        }
        if kind.isPurchaseLike {
            // The desktop's empty amount is 0 in "XXX" (no currency): shown as blank fields.
            let code = payload["currency"]?.stringValue ?? ""
            let minor: Int64 = if case .int(let n)? = payload["amount_minor"] { n } else { 0 }
            out["currency"] = code == "XXX" ? "" : code
            out["amount_minor"] = minor == 0 && (code == "XXX" || code.isEmpty) ? "" : Amount.text(minor: minor, currency: code)
        }
        return out.compactMapValues { $0 }
    }

    // MARK: building the record

    /// A changed Website moves the login: the URL rows on the old site (its exact-origin row and any imported page
    /// address there) give way to the new exact origin as `urls[0]`, which the desktop treats as authoritative
    /// (`migrate_web_scope`); rows on other sites stay.
    static func movedRows(_ rows: [JSONValue], from old: String, to new: String) -> JSONValue {
        let first: JSONValue = .object(["url": .string(new), "match": .string("exact_origin")])
        let kept = rows.filter { row in
            guard let url = row.objectValue?["url"]?.stringValue ?? row.stringValue else { return false }
            guard let origin = try? Origin.originOf(url) else { return true }
            let match = row.objectValue?["match"]?.stringValue ?? "exact_origin"
            if origin.utf8.elementsEqual(old.utf8) { return false }
            return !(origin.utf8.elementsEqual(new.utf8) && match == "exact_origin")
        }
        return .array([first] + kept)
    }

    /// The record with the form applied over the original (unknown fields kept). An empty field the record
    /// never had is not added, so opening and saving changes nothing.
    func edited() throws -> [String: JSONValue] {
        var r = original ?? newRecord()
        var payload = r["payload"]?.objectValue ?? [:]
        var scope = r["scope"]?.objectValue ?? [:]
        for f in kind.fields {
            let v = values[f.key] ?? ""
            switch (kind, f.key) {
            case (.web, "origin"):
                // Required for web logins; what was typed is reduced to its origin first.
                let new = try WebsiteInput.origin(v)
                if let old = scope["origin"]?.stringValue, !old.utf8.elementsEqual(new.utf8), let rows = scope["urls"]?.arrayValue {
                    scope["urls"] = Self.movedRows(rows, from: old, to: new)
                }
                scope["origin"] = .string(new)
            case (.web, "totp"):
                r["totp"] = try Self.totp(v, current: r["totp"], removeSealed: sealedTOTPRemoved)
            case (.appLogin, "totp"):
                payload["totp"] = try Self.totp(v, current: payload["totp"], removeSealed: sealedTOTPRemoved)
            case (.web, _), (_, "title"):
                if !v.isEmpty || r[f.key] != nil { r[f.key] = .string(v) }
            case (_, "amount_minor"), (_, "currency"):
                break   // below, together
            default:
                if f.control == .toggle {
                    if !v.isEmpty || payload[f.key] != nil { payload[f.key] = .bool(v == "true") }
                } else if !v.isEmpty || payload[f.key] != nil { payload[f.key] = .string(v) }
            }
        }
        if kind.isPurchaseLike {
            // Both or neither (the desktop refuses one alone). A saved amount is never dropped, only zeroed.
            let amount = (values["amount_minor"] ?? "").trimmingCharacters(in: .whitespaces)
            let typed = (values["currency"] ?? "").trimmingCharacters(in: .whitespaces).uppercased()
            if amount.isEmpty && payload["amount_minor"] == nil {
                payload["amount_minor"] = nil; payload["currency"] = nil
            } else {
                let code = typed.isEmpty ? (payload["currency"]?.stringValue ?? "XXX") : typed
                payload["currency"] = .string(code)
                payload["amount_minor"] = .int(try Amount.minorUnits(amount, currency: code))
            }
        }
        // Custom fields only when edited: an untouched item keeps its stored rows (and an empty typed list is left out by
        // the normaliser, so removing the last row returns the wrapper to schema 1).
        if customFieldsChanged {
            if kind == .web { r["custom_fields"] = Self.customFieldsJSON(customFields) } else { payload["fields"] = Self.customFieldsJSON(customFields) }
        }
        if kind == .web { r["scope"] = .object(scope) } else { r["payload"] = .object(payload) }
        if let tags, !(tags.isEmpty && r["tags"] == nil) { r["tags"] = .array(tags.map(JSONValue.string)) }
        return r
    }

    /// The `totp` value for the 2FA field, in the desktop editor's `config()` shape: {secret, algorithm, digits,
    /// period}; a bare secret keeps the stored algorithm/digits/period. An empty field removes it; a field
    /// showing the stored secret leaves the stored value as it was. 2FA lock: a sealed secret is never shown in the
    /// field, so an empty field keeps it as stored unless `removeSealed` (the Remove button); a typed secret replaces it
    /// (the save seals the new one while the lock is on).
    static func totp(_ text: String, current: JSONValue?, removeSealed: Bool = false) throws -> JSONValue? {
        let existing = current?.objectValue
        if text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            if TOTPLock.isSealed(existing) { return removeSealed ? nil : current }
            return existing == nil ? current : nil
        }
        if let existing, existing["secret"]?.stringValue == text { return current }
        var defaults = TOTPConfig(secret: "")
        if let e = existing {
            if case .string(let a)? = e["algorithm"] { defaults.algorithm = a }
            if case .int(let d)? = e["digits"] { defaults.digits = Int(d) }
            if case .int(let p)? = e["period"] { defaults.period = Int(p) }
        }
        guard let c = try TOTP.parseField(text, defaults: defaults) else { return nil }
        return .object(["secret": .string(c.secret), "algorithm": .string(c.algorithm),
                        "digits": .int(Int64(c.digits)), "period": .int(Int64(c.period))])
    }

    private func newRecord() -> [String: JSONValue] { Self.newRecord(kind: kind, now: clock.now, random: random) }

    /// An empty record of `kind` (the Safari import starts web logins from it too).
    nonisolated static func newRecord(kind: EditorKind, now: Int64, random: any RandomSource) -> [String: JSONValue] {
        let now = JSONValue.int(now)
        var r: [String: JSONValue] = ["id": .string(uuid4(random)), "kind": .string(kind.rawValue),
                                      "created_at": now, "updated_at": now, "favorite": .bool(false), "tags": .array([])]
        if kind == .web {
            r["label"] = .string(""); r["username"] = .string(""); r["password"] = .string(""); r["scope"] = .object([:])
        } else {
            r["title"] = .string(""); r["payload"] = .object([:])
        }
        return r
    }

    /// Python `str(uuid.uuid4())`.
    nonisolated static func uuid4(_ random: any RandomSource) -> String {
        var b = random.bytes(count: 16)
        b[6] = (b[6] & 0x0F) | 0x40; b[8] = (b[8] & 0x3F) | 0x80
        let h = b.map { String(format: "%02x", $0) }.joined()
        let c = Array(h)
        return [0..<8, 8..<12, 12..<16, 16..<20, 20..<32].map { String(c[$0]) }.joined(separator: "-")
    }

    /// Byte comparison of canonical forms (Swift `String ==` is canonical equivalence; Python's is not).
    static func same(_ a: JSONValue, _ b: JSONValue) -> Bool {
        guard let x = try? CanonicalJSON.encode(a, dialect: .utf8), let y = try? CanonicalJSON.encode(b, dialect: .utf8) else { return false }
        return x == y
    }

    /// How many history rows a save writes. The owner chose 10 (UX plan workstream 8) and LGKCore reads 10
    /// (`Normalise.passwordHistoryLimit`), but the Windows normaliser (`vault_bridge.py` `_MAX_PASSWORD_HISTORY`)
    /// and Android still refuse more than 5, so a login with 6+ rows would stop syncing to them. Raise this to
    /// `Normalise.passwordHistoryLimit` in the same release as those two.
    nonisolated static let historyWriteLimit = 5
    /// History rows older than this are dropped when a password changes (owner decision: kept 365 days).
    nonisolated static let historyKeepSeconds: Int64 = 365 * 86_400

    /// `vault.py` `update_entry`: when the password actually changes (byte comparison) from a non-empty one,
    /// the old password goes first in `password_history` as `{password, changed_at}`, keeping at most
    /// `historyWriteLimit` rows from the last 365 days.
    static func withPasswordHistory(_ edited: [String: JSONValue], original: [String: JSONValue]?, now: Int64) -> [String: JSONValue] {
        guard let previous = original?["password"]?.stringValue, !previous.isEmpty,
              let new = edited["password"]?.stringValue, Array(previous.utf8) != Array(new.utf8) else { return edited }
        var out = edited
        var history = edited["password_history"]?.arrayValue ?? []
        history.removeAll { row in
            guard case .object(let o) = row else { return false }
            let at: Int64? = if case .int(let n)? = o["changed_at"] ?? o["replaced_at"] { n } else { nil }
            return at.map { now - $0 > historyKeepSeconds } ?? false
        }
        history.insert(.object(["password": .string(previous), "changed_at": .int(now)]), at: 0)
        out["password_history"] = .array(Array(history.prefix(historyWriteLimit)))
        return out
    }

    private static func withoutStamp(_ r: JSONValue) -> JSONValue {
        guard case .object(var o) = r else { return r }
        o["updated_at"] = nil
        return .object(o)
    }

    // MARK: actions

    // UX audit 2026-11-18 #14: plain reasons the person can act on.
    static let punycodeMessage = String(localized: "editor.punycodePlain", defaultValue: "This address has special letters LocalGateKeys can't check yet. Type the address as your browser's address bar shows it.")
    static let couldNotSaveMessage = String(localized: "editor.couldNotSave", defaultValue: "Couldn't save this item. Your changes are kept. Try again.")
    static let checkSetupKeyMessage = String(localized: "editor.checkSetupKey", defaultValue: "That setup key doesn't look right. Copy it again from the website (letters A to Z and numbers 2 to 7).")
    static let alreadyRemovedMessage = String(localized: "This item was already removed")
    /// The changed-elsewhere answer was read (its alert closed); the next Save keeps this version.
    func clearChangedElsewhere() { if error == Self.changedWhileEditingText { error = nil } }

    static let changedWhileEditingTitle = String(localized: "editor.changedElsewhere.title", defaultValue: "Changed on another device")
    static let saveMyVersionLabel = String(localized: "editor.changedElsewhere.saveMine", defaultValue: "Save my version")
    static let changedWhileEditingText = String(localized: "This item was changed elsewhere while you were editing. Save again to keep your version, or cancel to keep the other one.")

    /// The stored 2FA secret is sealed (2FA lock) and still kept: the editor shows "2FA set up (locked)".
    var hasSealedTOTP: Bool {
        guard !sealedTOTPRemoved, let original else { return false }
        return TOTPLock.isSealed(VaultItem.totp(of: original))
    }

    /// Remove on the "2FA set up (locked)" row: the save drops the sealed secret (no 2FA password needed).
    func removeSealedTOTP() { sealedTOTPRemoved = true }

    /// The store the 2FA unlock prompt reads the vault's lock record from.
    var lockStore: any ItemStore { store }

    /// The 2FA unlock prompt closed (unlocked or cancelled).
    func clearTOTPUnlock() { needsTOTPUnlock = false }

    func save() -> SaveResult {
        error = nil; needsPunycode = false; totpError = nil; websiteError = nil; amountError = nil; needsTOTPUnlock = false
        customFieldErrors = [:]; customFieldsError = nil
        if customFieldsChanged {
            let problems = Self.customFieldProblems(customFields)
            if !problems.rows.isEmpty || problems.section != nil {
                customFieldErrors = problems.rows; customFieldsError = problems.section
                let firstRow = customFields.first { problems.rows[$0.id] != nil }.flatMap { problems.rows[$0.id] }
                error = problems.section ?? firstRow ?? Self.couldNotSaveMessage
                return .invalid
            }
        }
        let edited: [String: JSONValue]
        do { edited = try self.edited() } catch AmountError.invalid(let message) {
            amountError = message; error = String(localized: "Check the amount."); return .invalid
        } catch let e as TOTPError {
            totpError = TOTP.message(for: e); error = Self.checkSetupKeyMessage; return .invalid
        } catch WebsiteInputError.needsPunycode {
            needsPunycode = true; error = Self.punycodeMessage; return .needsPunycode
        } catch WebsiteInputError.required {
            websiteError = WebsiteInput.requiredMessage; error = String(localized: "Check the website."); return .invalid
        } catch WebsiteInputError.invalid(let message) {
            websiteError = message; error = String(localized: "Check the website."); return .invalid
        } catch { self.error = Self.couldNotSaveMessage; return .invalid }
        let membershipsChanged = memberships != originalMemberships
        // Unchanged: leave the stored bytes alone so the version vector is not bumped.
        var recordUnchanged = false
        if let original, Self.same(.object(edited), .object(original)) {
            if !membershipsChanged { return .unchanged }
            recordUnchanged = true
        }
        if !recordUnchanged, totpNeedsPro, ProFeatures.totpChangeNeedsPro(new: VaultItem.totp(of: edited).map(JSONValue.object), old: original.flatMap(VaultItem.totp(of:)).map(JSONValue.object)) {
            totpError = ProFeatures.totpMessage; error = String(localized: "2FA codes need Pro."); showUpgrade = true
            return .needsPro
        }
        do {
            // Review M1: a commit that lands between the load and the commit (a sync run, the Safari import, AutoFill)
            // makes the commit stale. The save runs once more on the fresh snapshot, with every check again; when
            // that commit changed this very item, nothing is overwritten silently (saving again keeps this version).
            var storedFirst: JSONValue?
            for attempt in 0..<2 {
                var snap = try store.load()
                if let id {
                    if attempt == 0 {
                        storedFirst = snap.records[id]
                    } else if snap.records[id] != storedFirst {
                        acceptedStored = snap.records[id]
                        error = Self.changedWhileEditingText; return .failed
                    }
                }
                // A view-only shared item never changes here, whatever the editor shows (sub-plan 07).
                if let id, Self.itemIsReadOnly(id, in: snap) {
                    isReadOnly = true; error = Self.readOnlyItemText; return .invalid
                }
                // An item waiting for Pro is never edited (contract 2026-12-01 L4): "Use this item" or Pro first.
                if let id, !isNew, LockedItemsBox.shared.isWaiting(id) {
                    error = WaitingItems.itemWaits; showUpgrade = true; return .needsPro
                }
                if isNew {
                    guard ItemLimit.allows(.create, snapshot: snap, isPro: pro.isPro) else { showUpgrade = true; return .needsPro }
                }
                if !recordUnchanged, let original,
                   let before = try? Normalise.normalForm(ns: kind.ns, record: .object(original)),
                   let after = try? Normalise.normalForm(ns: kind.ns, record: .object(edited)),
                   Self.same(Self.withoutStamp(before), Self.withoutStamp(after)) {
                    if !membershipsChanged { return .unchanged }
                    recordUnchanged = true
                }
                // Scan 2026-11-19: the form is built over the record the editor opened with, so a change that synced
                // in while it was open (a password set on another device) would be overwritten with stale fields. The
                // first Save says so; saving again over that same stored version keeps this one, as above.
                if attempt == 0, !recordUnchanged, let id, let original,
                   let stored = snap.records[id]?.objectValue?["record"]?.objectValue, stored != original,
                   snap.records[id] != acceptedStored {
                    acceptedStored = snap.records[id]
                    error = Self.changedWhileEditingText; return .failed
                }
                // 2FA lock: which lock governs is read from the vault before this edit (contract 8), so the edited
                // record's new secret never votes for a collection's current lock.
                let unedited = snap
                let rid: String
                if recordUnchanged, let id {
                    rid = id
                } else {
                    var stamped = edited
                    if keepsPasswordHistory, kind == .web { stamped = Self.withPasswordHistory(stamped, original: original, now: clock.now) }
                    stamped["updated_at"] = .int(clock.now)
                    if case .int(let created)? = stamped["created_at"], created > clock.now { stamped["created_at"] = .int(clock.now) }
                    // 2FA lock: a new or changed 2FA secret is sealed under the lock that governs the item after
                    // the save (contract 8: a typed item in a shared collection follows that collection's share
                    // lock, else the personal one). Throws `locked` when that key is locked: the view asks for that
                    // 2FA password and saves again.
                    stamped = try TwoFactorLock.shared.sealingChanged(stamped, original: original, snapshot: snap,
                                                                      collections: Array(memberships))
                    let record = try Normalise.normalForm(ns: kind.ns, record: .object(stamped))
                    guard case .object(let o) = record, case .string(let newID)? = o["id"] else { error = Self.couldNotSaveMessage; return .invalid }
                    if let id, newID != id { error = Self.couldNotSaveMessage; return .invalid }
                    if isNew, snap.records[newID] != nil { error = Self.couldNotSaveMessage; return .failed }
                    snap.records[newID] = Wrapper.make(ns: kind.ns, record: record)
                    rid = newID
                }
                if membershipsChanged,
                   let moved = try CollectionCatalog.setMemberships(itemID: rid, kind: kind.rawValue, to: Array(memberships),
                                                                   in: snap, readOnly: Self.readOnlyCollectionIDs(in: snap)) {
                    // 2FA lock: an item moved to another governing lock is sealed again under it (contract 8;
                    // locked: the view asks for that 2FA password and saves again).
                    snap.records = try TwoFactorLock.shared.resealedForMove(moved, base: snap, itemIDs: [rid],
                                                                            governedBy: unedited).records
                }
                let change = StoreChange(baseRevision: snap.revision, records: snap.records, meta: snap.meta, sync: snap.sync)
                do {
                    try background.run("LocalGateKeys save") { try store.commit(change) }
                } catch LocalStoreError.stale where attempt == 0 {
                    continue
                }
                savedID = rid
                acceptedStored = snap.records[rid]
                originalMemberships = memberships
                originalCustomFields = customFields
                return .saved
            }
            self.error = String(localized: "The item could not be saved on this device."); return .failed
        } catch TOTPLockError.locked {
            needsTOTPUnlock = true; error = TwoFactorLock.lockedMessage; return .invalid
        } catch TOTPLockError.shareMulti {
            error = TwoFactorLockFailure.shareMulti.message; return .invalid
        } catch let failure as CollectionCatalog.Failure {
            error = Self.collectionText(for: failure); return .invalid
        } catch is ReadOnlyCollectionError {
            error = Self.readOnlyCollectionText; return .invalid
        } catch NormaliseError.needsPunycode {
            needsPunycode = true
            error = Self.punycodeMessage
            return .needsPunycode
        } catch NormaliseError.rejected(let detail) {
            error = kind.friendlyError(detail); return .invalid
        } catch {
            self.error = String(localized: "The item could not be saved on this device."); return .failed
        }
    }

    /// Removes the record and writes its tombstone the way `SyncMeta.localView` would (one bump for this
    /// device), so the next sync publishes the delete. With no sync state (meta kept after Leave) there is no
    /// device to bump with; the meta is left for `SyncMeta.localView`, which tombstones a meta whose record
    /// is gone with exactly one bump on the next join. Writing an unbumped tomb here would lose the delete.
    /// `move`: the iPhone's Recently deleted (`PhoneTrash.moveToTrash`), which saves the record before it
    /// does the same store delete; nil deletes at once.
    func delete(using move: ((String) -> SaveResult)? = nil) -> SaveResult {
        guard let id else { return .failed }
        if let snap = try? store.load(), Self.itemIsReadOnly(id, in: snap) {
            isReadOnly = true; error = Self.readOnlyItemText; return .invalid
        }
        let r = move?(id) ?? Self.delete(id: id, store: store, clock: clock, background: background)
        if r == .failed { error = String(localized: "The item could not be deleted on this device.") }
        if r == .invalid { isReadOnly = true; error = Self.readOnlyItemText }
        alreadyRemoved = r == .unchanged
        return r
    }

    func clearAlreadyRemoved() { alreadyRemoved = false }

    /// `delete()` for any item id (the passkey screen shares it).
    static func delete(id: String, store: any ItemStore, clock: any UnixClock, background: any BackgroundTasking) -> SaveResult {
        do {
            var snap = try store.load()
            guard !CollectionStates.isStateID(id), !IconStates.isStateID(id), snap.records[id] != nil else { return .unchanged }
            // A view-only shared item is never deleted here (the Recently deleted move goes through this too).
            if itemIsReadOnly(id, in: snap) { return .invalid }
            snap.records[id] = nil
            // Its collections go with it (a Recently deleted row keeps them: `CollectionCatalog.trashRecord`).
            snap.records = CollectionCatalog.withoutMembership(id, records: snap.records)
            if let m = snap.meta[id], !m.deleted, let device = snap.sync?.deviceID {
                snap.meta[id] = SyncMeta.tomb(vv: try VersionVector.bump(m.vv, device: device), deletedAt: clock.now)
            }
            let change = StoreChange(baseRevision: snap.revision, records: snap.records, meta: snap.meta, sync: snap.sync)
            try background.run("LocalGateKeys save") { try store.commit(change) }
            return .saved
        } catch {
            return .failed
        }
    }
}

// MARK: - Collections (sub-plan 07), shared with the Mac

extension EditorModel {
    nonisolated static let readOnlyItemText = String(localized: "This item is in a collection shared with you as view only, so it can't be changed on this device.")
    nonisolated static let readOnlyCollectionText = String(localized: "This collection is shared with you as view only, so it can't be changed on this device.")
    nonisolated static let sharedDeleteText = String(localized: "A shared collection can't be deleted. Stop sharing it or leave it first.")
    nonisolated static let collectionLimitText = String(localized: "You can have at most 500 collections.")
    nonisolated static let badNameText = String(localized: "This name can't be used.")
    nonisolated static let collectionGoneText = String(localized: "That collection no longer exists.")
    nonisolated static let collectionFailedText = String(localized: "The collection could not be changed.")

    /// Collections this vault may not change: those it holds as a member of a view-only share (a damaged share store
    /// fails closed) and those another of this person's devices holds that way (`csl:` links).
    nonisolated static func readOnlyCollectionIDs(in snapshot: StoreSnapshot) -> Set<String> {
        ShareGroups.readOnlyCollectionIDs(in: snapshot).union(CollectionCatalog.linkedReadOnlyIDs(in: snapshot))
    }

    /// Whether the item `itemID` is in a view-only collection: it is neither edited, deleted nor moved here.
    nonisolated static func itemIsReadOnly(_ itemID: String, in snapshot: StoreSnapshot) -> Bool {
        let readOnly = readOnlyCollectionIDs(in: snapshot)
        if readOnly.isEmpty { return false }
        return CollectionCatalog.memberships(of: itemID, in: snapshot).contains { readOnly.contains($0) }
    }

    /// The line shown for a refused collection change.
    nonisolated static func collectionText(for error: any Error) -> String {
        if error is ReadOnlyCollectionError { return readOnlyCollectionText }
        // 2FA lock: a sealed item moved into a shared collection while the codes are locked.
        if error as? TOTPLockError == .locked { return TwoFactorLock.lockedMessage }
        if error as? TOTPLockError == .shareMulti { return TwoFactorLockFailure.shareMulti.message }
        guard let failure = error as? CollectionCatalog.Failure else { return collectionFailedText }
        switch failure {
        case .limit: return collectionLimitText
        case .emptyName: return String(localized: "Enter a name for the collection.")
        case .longName: return String(localized: "Collection names can be at most 100 characters.")
        case .duplicateName: return String(localized: "A collection with this name already exists.")
        case .tooMany: return String(localized: "An item cannot belong to more than 20 collections.")
        case .invalidText: return badNameText
        case .notFound: return collectionGoneText
        case .shared: return sharedDeleteText
        case .longDescription, .invalidID, .unknownCollection, .reserved: return collectionFailedText
        }
    }
}
