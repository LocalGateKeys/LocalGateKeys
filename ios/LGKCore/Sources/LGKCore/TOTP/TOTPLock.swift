import Foundation

/// The 2FA lock (contract `docs/superpowers/specs/2026-12-02-totp-lock.md`): every stored TOTP secret is sealed under
/// a random 2FA key (TK), and TK is wrapped by a key derived from a separate 2FA password.
///
/// A sealed `totp` dict has no `secret`; it carries `sealed` ("v1.<key_id>.<base64(nonce || ct+tag)>") and its own
/// `lock` record (`TOTPLockRecord`). The other keys (algorithm, digits, period) stay as they are.
public enum TOTPLockError: Error, Equatable, Sendable {
    /// The secret is sealed and the 2FA codes are locked (desktop `totp_locked`).
    case locked
    /// The 2FA password did not open the lock (desktop `totp_password`).
    case wrongPassword
    /// A `sealed` value or `lock` record that does not parse.
    case malformed
    /// A new 2FA password shorter than `TOTPLock.minPasswordLength`.
    case passwordTooShort
    /// A typed recovery code that is not 25 characters of the code alphabet (desktop `totp_recovery_format`): no
    /// Argon2 ran and it is not a counted try.
    case recoveryFormat
    /// The lock has no recovery pair (made before round 3), so it cannot be recovered (desktop `totp_no_recovery`).
    case noRecovery
    /// Contract 8 "One shared collection per locked code" (desktop `totp_share_multi`): the change would put a typed
    /// item with a 2FA secret under a share lock into two shared collections. Nothing was changed.
    case shareMulti
}

/// The `lock` record carried by every sealed dict (and kept as this device's local pref while the vault has no secret).
public struct TOTPLockRecord: Equatable, Sendable {
    public static let version: Int64 = 1
    /// What new records use (phones can run it).
    public static let newIterations = 3, newMemoryKiB = 65536, newParallelism = 4

    public let keyID: String
    public let salt: [UInt8]
    public let iterations: Int
    public let memoryKiB: Int
    public let parallelism: Int
    /// nonce (12) || AES-256-GCM(TK) (32) || tag (16).
    public let wrapped: [UInt8]
    /// The recovery pair (contract 7), both or neither: `rsalt` 16...64 bytes, `rwrapped` nonce (12) ||
    /// AES-256-GCM(TK under the recovery code's RKEK) (32) || tag (16).
    public let rsalt: [UInt8]?
    public let rwrapped: [UInt8]?

    /// A pair with only one half given is dropped (a record has both or neither).
    public init(keyID: String, salt: [UInt8], iterations: Int, memoryKiB: Int, parallelism: Int, wrapped: [UInt8],
                rsalt: [UInt8]? = nil, rwrapped: [UInt8]? = nil) {
        self.keyID = keyID; self.salt = salt; self.iterations = iterations; self.memoryKiB = memoryKiB
        self.parallelism = parallelism; self.wrapped = wrapped
        if let rsalt, let rwrapped { self.rsalt = rsalt; self.rwrapped = rwrapped } else { self.rsalt = nil; self.rwrapped = nil }
    }

    /// A recovery code can open this lock.
    public var hasRecovery: Bool { rsalt != nil && rwrapped != nil }

    /// This record with the recovery pair `rsalt` / `rwrapped`.
    public func withRecovery(rsalt: [UInt8], rwrapped: [UInt8]) -> TOTPLockRecord {
        TOTPLockRecord(keyID: keyID, salt: salt, iterations: iterations, memoryKiB: memoryKiB, parallelism: parallelism,
                       wrapped: wrapped, rsalt: rsalt, rwrapped: rwrapped)
    }

    /// The keys a stored record has, exactly (contract 1), without the recovery pair.
    public static let keys: Set<String> = ["v", "key_id", "salt", "t", "m", "p", "wrapped"]
    /// The optional recovery pair (contract 1 and 7): both present or both absent.
    public static let recoveryKeys: Set<String> = ["rsalt", "rwrapped"]
    /// What a stored record may ask for on read (contract 1).
    public static let iterationRange: ClosedRange<Int64> = 1...6, memoryRange: ClosedRange<Int64> = 8192...65536,
                      parallelismRange: ClosedRange<Int64> = 1...8

    /// Parses and validates a stored record exactly as Python `totp_lock.validate_lock` (contract 1): exactly the keys
    /// in `keys`, v 1, t 1...6, m 8192...65536, p 1...8, salt 16...64 bytes, key_id 16 lower-case hex, wrapped 60
    /// bytes, base64 texts at most 4096 characters; optionally both `rsalt` (16...64 bytes) and `rwrapped` (60 bytes),
    /// never one alone. Nil when anything is off.
    public init?(_ value: JSONValue?) {
        guard case .object(let o)? = value else { return nil }
        let present = Set(o.keys)
        let withPair = present == Self.keys.union(Self.recoveryKeys)
        guard present == Self.keys || withPair else { return nil }
        var rsalt: [UInt8]?, rwrapped: [UInt8]?
        if withPair {
            guard case .string(let rsaltText)? = o["rsalt"], let rs = TOTPLock.base64(rsaltText), (16...64).contains(rs.count),
                  case .string(let rwrappedText)? = o["rwrapped"], let rw = TOTPLock.base64(rwrappedText),
                  rw.count == 12 + 32 + 16 else { return nil }
            rsalt = rs; rwrapped = rw
        }
        guard o["v"] == .int(Self.version),
              case .string(let keyID)? = o["key_id"], TOTPLock.isKeyID(keyID),
              case .string(let saltText)? = o["salt"], let salt = TOTPLock.base64(saltText), (16...64).contains(salt.count),
              case .int(let t)? = o["t"], Self.iterationRange.contains(t),
              case .int(let m)? = o["m"], Self.memoryRange.contains(m),
              case .int(let p)? = o["p"], Self.parallelismRange.contains(p),
              case .string(let wrappedText)? = o["wrapped"], let wrapped = TOTPLock.base64(wrappedText),
              wrapped.count == 12 + 32 + 16 else { return nil }
        self.init(keyID: keyID, salt: salt, iterations: Int(t), memoryKiB: Int(m), parallelism: Int(p), wrapped: wrapped,
                  rsalt: rsalt, rwrapped: rwrapped)
    }

    /// The stored form (`lock` in a sealed dict, and the local pref).
    public var json: JSONValue {
        var o: [String: JSONValue] = ["v": .int(Self.version), "key_id": .string(keyID), "salt": .string(Base64.encode(salt)),
                                      "t": .int(Int64(iterations)), "m": .int(Int64(memoryKiB)), "p": .int(Int64(parallelism)),
                                      "wrapped": .string(Base64.encode(wrapped))]
        if let rsalt, let rwrapped {
            o["rsalt"] = .string(Base64.encode(rsalt))
            o["rwrapped"] = .string(Base64.encode(rwrapped))
        }
        return .object(o)
    }

    /// The record as compact JSON text (phones keep the local pref as text).
    public var jsonText: String { String(decoding: (try? CanonicalJSON.encode(json, dialect: .ascii)) ?? [], as: UTF8.self) }

    /// Parses `jsonText` back; nil when it does not parse or validate.
    public init?(jsonText: String) {
        guard let value = try? CanonicalJSON.parse(Array(jsonText.utf8)) else { return nil }
        self.init(value)
    }
}

/// The unlocked 2FA key and the last entered 2FA password, held only while the 2FA codes are unlocked. `wipe()` zeroes
/// both (on expiry, on vault lock, on "Lock 2FA now"). Thread-safe, so readers off the main actor may use it.
public final class TOTPLockKeys: @unchecked Sendable {
    private let mutex = NSLock()
    private var tk: [UInt8]
    private var password: [UInt8]
    /// TKs of sealed dicts with another key_id (a concurrent enable elsewhere), unwrapped with `password` by
    /// `openOther` (off the main actor).
    private var others: [String: [UInt8]] = [:]
    /// Key_ids whose lock the password did not open: not tried again until `wipe()` (no Argon2 rerun per repaint).
    private var refused: Set<String> = []
    /// The key_id of `tk`.
    public let keyID: String
    /// The KEK derivation for a key_id mismatch; tests may inject a fast one.
    private let derive: @Sendable ([UInt8], TOTPLockRecord) throws -> [UInt8]

    /// A ring (`ring(_:)`) holds no key of its own and reads through these, each with its own timer and wipe.
    private let members: [TOTPLockKeys]

    /// `password` is the UTF-8 NFC form of the 2FA password.
    public init(tk: [UInt8], keyID: String, password: [UInt8],
                derive: @escaping @Sendable ([UInt8], TOTPLockRecord) throws -> [UInt8] = { try TOTPLock.deriveKEK($0, $1) }) {
        self.tk = tk; self.keyID = keyID; self.password = password; self.derive = derive; self.members = []
    }

    private init(ring members: [TOTPLockKeys]) {
        self.tk = []; self.password = []; self.keyID = members[0].keyID; self.members = members
        self.derive = { try TOTPLock.deriveKEK($0, $1) }
    }

    /// One reader over several unlocked keys (contract 8: the personal key and each share lock's key): a sealed
    /// value opens with whichever member holds its key_id. Wiped members are left out; nil for none, the key itself
    /// for one. A ring never derives (`shouldTry` and `openOther` are false) and has no `currentKey`.
    public static func ring(_ members: [TOTPLockKeys]) -> TOTPLockKeys? {
        let live = members.filter { !$0.isWiped }
        guard let first = live.first else { return nil }
        return live.count == 1 ? first : TOTPLockKeys(ring: live)
    }

    deinit { zeroAll() }

    public var isWiped: Bool {
        if !members.isEmpty { return members.allSatisfy { $0.isWiped } }
        mutex.lock(); defer { mutex.unlock() }; return tk.isEmpty
    }

    /// Zeroes and drops TK, the password and any other key (a ring wipes every member).
    public func wipe() {
        for m in members { m.wipe() }
        mutex.lock(); zeroAll(); mutex.unlock()
    }

    private func zeroAll() {
        for i in tk.indices { tk[i] = 0 }
        for i in password.indices { password[i] = 0 }
        // In place (no copy left behind): the dictionary's storage holds the only reference to each key.
        for k in Array(others.keys) { others[k]?.withUnsafeMutableBufferPointer { $0.update(repeating: 0) } }
        tk = []; password = []; others = [:]; refused = []
    }

    /// The TK for a sealed value with `keyID`: the unlocked one, or another key_id's already opened by `openOther`.
    /// Never derives (callers may be on the main actor): any other key_id throws `locked`.
    func key(for keyID: String) throws -> [UInt8] {
        if !members.isEmpty {
            for m in members { if let k = try? m.key(for: keyID) { return k } }
            throw TOTPLockError.locked
        }
        mutex.lock(); defer { mutex.unlock() }
        if tk.isEmpty { throw TOTPLockError.locked }
        if keyID == self.keyID { return tk }
        if let k = others[keyID] { return k }
        throw TOTPLockError.locked
    }

    /// The key of `keyID` is held now (the unlocked one or an opened other).
    public func canOpen(_ keyID: String) -> Bool {
        if !members.isEmpty { return members.contains { $0.canOpen(keyID) } }
        mutex.lock(); defer { mutex.unlock() }
        return !tk.isEmpty && (keyID == self.keyID || others[keyID] != nil)
    }

    /// `lock` (another key_id) is still worth trying with the cached password: not held, not refused, not wiped.
    public func shouldTry(_ lock: TOTPLockRecord) -> Bool {
        if !members.isEmpty { return false }
        mutex.lock(); defer { mutex.unlock() }
        return !tk.isEmpty && lock.keyID != keyID && others[lock.keyID] == nil && !refused.contains(lock.keyID)
    }

    /// Opens `lock` of another key_id with the cached password (contract 1: a concurrent enable elsewhere). Runs
    /// Argon2id, so call it off the main actor. True when that key is held afterwards; a password that does not open
    /// it marks the key_id refused until `wipe()`.
    @discardableResult
    public func openOther(_ lock: TOTPLockRecord) -> Bool {
        if !members.isEmpty { return canOpen(lock.keyID) }
        mutex.lock()
        if tk.isEmpty { mutex.unlock(); return false }
        if lock.keyID == keyID || others[lock.keyID] != nil { mutex.unlock(); return true }
        if refused.contains(lock.keyID) { mutex.unlock(); return false }
        var pw = password
        mutex.unlock()
        defer { for i in pw.indices { pw[i] = 0 } }
        var kek = (try? derive(pw, lock)) ?? []
        defer { for i in kek.indices { kek[i] = 0 } }
        let opened = kek.isEmpty ? nil : try? TOTPLock.unwrap(lock, kek: kek)
        mutex.lock(); defer { mutex.unlock() }
        guard !tk.isEmpty else { return false }
        guard let opened else { refused.insert(lock.keyID); return false }
        others[lock.keyID] = opened
        return true
    }

    /// The unlocked TK (a copy; the caller zeroes it). Throws `locked` once wiped.
    public func currentKey() throws -> [UInt8] {
        mutex.lock(); defer { mutex.unlock() }
        if tk.isEmpty { throw TOTPLockError.locked }
        return tk
    }
}

/// What the stored data says about the 2FA lock (contract 2).
public struct TOTPLockStatus: Equatable, Sendable {
    /// The lock is on: a sealed secret exists, or there is no secret at all and the local pref is set.
    public var enabled: Bool
    /// The current lock record (contract 2 "Which lock is current"): the local pref while its key_id matches live
    /// sealed dicts, else the lock of the key_id most live sealed dicts have.
    public var lock: TOTPLockRecord?
    /// Plain and sealed secrets side by side, or sealed ones under more than one key_id.
    public var mixed: Bool
    public var sealedCount: Int
    public var plainCount: Int
    /// Live items with a plain 2FA secret in a shared collection (contract 2 `shared_plain`): never sealed, so the
    /// people they are shared with can still use them. Not part of `plainCount` or `mixed`.
    public var sharedPlain: Int = 0
    /// The locks Unlock tries: the current one only (contract 2: the old password stops working once a newer lock is
    /// live).
    public var candidates: [TOTPLockRecord] = []
    /// The current lock came from the live dicts and differs from this device's pref: the caller replaces the pref.
    public var prefIsStale = false
}

/// The recovery code (contract 7): 25 characters of `alphabet` (no I, O, 0, 1: 125 bits), shown once as five groups
/// of five joined by "-". Never stored in plain.
public enum TOTPRecoveryCode {
    public static let alphabet: [Character] = Array("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")
    public static let length = 25

    /// A new code, formatted. The alphabet has 32 letters, so a random byte's low 5 bits pick one without bias.
    public static func generate(random: any RandomSource = SystemRandomSource()) -> String {
        var bytes = random.bytes(count: length)
        defer { for i in bytes.indices { bytes[i] = 0 } }
        return format(String(bytes.map { alphabet[Int($0 & 31)] }))
    }

    /// A typed code normalized exactly as contract 7 says (identical on every platform): ASCII space, tab, no-break
    /// space (U+00A0) and "-" dropped, ASCII a-z upper-cased (no Unicode case mapping: "ß" and "ſ" stay and make it
    /// malformed); nil unless exactly 25 characters of the alphabet (malformed: `TOTPLockError.recoveryFormat`, no
    /// Argon2, not a counted try).
    public static func normalize(_ typed: String) -> String? {
        var out: [Character] = []
        for scalar in typed.unicodeScalars {
            switch scalar.value {
            case 0x20, 0x09, 0xA0, 0x2D:
                continue
            case 0x61...0x7A:
                out.append(Character(Unicode.Scalar(UInt8(scalar.value - 0x20))))
            default:
                out.append(Character(scalar))
            }
            if out.count > length { return nil }
        }
        guard out.count == length, out.allSatisfy({ alphabet.contains($0) }) else { return nil }
        return String(out)
    }

    /// "ABCDE-FGHJK-…" from a normalized code.
    public static func format(_ normalized: String) -> String {
        let chars = Array(normalized)
        return stride(from: 0, to: chars.count, by: 5)
            .map { String(chars[$0..<min($0 + 5, chars.count)]) }
            .joined(separator: "-")
    }
}

public enum TOTPLock {
    public static let minPasswordLength = 8

    /// The length of a 2FA password as every platform counts it (contract 8 "Password length"): Unicode scalar
    /// values after NFC, not grapheme clusters or UTF-16 units.
    public static func passwordLength(_ password: String) -> Int {
        password.precomposedStringWithCanonicalMapping.unicodeScalars.count
    }

    /// At least `minPasswordLength` (`passwordLength`).
    public static func isLongEnough(_ password: String) -> Bool { passwordLength(password) >= minPasswordLength }
    /// The per-device unlock times (seconds); 0 is "until the vault locks". Anything else reads as `defaultUnlockSeconds`.
    public static let unlockChoices: [Int64] = [30, 60, 300, 3600, 0]
    public static let defaultUnlockSeconds: Int64 = 300

    public static func unlockSeconds(_ stored: Int64?) -> Int64 {
        guard let stored, unlockChoices.contains(stored) else { return defaultUnlockSeconds }
        return stored
    }

    static func lockAAD(_ keyID: String) -> [UInt8] { Array("lgk-totp-lock-v1:\(keyID)".utf8) }
    static func sealAAD(_ keyID: String) -> [UInt8] { Array("lgk-totp-v1:\(keyID)".utf8) }

    static func isKeyID(_ s: String) -> Bool {
        s.utf8.count == 16 && s.utf8.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }
    }

    /// The 2FA password as hashed: UTF-8 of its NFC form.
    public static func passwordBytes(_ password: String) -> [UInt8] {
        Array(password.precomposedStringWithCanonicalMapping.utf8)
    }

    // MARK: dict helpers (every reader uses these)

    /// A non-empty `secret` or `sealed`.
    public static func hasTOTP(_ totp: [String: JSONValue]?) -> Bool {
        guard let totp else { return false }
        if case .string(let s)? = totp["secret"], !s.isEmpty { return true }
        return isSealed(totp)
    }

    public static func hasTOTP(_ totp: JSONValue?) -> Bool {
        guard case .object(let o)? = totp else { return false }
        return hasTOTP(o)
    }

    /// A non-empty `sealed`.
    public static func isSealed(_ totp: [String: JSONValue]?) -> Bool {
        if case .string(let s)? = totp?["sealed"], !s.isEmpty { return true }
        return false
    }

    public static func isSealed(_ totp: JSONValue?) -> Bool {
        guard case .object(let o)? = totp else { return false }
        return isSealed(o)
    }

    /// The plain secret, or nil when there is no 2FA. A sealed secret needs `keys`: nil (locked) throws `locked`.
    public static func secretOf(_ totp: [String: JSONValue]?, keys: TOTPLockKeys?) throws -> String? {
        guard let totp else { return nil }
        if case .string(let s)? = totp["secret"], !s.isEmpty { return s }
        guard case .string(let sealed)? = totp["sealed"], !sealed.isEmpty else { return nil }
        guard let keys else { throw TOTPLockError.locked }
        let parts = try parseSealed(sealed)
        let tk = try keys.key(for: parts.keyID)
        return try unseal(sealed, tk: tk)
    }

    /// The `lock` record of a sealed dict.
    public static func lockOf(_ totp: [String: JSONValue]?) -> TOTPLockRecord? { TOTPLockRecord(totp?["lock"]) }

    /// The key_id a sealed value names.
    public static func keyID(ofSealed sealed: String) -> String? { try? parseSealed(sealed).keyID }

    // MARK: crypto

    /// KEK = Argon2id(password, salt, t, m KiB, p, 32).
    public static func deriveKEK(_ password: [UInt8], _ lock: TOTPLockRecord) throws -> [UInt8] {
        try Argon2id.derive(password: password, salt: lock.salt, memoryKiB: UInt32(lock.memoryKiB),
                            iterations: UInt32(lock.iterations), parallelism: UInt32(lock.parallelism), length: 32)
    }

    /// TK from the record and a derived KEK; a wrong KEK throws `wrongPassword`.
    public static func unwrap(_ lock: TOTPLockRecord, kek: [UInt8]) throws -> [UInt8] {
        guard lock.wrapped.count == 60 else { throw TOTPLockError.malformed }
        do {
            return try CryptoBox.openGCM(key: kek, nonce: Array(lock.wrapped[0..<12]), ciphertext: Array(lock.wrapped[12...]),
                                         aad: lockAAD(lock.keyID))
        } catch { throw TOTPLockError.wrongPassword }
    }

    /// Opens the lock with the password: the keys for `unlock`, or `wrongPassword`.
    public static func open(_ lock: TOTPLockRecord, password: String) throws -> TOTPLockKeys {
        let pw = passwordBytes(password)
        var kek = try deriveKEK(pw, lock)
        defer { for i in kek.indices { kek[i] = 0 } }
        let tk = try unwrap(lock, kek: kek)
        return TOTPLockKeys(tk: tk, keyID: lock.keyID, password: pw)
    }

    /// A record wrapping `tk` under a new password (fresh salt and nonce, new-record parameters). `keeping`: the
    /// lock (same key_id) whose recovery pair the new one keeps (change password, recover: contract 7). The pair's
    /// RKEK is derived with the lock's own t/m/p, so a kept pair keeps that lock's parameters too.
    public static func makeLock(tk: [UInt8], keyID: String, password: String,
                                random: any RandomSource = SystemRandomSource(),
                                keeping old: TOTPLockRecord? = nil) throws -> TOTPLockRecord {
        guard isLongEnough(password) else { throw TOTPLockError.passwordTooShort }
        let kept = old.flatMap { $0.keyID == keyID && $0.hasRecovery ? $0 : nil }
        let made = try wrap(tk: tk, keyID: keyID, password: passwordBytes(password), salt: random.bytes(count: 16),
                            nonce: random.bytes(count: 12),
                            iterations: kept?.iterations ?? TOTPLockRecord.newIterations,
                            memoryKiB: kept?.memoryKiB ?? TOTPLockRecord.newMemoryKiB,
                            parallelism: kept?.parallelism ?? TOTPLockRecord.newParallelism)
        guard let kept, let rsalt = kept.rsalt, let rwrapped = kept.rwrapped else { return made }
        return made.withRecovery(rsalt: rsalt, rwrapped: rwrapped)
    }

    /// Deterministic wrap (vectors): nonce || AES-256-GCM(TK under KEK, AAD "lgk-totp-lock-v1:<key_id>").
    public static func wrap(tk: [UInt8], keyID: String, password: [UInt8], salt: [UInt8], nonce: [UInt8],
                            iterations: Int, memoryKiB: Int, parallelism: Int) throws -> TOTPLockRecord {
        guard tk.count == 32, isKeyID(keyID), nonce.count == 12 else { throw TOTPLockError.malformed }
        let shape = TOTPLockRecord(keyID: keyID, salt: salt, iterations: iterations, memoryKiB: memoryKiB,
                                   parallelism: parallelism, wrapped: [])
        var kek = try deriveKEK(password, shape)
        defer { for i in kek.indices { kek[i] = 0 } }
        let ct = try CryptoBox.sealGCM(key: kek, nonce: nonce, plaintext: tk, aad: lockAAD(keyID))
        return TOTPLockRecord(keyID: keyID, salt: salt, iterations: iterations, memoryKiB: memoryKiB,
                              parallelism: parallelism, wrapped: nonce + ct)
    }

    /// A new TK and lock for "Turn on" (contract 2), with a new recovery code's pair (contract 7: new locks always
    /// carry it). The returned keys are unlocked; `recoveryCode` (formatted) is shown once and never stored.
    public static func create(password: String, random: any RandomSource = SystemRandomSource()) throws
        -> (lock: TOTPLockRecord, keys: TOTPLockKeys, recoveryCode: String) {
        guard isLongEnough(password) else { throw TOTPLockError.passwordTooShort }
        var tk = random.bytes(count: 32)
        defer { for i in tk.indices { tk[i] = 0 } }
        let keyID = lowerHex(random.bytes(count: 8))
        let plain = try makeLock(tk: tk, keyID: keyID, password: password, random: random)
        let recovery = try newRecovery(for: plain, tk: tk, random: random)
        return (recovery.lock, TOTPLockKeys(tk: tk, keyID: keyID, password: passwordBytes(password)), recovery.code)
    }

    // MARK: recovery code (contract 7)

    static func recoveryAAD(_ keyID: String) -> [UInt8] { Array("lgk-totp-recovery-v1:\(keyID)".utf8) }

    /// RKEK = Argon2id(normalized code ASCII, rsalt, the lock's t / m KiB / p, 32).
    public static func deriveRKEK(normalizedCode: String, rsalt: [UInt8], lock: TOTPLockRecord) throws -> [UInt8] {
        var code = Array(normalizedCode.utf8)
        defer { for i in code.indices { code[i] = 0 } }
        return try Argon2id.derive(password: code, salt: rsalt, memoryKiB: UInt32(lock.memoryKiB),
                                   iterations: UInt32(lock.iterations), parallelism: UInt32(lock.parallelism), length: 32)
    }

    /// Deterministic (vectors): `lock` with the recovery pair of `code` (typed or formatted) over `tk`:
    /// rwrapped = nonce || AES-256-GCM(TK under RKEK, AAD "lgk-totp-recovery-v1:<key_id>").
    public static func addingRecovery(to lock: TOTPLockRecord, tk: [UInt8], code: String, rsalt: [UInt8],
                                      nonce: [UInt8]) throws -> TOTPLockRecord {
        guard let normalized = TOTPRecoveryCode.normalize(code) else { throw TOTPLockError.recoveryFormat }
        guard tk.count == 32, nonce.count == 12, (16...64).contains(rsalt.count) else { throw TOTPLockError.malformed }
        var rkek = try deriveRKEK(normalizedCode: normalized, rsalt: rsalt, lock: lock)
        defer { for i in rkek.indices { rkek[i] = 0 } }
        let ct = try CryptoBox.sealGCM(key: rkek, nonce: nonce, plaintext: tk, aad: recoveryAAD(lock.keyID))
        return lock.withRecovery(rsalt: rsalt, rwrapped: nonce + ct)
    }

    /// A new recovery code for `lock` whose TK is `tk` ("New recovery code", and every turn on): the lock with the
    /// new pair (fresh rsalt and nonce) and the formatted code to show once. Runs Argon2id.
    public static func newRecovery(for lock: TOTPLockRecord, tk: [UInt8], random: any RandomSource = SystemRandomSource())
        throws -> (lock: TOTPLockRecord, code: String) {
        let code = TOTPRecoveryCode.generate(random: random)
        let made = try addingRecovery(to: lock, tk: tk, code: code, rsalt: random.bytes(count: 16), nonce: random.bytes(count: 12))
        return (made, code)
    }

    /// The TK the recovery pair of `lock` wraps (the caller zeroes it). `code` as typed: `recoveryFormat` when it is
    /// malformed (checked before any Argon2), `noRecovery` without a pair, `wrongPassword` when it does not open it.
    public static func unwrapRecovery(_ lock: TOTPLockRecord, code: String) throws -> [UInt8] {
        guard let normalized = TOTPRecoveryCode.normalize(code) else { throw TOTPLockError.recoveryFormat }
        guard let rsalt = lock.rsalt, let rwrapped = lock.rwrapped else { throw TOTPLockError.noRecovery }
        guard rwrapped.count == 60 else { throw TOTPLockError.malformed }
        var rkek = try deriveRKEK(normalizedCode: normalized, rsalt: rsalt, lock: lock)
        defer { for i in rkek.indices { rkek[i] = 0 } }
        let tk: [UInt8]
        do {
            tk = try CryptoBox.openGCM(key: rkek, nonce: Array(rwrapped[0..<12]), ciphertext: Array(rwrapped[12...]),
                                       aad: recoveryAAD(lock.keyID))
        } catch { throw TOTPLockError.wrongPassword }
        guard tk.count == 32 else { throw TOTPLockError.malformed }
        return tk
    }

    /// Recover (contract 7): the code opens TK, and a new lock under `newPassword` (fresh salt and wrapped) keeps the
    /// recovery pair. Returns that lock and the unlocked keys. Runs Argon2id twice.
    public static func recover(_ lock: TOTPLockRecord, code: String, newPassword: String,
                               random: any RandomSource = SystemRandomSource()) throws
        -> (lock: TOTPLockRecord, keys: TOTPLockKeys) {
        guard isLongEnough(newPassword) else { throw TOTPLockError.passwordTooShort }
        var tk = try unwrapRecovery(lock, code: code)
        defer { for i in tk.indices { tk[i] = 0 } }
        let made = try makeLock(tk: tk, keyID: lock.keyID, password: newPassword, random: random, keeping: lock)
        return (made, TOTPLockKeys(tk: tk, keyID: lock.keyID, password: passwordBytes(newPassword)))
    }

    /// "v1.<key_id>.<base64(nonce || ct+tag)>" of the normalized secret (`sealableText`). A secret that cannot be
    /// sealed (not ASCII, or longer than `maxSealableChars` once compacted) throws `malformed`.
    public static func seal(secret: String, tk: [UInt8], keyID: String, nonce: [UInt8]) throws -> String {
        guard tk.count == 32, isKeyID(keyID), nonce.count == 12, let text = sealableText(secret) else {
            throw TOTPLockError.malformed
        }
        let ct = try CryptoBox.sealGCM(key: tk, nonce: nonce, plaintext: Array(text.utf8), aad: sealAAD(keyID))
        return "v1.\(keyID).\(Base64.encode(nonce + ct))"
    }

    public static func unseal(_ sealed: String, tk: [UInt8]) throws -> String {
        let parts = try parseSealed(sealed)
        do {
            let plain = try CryptoBox.openGCM(key: tk, nonce: Array(parts.blob[0..<12]), ciphertext: Array(parts.blob[12...]),
                                              aad: sealAAD(parts.keyID))
            guard let s = String(bytes: plain, encoding: .utf8) else { throw TOTPLockError.malformed }
            return s
        } catch let e as TOTPLockError { throw e } catch { throw TOTPLockError.wrongPassword }
    }

    /// Longest whole `sealed` string (and base64 lock field) accepted (contract 2 "Exact shared rules").
    public static let maxSealedChars = 4096
    /// Decoded blob after "v1.<key_id>.": nonce 12 + at least 1 byte + tag 16, at most 4108 bytes.
    public static let sealedBlobRange = (12 + 1 + 16)...4108

    /// Strict base64 of at most `maxSealedChars` characters (Python `_b64decode`), nil otherwise.
    static func base64(_ text: String) -> [UInt8]? {
        guard text.unicodeScalars.count <= maxSealedChars else { return nil }
        return try? Base64.decodeStrict(text)
    }

    /// Python `parse_sealed`: the whole "v1.<key_id>.<base64>" at most 4096 characters, the blob strict canonical
    /// base64 of 29...4108 bytes (nonce 12 + at least one byte + tag 16).
    static func parseSealed(_ sealed: String) throws -> (keyID: String, blob: [UInt8]) {
        guard !sealed.isEmpty, sealed.unicodeScalars.count <= maxSealedChars else { throw TOTPLockError.malformed }
        let parts = sealed.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, parts[0] == "v1", isKeyID(String(parts[1])),
              let blob = base64(String(parts[2])), sealedBlobRange.contains(blob.count) else { throw TOTPLockError.malformed }
        return (String(parts[1]), blob)
    }

    /// Python `check_totp_dict` (contract 2 "Validation is identical everywhere"): `secret` and `sealed` together are
    /// refused, `lock` needs `sealed` and `sealed` needs a valid `lock` with the same key_id. Throws `malformed`.
    public static func checkDict(_ totp: [String: JSONValue]) throws {
        let sealedPresent = totp["sealed"] != nil
        if sealedPresent && totp["secret"] != nil { throw TOTPLockError.malformed }
        if totp["lock"] != nil && !sealedPresent { throw TOTPLockError.malformed }
        guard sealedPresent else { return }
        guard case .string(let sealed)? = totp["sealed"] else { throw TOTPLockError.malformed }
        let keyID = try parseSealed(sealed).keyID
        guard let lock = TOTPLockRecord(totp["lock"]), lock.keyID == keyID else { throw TOTPLockError.malformed }
    }

    /// Longest compacted secret that is sealed (contract 2 lenient sealing).
    public static let maxSealableChars = 3000

    /// Upper case, no spaces, dashes or padding: what is sealed and compared.
    public static func normalizedSecret(_ secret: String) -> String {
        if let n = try? TOTP.normalizeSecret(secret) { return n.replacingOccurrences(of: "=", with: "") }
        return compacted(secret)
    }

    /// Spaces, "-" and "=" removed, upper case (contract 2 lenient sealing of a secret that is not valid Base32).
    static func compacted(_ secret: String) -> String {
        String(String.UnicodeScalarView(secret.unicodeScalars.filter {
            !$0.properties.isWhitespace && $0 != "-" && $0 != "="
        })).uppercased()
    }

    /// The text a secret is sealed as: its normalized form when ASCII and at most `maxSealableChars`; nil otherwise
    /// (the dict stays plain and counts as `left_plain`).
    public static func sealableText(_ secret: String) -> String? {
        let text = normalizedSecret(secret)
        guard !text.isEmpty, text.utf8.count <= maxSealableChars, text.utf8.allSatisfy({ $0 < 0x80 }) else { return nil }
        return text
    }

    // MARK: dict transforms

    /// `totp` with its plain secret sealed under `keys` and `lock` added (already sealed, no secret, or a secret that
    /// cannot be sealed (`sealableText` nil, left plain): unchanged).
    public static func sealing(_ totp: [String: JSONValue], keys: TOTPLockKeys, lock: TOTPLockRecord,
                               random: any RandomSource = SystemRandomSource()) throws -> [String: JSONValue] {
        guard case .string(let secret)? = totp["secret"], !secret.isEmpty, !isSealed(totp),
              sealableText(secret) != nil else { return totp }
        // The TK of `lock` (the unlocked one, or `lock` opened with the cached password when the codes were unlocked
        // with another key_id), so the sealed value and its `lock` always name the same key.
        var tk = try keys.key(for: lock.keyID)
        defer { for i in tk.indices { tk[i] = 0 } }
        var out = totp
        out["secret"] = nil
        out["sealed"] = .string(try seal(secret: secret, tk: tk, keyID: lock.keyID, nonce: random.bytes(count: 12)))
        out["lock"] = lock.json
        return out
    }

    /// `totp` with a sealed secret opened (plain `secret`, no `sealed`, no `lock`). A plain dict is unchanged.
    public static func unsealing(_ totp: [String: JSONValue], keys: TOTPLockKeys) throws -> [String: JSONValue] {
        guard isSealed(totp), let secret = try secretOf(totp, keys: keys) else { return totp }
        var out = totp
        out["sealed"] = nil
        out["lock"] = nil
        out["secret"] = .string(secret)
        return out
    }

    /// A new 2FA dict for a secret the user entered: sealed while the lock is on (`keys` and `lock` given), else plain.
    public static func storing(_ totp: [String: JSONValue], keys: TOTPLockKeys?, lock: TOTPLockRecord?,
                               random: any RandomSource = SystemRandomSource()) throws -> [String: JSONValue] {
        guard let lock else { return totp }
        guard let keys else { throw TOTPLockError.locked }
        return try sealing(totp, keys: keys, lock: lock, random: random)
    }

    /// Rewrites `lock` on every sealed dict with `old.keyID` (change of password: sealed strings stay).
    public static func relocking(_ totp: [String: JSONValue], from old: String, to lock: TOTPLockRecord) -> [String: JSONValue] {
        guard isSealed(totp), let sealed = totp["sealed"], case .string(let s) = sealed, keyID(ofSealed: s) == old else { return totp }
        var out = totp
        out["lock"] = lock.json
        return out
    }

    /// Every `totp` object anywhere in `value` (records, wrappers, trash, history snapshots) passed through `body`.
    /// Only objects under a key named "totp" that hold a `secret` or `sealed` are visited; `body` returning nil removes
    /// the key.
    /// `skipping`: an object it returns true for is left as it is, with everything inside (a local copy in a shared
    /// collection).
    public static func mapAll(_ value: JSONValue, skipping: (([String: JSONValue]) -> Bool)? = nil,
                              _ body: ([String: JSONValue]) throws -> [String: JSONValue]?) throws -> JSONValue {
        guard let skipping else { return try mapAll(value, scope: nil, body) }
        return try mapAll(value, scope: TOTPMapScope(mapsUndecided: true) { skipping($0) ? .keep : .look }, body)
    }

    /// `mapAll` with a scope (contract 8: personal and share-lock rewrites never touch each other's records). The
    /// scope decides per object: `.keep` leaves it as it is, `.map` maps every `totp` inside it without asking again,
    /// `.look` asks again below. A `totp` reached without a decision is mapped only when `mapsUndecided`.
    public static func mapAll(_ value: JSONValue, scope: TOTPMapScope?,
                              _ body: ([String: JSONValue]) throws -> [String: JSONValue]?) throws -> JSONValue {
        try mapAll(value, scope: scope, decided: scope == nil, body)
    }

    private static func mapAll(_ value: JSONValue, scope: TOTPMapScope?, decided: Bool,
                               _ body: ([String: JSONValue]) throws -> [String: JSONValue]?) throws -> JSONValue {
        switch value {
        case .object(let o):
            var decided = decided
            if !decided, let scope {
                switch scope.decide(o) {
                case .keep: return value
                case .map: decided = true
                case .look: break
                }
            }
            var out: [String: JSONValue] = [:]
            for (k, v) in o {
                if k == "totp", case .object(let t) = v, t["secret"] != nil || t["sealed"] != nil {
                    if decided || (scope?.mapsUndecided ?? true) {
                        if let n = try body(t) { out[k] = .object(n) }
                    } else {
                        out[k] = v
                    }
                } else {
                    out[k] = try mapAll(v, scope: scope, decided: decided, body)
                }
            }
            return .object(out)
        case .array(let a):
            return .array(try a.map { try mapAll($0, scope: scope, decided: decided, body) })
        default:
            return value
        }
    }

    /// Every `totp` object anywhere in `value`, for status counts.
    public static func allTOTP(in value: JSONValue) -> [[String: JSONValue]] {
        var found: [[String: JSONValue]] = []
        func walk(_ v: JSONValue) {
            switch v {
            case .object(let o):
                for (k, x) in o {
                    if k == "totp", case .object(let t) = x, t["secret"] != nil || t["sealed"] != nil { found.append(t) }
                    else { walk(x) }
                }
            case .array(let a): a.forEach(walk)
            default: break
            }
        }
        walk(value)
        return found
    }

    /// Contract 2: on when a live dict is sealed, or no live dict has a secret and `pref` is set. `live` leaves out
    /// every dict of an item in a shared collection (those never count); `sharedPlain` counts their plain secrets.
    /// Current lock (contract 2 "Exact shared rules"): the key_id `pref` names when a live sealed dict holds it, else
    /// the key_id most live sealed dicts hold (tie: the lower key_id); then that key_id's most common live `lock` (tie:
    /// `pref`, then the smallest stored `wrapped` text). With no sealed dict, `pref`. `prefIsStale`: the current lock
    /// came from the data and differs from `pref`, which the caller replaces. (A share lock's current lock follows its
    /// own rule: `TOTPShareLocks.currentLock`.)
    public static func status(live: [[String: JSONValue]], pref: TOTPLockRecord?, sharedPlain: Int = 0) -> TOTPLockStatus {
        var sealed = 0, plain = 0
        var keyIDs = Set<String>()
        var perKey: [String: Int] = [:]
        var locks: [String: [(lock: TOTPLockRecord, count: Int)]] = [:]
        for t in live {
            if isSealed(t) {
                sealed += 1
                guard case .string(let s)? = t["sealed"], let k = keyID(ofSealed: s) else { continue }
                keyIDs.insert(k)
                guard let l = lockOf(t), l.keyID == k else { continue }
                perKey[k, default: 0] += 1
                if let i = locks[k]?.firstIndex(where: { $0.lock == l }) { locks[k]?[i].count += 1 }
                else { locks[k, default: []].append((lock: l, count: 1)) }
            } else if hasTOTP(t) {
                plain += 1
            }
        }
        let enabled = sealed > 0 || (plain == 0 && pref != nil)
        var current: TOTPLockRecord?
        var candidates: [TOTPLockRecord] = []
        var stale = false
        if enabled {
            if perKey.isEmpty {
                current = pref
            } else {
                let chosen: String?
                if let pref, perKey[pref.keyID] != nil { chosen = pref.keyID }
                else { chosen = perKey.min(by: { $0.value != $1.value ? $0.value > $1.value : $0.key < $1.key })?.key }
                if let chosen, let rows = locks[chosen] {
                    func wrappedText(_ l: TOTPLockRecord) -> String { Base64.encode(l.wrapped) }
                    // a before b: more dicts; then the pref; then the smaller `wrapped` text.
                    current = rows.min(by: { a, b in
                        if a.count != b.count { return a.count > b.count }
                        if (a.lock == pref) != (b.lock == pref) { return a.lock == pref }
                        return wrappedText(a.lock) < wrappedText(b.lock)
                    })?.lock
                    stale = current != nil && current != pref
                }
            }
            if let current { candidates = [current] }
        }
        return TOTPLockStatus(enabled: enabled, lock: current,
                              mixed: (sealed > 0 && plain > 0) || keyIDs.count > 1, sealedCount: sealed, plainCount: plain,
                              sharedPlain: sharedPlain, candidates: candidates, prefIsStale: stale)
    }

    /// Duplicate rule (contract 4): equal when both plain secrets normalise the same, or both sealed with identical
    /// `sealed` strings; a sealed secret is compared by value only when `keys` can open it.
    public static func sameSecret(_ a: [String: JSONValue]?, _ b: [String: JSONValue]?, keys: TOTPLockKeys?) -> Bool {
        if case .string(let x)? = a?["sealed"], case .string(let y)? = b?["sealed"], !x.isEmpty, x == y { return true }
        guard let sa = try? secretOf(a, keys: keys), let sb = try? secretOf(b, keys: keys) else { return false }
        return normalizedSecret(sa) == normalizedSecret(sb)
    }
}

extension TOTPLock {
    /// True when two versions of a record differ only in how their 2FA secret is stored: sealed by turning the lock on,
    /// opened by turning it off, or a new `lock` after a change of 2FA password (same `sealed`). Item history makes no
    /// version for such a switch (the plain secret would otherwise stay in a snapshot).
    public static func onlyLockSwitch(_ a: [String: JSONValue], _ b: [String: JSONValue]) -> Bool {
        let ta = allTOTP(in: .object(a)), tb = allTOTP(in: .object(b))
        guard ta.count == 1, tb.count == 1 else { return false }
        let x = ta[0], y = tb[0]
        let switched = isSealed(x) != isSealed(y) || (isSealed(x) && isSealed(y) && x["sealed"] == y["sealed"])
        guard switched else { return false }
        func strip(_ r: [String: JSONValue]) -> JSONValue? {
            try? mapAll(.object(r)) { t in
                var o = t
                o["secret"] = nil; o["sealed"] = nil; o["lock"] = nil
                return o
            }
        }
        guard let sa = strip(a), let sb = strip(b) else { return false }
        return sa == sb
    }
}

extension LocalData {
    /// This device's never-synced data with `body` applied to every `totp` dict in Recently deleted and item history
    /// (their records are stored as JSON text). Rows whose text does not parse are kept as they are.
    /// `skipping`: records it returns true for are left as they are (a copy in a shared collection).
    public func mappingTOTP(skipping: (([String: JSONValue]) -> Bool)? = nil,
                            _ body: ([String: JSONValue]) throws -> [String: JSONValue]?) throws -> LocalData {
        guard let skipping else { return try mappingTOTP(scope: nil, body) }
        return try mappingTOTP(scope: TOTPMapScope(mapsUndecided: true) { skipping($0) ? .keep : .look }, body)
    }

    /// `mappingTOTP` with a scope (`TOTPLock.mapAll(_:scope:_:)`): each row's record is decided by its own `kind` and
    /// `collection_ids` (contract 8).
    public func mappingTOTP(scope: TOTPMapScope?,
                            _ body: ([String: JSONValue]) throws -> [String: JSONValue]?) throws -> LocalData {
        var out = self
        out.trash = try trash.map { row in
            guard let record = try? row.record() else { return row }
            let mapped = try TOTPLock.mapAll(record, scope: scope, body)
            guard mapped != record else { return row }
            return try TrashRow(record: mapped, deletedAt: row.deletedAt)
        }
        out.itemHistory = try itemHistory.map { row in
            guard let record = try? row.record() else { return row }
            let mapped = try TOTPLock.mapAll(record, scope: scope, body)
            guard mapped != record else { return row }
            return ItemHistory.Row(snapshotID: row.snapshotID, itemID: row.itemID, ns: row.ns, createdAt: row.createdAt,
                                   changeType: row.changeType,
                                   recordJSON: String(decoding: try RecordDigest.canon(mapped), as: UTF8.self))
        }
        return out
    }

    /// Every `totp` dict in Recently deleted and item history.
    public var allTOTP: [[String: JSONValue]] {
        trash.compactMap { try? $0.record() }.flatMap { TOTPLock.allTOTP(in: $0) }
            + itemHistory.compactMap { try? $0.record() }.flatMap { TOTPLock.allTOTP(in: $0) }
    }
}

/// Which `totp` dicts a rewrite touches (`TOTPLock.mapAll(_:scope:_:)`).
public struct TOTPMapScope {
    public enum Decision: Sendable { case keep, map, look }
    /// A `totp` reached without a decision (an object the scope said `.look` for all the way down) is mapped.
    public var mapsUndecided: Bool
    public var decide: ([String: JSONValue]) -> Decision

    public init(mapsUndecided: Bool, decide: @escaping ([String: JSONValue]) -> Decision) {
        self.mapsUndecided = mapsUndecided; self.decide = decide
    }
}

// MARK: shared collections (contract 8) and store rewrites

extension TOTPLock {
    /// Every collection that syncs to other people, view-only or editable: those this device shares or is a member
    /// of (`ShareGroups.protectedCollectionIDs`, which fails closed) and those another of this person's devices
    /// shares (its `csl:` links, any mode and role).
    public static func sharedCollectionIDs(in snapshot: StoreSnapshot) -> Set<String> {
        var out = ShareGroups.protectedCollectionIDs(in: snapshot)
        let prefix = CollectionStates.linkPrefix
        for (id, wrapper) in snapshot.records where id.hasPrefix(prefix) {
            if case .object(let w) = wrapper, case .object(let r)? = w["record"], case .string(let cid)? = r["collection_id"] {
                out.insert(cid)
            } else {
                out.insert(String(id.dropFirst(prefix.count)))
            }
        }
        return out
    }

    /// `itemID` belongs to one of `shared` (by its membership in `records`).
    public static func inSharedCollection(_ itemID: String, records: [String: JSONValue], shared: Set<String>) -> Bool {
        guard !shared.isEmpty else { return false }
        return CollectionCatalog.memberships(of: itemID, records: records).contains { shared.contains($0) }
    }

    /// A local copy (Recently deleted, item history) is in a shared collection by its own `collection_ids`
    /// (contract 2 "Exact shared rules").
    public static func copyInShared(_ record: [String: JSONValue], shared: Set<String>) -> Bool {
        guard !shared.isEmpty, case .array(let ids)? = record["collection_ids"] else { return false }
        return ids.contains { if case .string(let id) = $0 { return shared.contains(id) }; return false }
    }

    /// The item records of `snapshot` that belong to a shared collection.
    public static func sharedItemIDs(in snapshot: StoreSnapshot) -> Set<String> {
        let shared = sharedCollectionIDs(in: snapshot)
        guard !shared.isEmpty else { return [] }
        return Set(snapshot.itemRecords.keys.filter { inSharedCollection($0, records: snapshot.records, shared: shared) })
    }

    /// The `updated_at` of a record a 2FA lock switch rewrote: `max(now, old + 1)`, like a local edit, so the rewrite
    /// syncs and wins over older copies on other devices.
    public static func bumpedUpdatedAt(_ record: [String: JSONValue], now: Int64) -> Int64 {
        guard case .int(let old)? = record["updated_at"], old < Int64.max else { return now }
        return max(now, old + 1)
    }

    /// The stored `wrapper` with every `totp` dict of its record passed through `body`, the record re-stamped
    /// (`bumpedUpdatedAt`), normalised and wrapped again; nil when nothing changed (or not a record wrapper).
    public static func rewrittenWrapper(_ wrapper: JSONValue, now: Int64,
                                        _ body: ([String: JSONValue]) throws -> [String: JSONValue]?) throws -> JSONValue? {
        guard case .object(let w) = wrapper, case .string(let nsText)? = w["ns"], let ns = Namespace(rawValue: nsText),
              case .object(let record)? = w["record"],
              case .object(var next) = try mapAll(.object(record), body), next != record else { return nil }
        next["updated_at"] = .int(bumpedUpdatedAt(record, now: now))
        return Wrapper.make(ns: ns, record: try Normalise.normalForm(ns: ns, record: .object(next)))
    }

    /// Contract 2: `change` (a collection move or a save over `base`) put items of `itemIDs` into a shared
    /// collection. Their sealed 2FA secrets are opened with `keys` and the records re-stamped, so the people they are
    /// shared with can use them. Throws `TOTPLockError.locked` when one is sealed and `keys` is nil (the move asks to
    /// unlock the 2FA codes first). Items outside shared collections are left as they are.
    public static func unsealedForSharing(_ change: StoreChange, base: StoreSnapshot, itemIDs: [String],
                                          keys: TOTPLockKeys?, now: Int64) throws -> StoreChange {
        let shared = sharedCollectionIDs(in: base)
        guard !shared.isEmpty else { return change }
        var out = change
        for id in itemIDs {
            guard let wrapper = out.records[id], inSharedCollection(id, records: out.records, shared: shared),
                  allTOTP(in: wrapper).contains(where: { isSealed($0) }) else { continue }
            guard let keys else { throw TOTPLockError.locked }
            if let next = try rewrittenWrapper(wrapper, now: now, { try unsealing($0, keys: keys) }) { out.records[id] = next }
        }
        return out
    }
}
