import XCTest
@testable import LGKCore

/// 2FA lock (contract `docs/superpowers/specs/2026-12-02-totp-lock.md`): the shared vector, the dict helpers, the
/// normaliser rules and the readers that skip or report a locked secret.
final class TOTPLockTests: XCTestCase {
    struct Vector {
        let password: String
        let wrongPassword: String
        let kek: [UInt8]
        let tk: [UInt8]
        let wrapNonce: [UInt8]
        let sealNonce: [UInt8]
        let secret: String
        let totp: [String: JSONValue]
        let codeAt59: String
    }

    static func vector() throws -> Vector {
        let data = try Data(contentsOf: Vectors.shared("totp_lock/vectors.json"))
        guard case .object(let o) = try CanonicalJSON.parse(Array(data)) else { throw CocoaError(.fileReadCorruptFile) }
        func s(_ k: String) throws -> String {
            guard case .string(let v)? = o[k] else { throw CocoaError(.fileReadCorruptFile) }
            return v
        }
        guard case .object(let totp)? = o["totp"] else { throw CocoaError(.fileReadCorruptFile) }
        return Vector(password: try s("password"), wrongPassword: try s("wrong_password"), kek: Vectors.hex(try s("kek_hex")),
                      tk: Vectors.hex(try s("tk_hex")), wrapNonce: Vectors.hex(try s("wrap_nonce_hex")),
                      sealNonce: Vectors.hex(try s("seal_nonce_hex")), secret: try s("secret"), totp: totp,
                      codeAt59: try s("code_at_59"))
    }

    static let keyID = "0123456789abcdef"

    /// Keys made from a known TK (no Argon2), for the dict-level tests.
    func keys(_ tk: [UInt8], keyID: String = TOTPLockTests.keyID) -> TOTPLockKeys {
        TOTPLockKeys(tk: tk, keyID: keyID, password: [], derive: { _, _ in throw TOTPLockError.wrongPassword })
    }

    struct CountingRandom: RandomSource {
        func bytes(count: Int) -> [UInt8] { (0..<count).map { UInt8(truncatingIfNeeded: $0 &+ 7) } }
    }

    // MARK: vector

    func test_vector_kek_unwrap_wrap_and_seal() throws {
        let v = try Self.vector()
        let lock = try XCTUnwrap(TOTPLock.lockOf(v.totp))
        XCTAssertEqual(lock.keyID, Self.keyID)
        XCTAssertEqual(lock.iterations, 3); XCTAssertEqual(lock.memoryKiB, 65536); XCTAssertEqual(lock.parallelism, 4)
        let kek = try TOTPLock.deriveKEK(TOTPLock.passwordBytes(v.password), lock)
        XCTAssertEqual(Vectors.hexString(kek), Vectors.hexString(v.kek))
        XCTAssertEqual(try TOTPLock.unwrap(lock, kek: kek), v.tk)
        // Wrapping again with the vector's salt and nonce gives the stored record exactly.
        let again = try TOTPLock.wrap(tk: v.tk, keyID: Self.keyID, password: TOTPLock.passwordBytes(v.password),
                                      salt: lock.salt, nonce: v.wrapNonce, iterations: 3, memoryKiB: 65536, parallelism: 4)
        XCTAssertEqual(again, lock)
        XCTAssertEqual(again.json, v.totp["lock"])
        // Sealing the secret with the vector's nonce gives the stored `sealed` exactly.
        XCTAssertEqual(try TOTPLock.seal(secret: v.secret, tk: v.tk, keyID: Self.keyID, nonce: v.sealNonce), v.totp["sealed"]?.string)
    }

    func test_vector_open_with_password_gives_the_code() throws {
        let v = try Self.vector()
        let keys = try TOTPLock.open(try XCTUnwrap(TOTPLock.lockOf(v.totp)), password: v.password)
        let secret = try XCTUnwrap(try TOTPLock.secretOf(v.totp, keys: keys))
        XCTAssertEqual(secret, v.secret)
        XCTAssertEqual(try TOTP.code(secret: secret, algorithm: "SHA1", digits: 6, period: 30, at: 59), v.codeAt59)
        keys.wipe()
        XCTAssertTrue(keys.isWiped)
        XCTAssertThrowsError(try TOTPLock.secretOf(v.totp, keys: keys)) { XCTAssertEqual($0 as? TOTPLockError, .locked) }
    }

    func test_vector_wrong_password_is_refused() throws {
        let v = try Self.vector()
        XCTAssertThrowsError(try TOTPLock.open(try XCTUnwrap(TOTPLock.lockOf(v.totp)), password: v.wrongPassword)) {
            XCTAssertEqual($0 as? TOTPLockError, .wrongPassword)
        }
    }

    func test_password_is_hashed_in_nfc() {
        XCTAssertEqual(TOTPLock.passwordBytes("e\u{301}"), TOTPLock.passwordBytes("\u{e9}"))
    }

    // MARK: helpers

    func test_has_totp_is_sealed_and_secret_of() throws {
        let v = try Self.vector()
        XCTAssertTrue(TOTPLock.hasTOTP(v.totp))
        XCTAssertTrue(TOTPLock.isSealed(v.totp))
        XCTAssertThrowsError(try TOTPLock.secretOf(v.totp, keys: nil)) { XCTAssertEqual($0 as? TOTPLockError, .locked) }
        XCTAssertEqual(try TOTPLock.secretOf(v.totp, keys: keys(v.tk)), v.secret)

        let plain: [String: JSONValue] = ["secret": .string("JBSWY3DPEHPK3PXP"), "digits": .int(6)]
        XCTAssertTrue(TOTPLock.hasTOTP(plain))
        XCTAssertFalse(TOTPLock.isSealed(plain))
        XCTAssertEqual(try TOTPLock.secretOf(plain, keys: nil), "JBSWY3DPEHPK3PXP")
        XCTAssertFalse(TOTPLock.hasTOTP(["secret": .string("")]))
        XCTAssertFalse(TOTPLock.hasTOTP(nil as [String: JSONValue]?))
        XCTAssertNil(try TOTPLock.secretOf(["algorithm": .string("SHA1")], keys: nil))
    }

    func test_seal_and_unseal_round_trip_keep_the_other_keys() throws {
        let v = try Self.vector()
        let lock = try XCTUnwrap(TOTPLock.lockOf(v.totp))
        let k = keys(v.tk)
        let plain: [String: JSONValue] = ["secret": .string("jbsw y3dp ehpk 3pxp"), "algorithm": .string("SHA1"),
                                          "digits": .int(6), "period": .int(30), "issuer": .string("Example")]
        let sealed = try TOTPLock.sealing(plain, keys: k, lock: lock, random: CountingRandom())
        XCTAssertNil(sealed["secret"])
        XCTAssertEqual(sealed["lock"], lock.json)
        XCTAssertEqual(sealed["issuer"], .string("Example"))
        XCTAssertEqual(sealed["digits"], .int(6))
        // Sealing an already sealed dict changes nothing (an unchanged secret keeps its exact `sealed`).
        XCTAssertEqual(try TOTPLock.sealing(sealed, keys: k, lock: lock), sealed)
        let opened = try TOTPLock.unsealing(sealed, keys: k)
        XCTAssertEqual(opened["secret"], .string("JBSWY3DPEHPK3PXP"))   // the normalized form is what is sealed
        XCTAssertNil(opened["sealed"]); XCTAssertNil(opened["lock"])
        XCTAssertEqual(opened["issuer"], .string("Example"))
    }

    func test_storing_needs_the_key_while_the_lock_is_on() throws {
        let v = try Self.vector()
        let lock = try XCTUnwrap(TOTPLock.lockOf(v.totp))
        let plain: [String: JSONValue] = ["secret": .string("JBSWY3DPEHPK3PXP")]
        XCTAssertEqual(try TOTPLock.storing(plain, keys: nil, lock: nil), plain)
        XCTAssertThrowsError(try TOTPLock.storing(plain, keys: nil, lock: lock)) { XCTAssertEqual($0 as? TOTPLockError, .locked) }
        XCTAssertTrue(TOTPLock.isSealed(try TOTPLock.storing(plain, keys: keys(v.tk), lock: lock)))
    }

    func test_a_tampered_sealed_value_is_not_opened() throws {
        let v = try Self.vector()
        var t = v.totp
        t["sealed"] = .string("v1.0123456789abcdef.AAAA")
        XCTAssertThrowsError(try TOTPLock.secretOf(t, keys: keys(v.tk)))
        t["sealed"] = .string("v2.0123456789abcdef." + Base64.encode([UInt8](repeating: 1, count: 40)))
        XCTAssertThrowsError(try TOTPLock.secretOf(t, keys: keys(v.tk))) { XCTAssertEqual($0 as? TOTPLockError, .malformed) }
        XCTAssertThrowsError(try TOTPLock.unseal(v.totp["sealed"]!.string!, tk: [UInt8](repeating: 0, count: 32)))
    }

    func test_another_key_id_is_opened_with_the_dicts_own_lock_and_the_password() throws {
        let v = try Self.vector()
        let lock = try XCTUnwrap(TOTPLock.lockOf(v.totp))
        // Unlocked under some other key; the vector dict names key 0123..., opened through its own lock by `openOther`
        // (Argon2, off the main actor), never by a reader.
        let other = TOTPLockKeys(tk: [UInt8](repeating: 3, count: 32), keyID: "ffffffffffffffff",
                                 password: TOTPLock.passwordBytes(v.password))
        XCTAssertThrowsError(try TOTPLock.secretOf(v.totp, keys: other)) { XCTAssertEqual($0 as? TOTPLockError, .locked) }
        XCTAssertTrue(other.shouldTry(lock))
        XCTAssertFalse(other.canOpen(Self.keyID))
        XCTAssertTrue(other.openOther(lock))
        XCTAssertTrue(other.canOpen(Self.keyID))
        XCTAssertFalse(other.shouldTry(lock))
        XCTAssertEqual(try TOTPLock.secretOf(v.totp, keys: other), v.secret)

        // A wrong password: the key_id is refused until the keys are wiped, so it is not derived again.
        let calls = Counter()
        let wrong = TOTPLockKeys(tk: [UInt8](repeating: 3, count: 32), keyID: "ffffffffffffffff", password: [1],
                                 derive: { _, _ in calls.add(); return [UInt8](repeating: 9, count: 32) })
        XCTAssertFalse(wrong.openOther(lock))
        XCTAssertFalse(wrong.shouldTry(lock))
        XCTAssertFalse(wrong.openOther(lock))
        XCTAssertEqual(calls.value, 1)
        XCTAssertThrowsError(try TOTPLock.secretOf(v.totp, keys: wrong)) { XCTAssertEqual($0 as? TOTPLockError, .locked) }
        wrong.wipe()
        XCTAssertFalse(wrong.shouldTry(lock))   // wiped: nothing to try with
    }

    final class Counter: @unchecked Sendable {
        private let mutex = NSLock()
        private var n = 0
        func add() { mutex.lock(); n += 1; mutex.unlock() }
        var value: Int { mutex.lock(); defer { mutex.unlock() }; return n }
    }

    func test_lock_record_validation() throws {
        let v = try Self.vector()
        guard case .object(let good)? = v.totp["lock"] else { return XCTFail("lock") }
        XCTAssertNotNil(TOTPLockRecord(.object(good)))
        let bad: [(String, JSONValue)] = [
            ("v", .int(2)), ("key_id", .string("0123456789ABCDEF")), ("key_id", .string("0123")),
            ("salt", .string(Base64.encode([UInt8](repeating: 0, count: 8)))), ("t", .int(0)), ("t", .int(11)),
            ("m", .int(4096)), ("m", .int(262145)), ("p", .int(9)), ("wrapped", .string("AAAA")), ("t", .string("3")),
            ("t", .int(7)), ("m", .int(65537)), ("extra", .int(1)), ("v", .bool(true)),
        ]
        for (key, value) in bad {
            var o = good; o[key] = value
            XCTAssertNil(TOTPLockRecord(.object(o)), "\(key)")
        }
        var missing = good; missing["p"] = nil
        XCTAssertNil(TOTPLockRecord(.object(missing)))
        var edge = good; edge["t"] = .int(6); edge["m"] = .int(8192); edge["p"] = .int(1)
        XCTAssertNotNil(TOTPLockRecord(.object(edge)))
        let lock = try XCTUnwrap(TOTPLockRecord(.object(good)))
        XCTAssertEqual(TOTPLockRecord(jsonText: lock.jsonText), lock)
    }

    func test_check_dict_matches_python_check_totp_dict() throws {
        let v = try Self.vector()
        XCTAssertNoThrow(try TOTPLock.checkDict(v.totp))
        XCTAssertNoThrow(try TOTPLock.checkDict(["secret": .string("JBSWY3DPEHPK3PXP")]))
        var both = v.totp; both["secret"] = .string("JBSWY3DPEHPK3PXP")
        var noLock = v.totp; noLock["lock"] = nil
        var lockOnly = v.totp; lockOnly["sealed"] = nil
        var otherKey = v.totp
        if case .object(var l)? = otherKey["lock"] { l["key_id"] = .string("ffffffffffffffff"); otherKey["lock"] = .object(l) }
        var shortBlob = v.totp; shortBlob["sealed"] = .string("v1.\(Self.keyID).\(Base64.encode([UInt8](repeating: 1, count: 28)))")
        var badPrefix = v.totp; badPrefix["sealed"] = .string("v2.\(Self.keyID).\(Base64.encode([UInt8](repeating: 1, count: 40)))")
        var tooLong = v.totp; tooLong["sealed"] = .string("v1.\(Self.keyID).\(Base64.encode([UInt8](repeating: 1, count: 3100)))")
        var notText = v.totp; notText["sealed"] = .int(1)
        for (name, t) in [("both", both), ("no lock", noLock), ("lock only", lockOnly), ("key id", otherKey),
                          ("short", shortBlob), ("prefix", badPrefix), ("long", tooLong), ("not text", notText)] {
            XCTAssertThrowsError(try TOTPLock.checkDict(t), name)
        }
    }

    func test_create_makes_new_record_parameters_and_refuses_short_passwords() throws {
        XCTAssertThrowsError(try TOTPLock.create(password: "short")) { XCTAssertEqual($0 as? TOTPLockError, .passwordTooShort) }
        let made = try TOTPLock.create(password: "a long 2fa password", random: CountingRandom())
        XCTAssertEqual(made.lock.iterations, 3); XCTAssertEqual(made.lock.memoryKiB, 65536); XCTAssertEqual(made.lock.parallelism, 4)
        XCTAssertNotNil(TOTPLockRecord(made.lock.json))
        let reopened = try TOTPLock.open(made.lock, password: "a long 2fa password")
        XCTAssertEqual(try reopened.currentKey(), try made.keys.currentKey())
    }

    func test_unlock_seconds_choices() {
        XCTAssertEqual(TOTPLock.unlockSeconds(nil), 300)
        XCTAssertEqual(TOTPLock.unlockSeconds(30), 30)
        XCTAssertEqual(TOTPLock.unlockSeconds(0), 0)
        XCTAssertEqual(TOTPLock.unlockSeconds(45), 300)
    }

    // MARK: status and transforms

    func test_status_is_derived_from_the_data() throws {
        let v = try Self.vector()
        let lock = try XCTUnwrap(TOTPLock.lockOf(v.totp))
        let plain: [String: JSONValue] = ["secret": .string("JBSWY3DPEHPK3PXP")]
        XCTAssertFalse(TOTPLock.status(live: [plain], pref: nil).enabled)
        XCTAssertFalse(TOTPLock.status(live: [plain], pref: lock).enabled)   // a plain secret and no sealed one: off
        XCTAssertTrue(TOTPLock.status(live: [], pref: lock).enabled)          // no secret at all and the pref: on
        let on = TOTPLock.status(live: [v.totp], pref: nil)
        XCTAssertTrue(on.enabled); XCTAssertEqual(on.lock, lock); XCTAssertFalse(on.mixed)
        XCTAssertTrue(TOTPLock.status(live: [v.totp, plain], pref: nil).mixed)
    }

    func test_current_lock_is_the_pref_only_while_its_key_id_is_in_use() throws {
        let v = try Self.vector()
        let lock = try XCTUnwrap(TOTPLock.lockOf(v.totp))
        let stalePref = try TOTPLock.wrap(tk: v.tk, keyID: Self.keyID, password: [1, 2, 3], salt: [UInt8](repeating: 5, count: 16),
                                          nonce: [UInt8](repeating: 6, count: 12), iterations: 1, memoryKiB: 8192, parallelism: 1)
        // The pref's key_id matches but a newer lock is live: the live lock wins and the pref is stale.
        let same = TOTPLock.status(live: [v.totp], pref: stalePref)
        XCTAssertEqual(same.lock, lock)
        XCTAssertEqual(same.candidates, [lock])
        XCTAssertTrue(same.prefIsStale)
        XCTAssertFalse(TOTPLock.status(live: [v.totp], pref: lock).prefIsStale)
        // A tie between two locks of the key_id: the pref's.
        var older = v.totp
        older["lock"] = stalePref.json
        XCTAssertEqual(TOTPLock.status(live: [v.totp, older], pref: stalePref).lock, stalePref)
        XCTAssertEqual(TOTPLock.status(live: [older, v.totp], pref: lock).lock, lock)
        // A tie without the pref: the smaller stored `wrapped` text.
        let smaller = Base64.encode(lock.wrapped) < Base64.encode(stalePref.wrapped) ? lock : stalePref
        XCTAssertEqual(TOTPLock.status(live: [v.totp, older], pref: nil).lock, smaller)
        // No sealed dict: the pref, never stale.
        XCTAssertFalse(TOTPLock.status(live: [], pref: stalePref).prefIsStale)
        // A pref of a key_id no live dict has: the lock of the key_id most live sealed dicts hold.
        let otherPref = TOTPLockRecord(keyID: "ffffffffffffffff", salt: lock.salt, iterations: 1, memoryKiB: 8192,
                                       parallelism: 1, wrapped: lock.wrapped)
        let moved = TOTPLock.status(live: [v.totp, v.totp], pref: otherPref)
        XCTAssertEqual(moved.lock, lock)
        XCTAssertEqual(moved.candidates, [lock])
        XCTAssertTrue(moved.prefIsStale)
        // Two key_ids: the one more dicts hold wins.
        var minority = v.totp
        minority["sealed"] = .string("v1.ffffffffffffffff." + Base64.encode([UInt8](repeating: 1, count: 40)))
        minority["lock"] = otherPref.json
        let two = TOTPLock.status(live: [minority, v.totp, v.totp], pref: nil)
        XCTAssertEqual(two.lock, lock)
        XCTAssertTrue(two.mixed)
        XCTAssertEqual(TOTPLock.status(live: [minority, minority, v.totp], pref: nil).lock, otherPref)
        // Off: no current lock.
        XCTAssertNil(TOTPLock.status(live: [["secret": .string("JBSWY3DPEHPK3PXP")]], pref: lock).lock)
    }

    func test_lenient_sealing_compacts_ascii_and_leaves_the_rest_plain() throws {
        XCTAssertEqual(TOTPLock.sealableText("jbsw y3dp-ehpk 3pxp=="), "JBSWY3DPEHPK3PXP")
        XCTAssertEqual(TOTPLock.sealableText("not-base32 1!"), "NOTBASE321!")       // legacy text, compacted
        XCTAssertNil(TOTPLock.sealableText("caf\u{e9}"))                            // not ASCII: stays plain
        XCTAssertNil(TOTPLock.sealableText(String(repeating: "1", count: 3001)))
        XCTAssertNotNil(TOTPLock.sealableText(String(repeating: "1", count: 3000)))
        let v = try Self.vector()
        let lock = try XCTUnwrap(TOTPLock.lockOf(v.totp))
        let accented: [String: JSONValue] = ["secret": .string("caf\u{e9}")]
        XCTAssertEqual(try TOTPLock.sealing(accented, keys: keys(v.tk), lock: lock), accented)
        let legacy = try TOTPLock.sealing(["secret": .string("abc 1")], keys: keys(v.tk), lock: lock)
        XCTAssertEqual(try TOTPLock.secretOf(legacy, keys: keys(v.tk)), "ABC1")
    }

    func test_sealed_blob_and_string_bounds() throws {
        let k = Self.keyID
        XCTAssertNoThrow(try TOTPLock.parseSealed("v1.\(k).\(Base64.encode([UInt8](repeating: 1, count: 29)))"))
        XCTAssertThrowsError(try TOTPLock.parseSealed("v1.\(k).\(Base64.encode([UInt8](repeating: 1, count: 28)))"))
        // 3048 bytes encode to 4064 characters: within 4096 with the prefix.
        XCTAssertNoThrow(try TOTPLock.parseSealed("v1.\(k).\(Base64.encode([UInt8](repeating: 1, count: 3048)))"))
        XCTAssertThrowsError(try TOTPLock.parseSealed("v1.\(k).\(Base64.encode([UInt8](repeating: 1, count: 3060)))"))
        XCTAssertThrowsError(try TOTPLock.parseSealed("v1.\(k).AQ=="))   // too short
        XCTAssertThrowsError(try TOTPLock.parseSealed("v1.\(k).\(Base64.encode([UInt8](repeating: 1, count: 30)))\n"))
    }

    func test_local_copies_in_shared_collections_are_skipped_by_their_own_collection_ids() throws {
        let shared: Set<String> = ["c-shared"]
        let inShared: [String: JSONValue] = ["collection_ids": .array([.string("c-shared")]),
                                             "totp": .object(["secret": .string("JBSWY3DPEHPK3PXP")])]
        let personal: [String: JSONValue] = ["collection_ids": .array([.string("c-mine")]),
                                             "totp": .object(["secret": .string("JBSWY3DPEHPK3PXP")])]
        XCTAssertTrue(TOTPLock.copyInShared(inShared, shared: shared))
        XCTAssertFalse(TOTPLock.copyInShared(personal, shared: shared))
        let value: JSONValue = .array([.object(inShared), .object(personal)])
        let mapped = try TOTPLock.mapAll(value, skipping: { TOTPLock.copyInShared($0, shared: shared) }) { t in
            var o = t; o["seen"] = .bool(true); return o
        }
        XCTAssertEqual(TOTPLock.allTOTP(in: mapped).filter { $0["seen"] == .bool(true) }.count, 1)
    }

    func test_normaliser_does_not_count_lock_toward_the_key_limit() throws {
        let v = try Self.vector()
        var t = v.totp
        var n = 0
        while t.count < 17 { t["x\(n)"] = .int(1); n += 1 }   // 16 scalar keys + lock
        var e = Self.entry
        e["totp"] = .object(t)
        XCTAssertNoThrow(try Normalise.normalForm(ns: .entry, record: .object(e)))
        t["x\(n)"] = .int(1)
        e["totp"] = .object(t)
        XCTAssertThrowsError(try Normalise.normalForm(ns: .entry, record: .object(e)))
    }

    func test_map_all_reaches_entries_app_logins_and_nested_snapshots() throws {
        let plain: JSONValue = .object(["secret": .string("JBSWY3DPEHPK3PXP")])
        let value: JSONValue = .object([
            "ns": .string("entry"), "record": .object(["kind": .string("web"), "totp": plain]),
            "app": .object(["kind": .string("app_login"), "payload": .object(["totp": plain])]),
            "rows": .array([.object(["totp": plain]), .object(["totp": .object(["algorithm": .string("SHA1")])])]),
        ])
        XCTAssertEqual(TOTPLock.allTOTP(in: value).count, 3)
        let mapped = try TOTPLock.mapAll(value) { t in var o = t; o["seen"] = .bool(true); return o }
        XCTAssertEqual(TOTPLock.allTOTP(in: mapped).filter { $0["seen"] == .bool(true) }.count, 3)
    }

    func test_change_password_keeps_sealed_strings() throws {
        let v = try Self.vector()
        let newLock = try TOTPLock.makeLock(tk: v.tk, keyID: Self.keyID, password: "another 2fa password", random: CountingRandom())
        let relocked = TOTPLock.relocking(v.totp, from: Self.keyID, to: newLock)
        XCTAssertEqual(relocked["sealed"], v.totp["sealed"])
        XCTAssertEqual(relocked["lock"], newLock.json)
        XCTAssertEqual(TOTPLock.relocking(v.totp, from: "ffffffffffffffff", to: newLock), v.totp)
    }

    func test_same_secret_compares_plain_only_when_unlocked() throws {
        let v = try Self.vector()
        let plain: [String: JSONValue] = ["secret": .string("jbswy3dpehpk3pxp")]
        XCTAssertTrue(TOTPLock.sameSecret(v.totp, v.totp, keys: nil))          // identical sealed strings
        XCTAssertFalse(TOTPLock.sameSecret(v.totp, plain, keys: nil))          // locked: different
        XCTAssertTrue(TOTPLock.sameSecret(v.totp, plain, keys: keys(v.tk)))     // unlocked: by value
    }

    func test_local_data_trash_and_history_are_mapped() throws {
        var data = LocalData.empty
        let record: JSONValue = .object(["id": .string("a"), "kind": .string("web"),
                                         "totp": .object(["secret": .string("JBSWY3DPEHPK3PXP")])])
        data.trash = [try LocalData.TrashRow(record: record, deletedAt: 5)]
        data.itemHistory = [try ItemHistory.Row(snapshotID: "s", itemID: "a", ns: "entry", createdAt: 4, changeType: .update,
                                                record: record)]
        XCTAssertEqual(data.allTOTP.count, 2)
        let mapped = try data.mappingTOTP { t in var o = t; o["secret"] = nil; o["sealed"] = .string("x"); return o }
        XCTAssertEqual(mapped.allTOTP.filter { $0["sealed"] == .string("x") }.count, 2)
        XCTAssertEqual(mapped.trash.first?.deletedAt, 5)
        XCTAssertEqual(mapped.itemHistory.first?.snapshotID, "s")
    }

    func test_item_history_makes_no_version_for_a_lock_switch() throws {
        let v = try Self.vector()
        let base: [String: JSONValue] = ["id": .string("a"), "kind": .string("web"), "label": .string("L"),
                                         "totp": .object(["secret": .string("JBSWY3DPEHPK3PXP"), "algorithm": .string("SHA1"),
                                                          "digits": .int(6), "period": .int(30)])]
        var sealed = base
        sealed["totp"] = .object(v.totp)
        XCTAssertTrue(TOTPLock.onlyLockSwitch(base, sealed))
        var renamed = sealed
        renamed["label"] = .string("M")
        XCTAssertFalse(TOTPLock.onlyLockSwitch(base, renamed))
        let before = StoreSnapshot(records: ["a": Wrapper.make(ns: .entry, record: .object(base))], revision: 1)
        let rows = ItemHistory.rows(before: before, records: ["a": Wrapper.make(ns: .entry, record: .object(sealed))],
                                    meta: [:], changeType: .update, now: 9)
        XCTAssertTrue(rows.isEmpty)
    }

    // MARK: normaliser (contract section 6)

    static let entry: [String: JSONValue] = [
        "created_at": .int(1_789_999_900), "favorite": .bool(false), "id": .string("88888888-aaaa-4000-8000-000000000008"),
        "kind": .string("web"), "label": .string("Norm login"), "password": .string("pw"),
        "policy": .object(["fill": .string("click"), "require_master_password": .bool(false), "save_prompts": .bool(true)]),
        "scope": .object(["origin": .string("https://example.com")]), "tags": .array([]), "updated_at": .int(1_789_999_950),
        "username": .string("u"),
    ]

    func test_normaliser_accepts_a_sealed_totp_on_logins_and_app_logins() throws {
        let v = try Self.vector()
        var e = Self.entry
        e["totp"] = .object(v.totp)
        guard case .object(let out) = try Normalise.normalForm(ns: .entry, record: .object(e)) else { return XCTFail("entry") }
        XCTAssertEqual(out["totp"], .object(v.totp))

        var app = AppLoginTests.minimal
        app["payload"] = .object(["totp": .object(v.totp)])
        guard case .object(let a) = try Normalise.normalForm(ns: .item, record: .object(app)),
              case .object(let p)? = a["payload"] else { return XCTFail("app login") }
        XCTAssertEqual(p["totp"], .object(v.totp))
    }

    func test_normaliser_rejects_secret_and_sealed_together_and_a_bad_lock() throws {
        let v = try Self.vector()
        var both = v.totp
        both["secret"] = .string("JBSWY3DPEHPK3PXP")
        var e = Self.entry
        e["totp"] = .object(both)
        XCTAssertThrowsError(try Normalise.normalForm(ns: .entry, record: .object(e)))

        var badLock = v.totp
        if case .object(var l)? = badLock["lock"] { l["t"] = .int(99); badLock["lock"] = .object(l) }
        e["totp"] = .object(badLock)
        XCTAssertThrowsError(try Normalise.normalForm(ns: .entry, record: .object(e)))

        var nested = v.totp
        if case .object(var l)? = nested["lock"] { l["extra"] = .object([:]); nested["lock"] = .object(l) }
        e["totp"] = .object(nested)
        XCTAssertThrowsError(try Normalise.normalForm(ns: .entry, record: .object(e)))

        var notText = v.totp
        notText["sealed"] = .int(1)
        e["totp"] = .object(notText)
        XCTAssertThrowsError(try Normalise.normalForm(ns: .entry, record: .object(e)))

        // Python `check_totp_dict`: a sealed secret needs its lock, a lock needs a sealed secret, same key_id.
        var noLock = v.totp
        noLock["lock"] = nil
        e["totp"] = .object(noLock)
        XCTAssertThrowsError(try Normalise.normalForm(ns: .entry, record: .object(e)))
        var lockOnly = v.totp
        lockOnly["sealed"] = nil
        e["totp"] = .object(lockOnly)
        XCTAssertThrowsError(try Normalise.normalForm(ns: .entry, record: .object(e)))
        var otherKey = v.totp
        if case .object(var l)? = otherKey["lock"] { l["key_id"] = .string("ffffffffffffffff"); otherKey["lock"] = .object(l) }
        e["totp"] = .object(otherKey)
        XCTAssertThrowsError(try Normalise.normalForm(ns: .entry, record: .object(e)))
        var garbled = v.totp
        garbled["sealed"] = .string("v1.\(Self.keyID).not base64")
        e["totp"] = .object(garbled)
        XCTAssertThrowsError(try Normalise.normalForm(ns: .entry, record: .object(e)))
    }

    // MARK: readers

    func test_watch_skips_sealed_codes_while_locked_but_keeps_the_pin() throws {
        let v = try Self.vector()
        let record: [String: JSONValue] = ["id": .string("a"), "kind": .string("web"), "title": .string("Sealed"),
                                           "totp": .object(v.totp)]
        let snap = StoreSnapshot(records: ["a": Wrapper.make(ns: .entry, record: .object(record))], revision: 1)
        XCTAssertTrue(WatchPins.codes(pins: ["a"], snapshot: snap).isEmpty)
        XCTAssertEqual(WatchPins.pinsWithTOTP(pins: ["a"], snapshot: snap), ["a"])
        let unlocked = WatchPins.codes(pins: ["a"], snapshot: snap, totpKeys: keys(v.tk))
        XCTAssertEqual(unlocked.first?.secret, v.secret)
    }

    func test_cxf_export_leaves_a_locked_secret_out_and_says_so() throws {
        let v = try Self.vector()
        var e = Self.entry
        e["totp"] = .object(v.totp)
        let snap = StoreSnapshot(records: ["e": Wrapper.make(ns: .entry, record: .object(e))], revision: 1)
        let locked = try CXFExport.plan(snapshot: snap, ids: ["e"])
        XCTAssertEqual(locked.diagnostics, [CXFExport.Diagnostic(kind: .totpLocked, title: "Norm login")])
        let unlocked = try CXFExport.plan(snapshot: snap, ids: ["e"], totpKeys: keys(v.tk))
        XCTAssertTrue(unlocked.diagnostics.isEmpty)
    }

    // MARK: rewrites and shared collections (contract section 2)

    static let entryID = "88888888-aaaa-4000-8000-000000000008"
    static let collectionID = "11111111-2222-4333-8444-555555555555"
    static let plainTOTP: [String: JSONValue] = ["secret": .string("JBSWY3DPEHPK3PXP"), "algorithm": .string("SHA1"),
                                                 "digits": .int(6), "period": .int(30)]

    /// A store with the login `entryID` (`totp` as given), in collection `collectionID` when `member`, that
    /// collection shared through a `csl:` link when `shared`.
    func sharedSnapshot(totp: [String: JSONValue], member: Bool, shared: Bool) throws -> StoreSnapshot {
        var e = Self.entry
        e["totp"] = .object(totp)
        var records: [String: JSONValue] = [Self.entryID: Wrapper.make(ns: .entry, record: try Normalise.normalForm(ns: .entry, record: .object(e)))]
        if member, let m = try CollectionCatalog.membershipWrapper(itemID: Self.entryID, ids: [Self.collectionID]) {
            records[CollectionStates.membershipPrefix + Self.entryID] = m
        }
        if shared {
            records[CollectionStates.linkPrefix + Self.collectionID] =
                .object(["record": .object(["collection_id": .string(Self.collectionID)])])
        }
        return StoreSnapshot(records: records, revision: 1)
    }

    func test_bumped_updated_at_wins_over_the_old_stamp() {
        XCTAssertEqual(TOTPLock.bumpedUpdatedAt(["updated_at": .int(100)], now: 50), 101)
        XCTAssertEqual(TOTPLock.bumpedUpdatedAt(["updated_at": .int(100)], now: 500), 500)
        XCTAssertEqual(TOTPLock.bumpedUpdatedAt([:], now: 7), 7)
    }

    func test_rewritten_wrapper_restamps_the_record_and_the_wrapper() throws {
        let v = try Self.vector()
        let snap = try sharedSnapshot(totp: Self.plainTOTP, member: false, shared: false)
        let wrapper = try XCTUnwrap(snap.records[Self.entryID])
        let lock = try XCTUnwrap(TOTPLockRecord(v.totp["lock"]))
        let next = try XCTUnwrap(try TOTPLock.rewrittenWrapper(wrapper, now: 1_000) {
            try TOTPLock.sealing($0, keys: self.keys(v.tk), lock: lock)
        })
        guard case .object(let w) = next, case .object(let r)? = w["record"] else { return XCTFail("wrapper") }
        XCTAssertEqual(r["updated_at"], .int(1_789_999_951))   // max(now, old + 1)
        XCTAssertEqual(w["updated_at"], .int(1_789_999_951))
        XCTAssertTrue(TOTPLock.isSealed(r["totp"]))
        // Nothing to change: nil, so the store is not rewritten.
        XCTAssertNil(try TOTPLock.rewrittenWrapper(next, now: 2_000) { try TOTPLock.sealing($0, keys: self.keys(v.tk), lock: lock) })
    }

    func test_items_in_shared_collections_are_counted_apart() throws {
        let plain = Self.plainTOTP
        let shared = try sharedSnapshot(totp: plain, member: true, shared: true)
        XCTAssertEqual(TOTPLock.sharedCollectionIDs(in: shared), [Self.collectionID])
        XCTAssertEqual(TOTPLock.sharedItemIDs(in: shared), [Self.entryID])
        XCTAssertTrue(try TOTPLock.sharedItemIDs(in: sharedSnapshot(totp: plain, member: true, shared: false)).isEmpty)
        XCTAssertTrue(try TOTPLock.sharedItemIDs(in: sharedSnapshot(totp: plain, member: false, shared: true)).isEmpty)
        let status = TOTPLock.status(live: [], pref: nil, sharedPlain: 1)
        XCTAssertEqual(status.sharedPlain, 1)
        XCTAssertFalse(status.mixed)
    }

    func test_a_sealed_item_moved_into_a_shared_collection_is_unsealed_or_refused() throws {
        let v = try Self.vector()
        let snap = try sharedSnapshot(totp: v.totp, member: true, shared: true)
        let change = StoreChange(baseRevision: snap.revision, records: snap.records, meta: snap.meta, sync: snap.sync)
        XCTAssertThrowsError(try TOTPLock.unsealedForSharing(change, base: snap, itemIDs: [Self.entryID], keys: nil, now: 5)) {
            XCTAssertEqual($0 as? TOTPLockError, .locked)
        }
        let open = try TOTPLock.unsealedForSharing(change, base: snap, itemIDs: [Self.entryID], keys: keys(v.tk), now: 5)
        guard case .object(let w)? = open.records[Self.entryID], case .object(let r)? = w["record"],
              case .object(let t)? = r["totp"] else { return XCTFail("record") }
        XCTAssertEqual(t["secret"], .string(TOTPLock.normalizedSecret(v.secret)))
        XCTAssertNil(t["sealed"])
        XCTAssertEqual(r["updated_at"], .int(1_789_999_951))
        // Not shared: nothing to do, also while locked.
        let personal = try sharedSnapshot(totp: v.totp, member: true, shared: false)
        let same = StoreChange(baseRevision: 1, records: personal.records, meta: [:], sync: nil)
        XCTAssertEqual(try TOTPLock.unsealedForSharing(same, base: personal, itemIDs: [Self.entryID], keys: nil, now: 5), same)
    }

    func test_phone_backup_never_moves_a_sealed_secret_into_a_field() throws {
        let v = try Self.vector()
        var e = Self.entry
        e["totp"] = .object(v.totp)
        XCTAssertNil(PhoneBackup.movingTOTPToField(e))
    }
    // MARK: recovery code (contract section 7)

    struct RecoveryVector {
        let code: String
        let typed: String
        let normalized: String
        let rkek: [UInt8]
        let nonce: [UInt8]
        let lock: JSONValue
        let malformed: [String]
        let wrongCode: String
        let tab: String
    }

    static func recoveryVector() throws -> RecoveryVector {
        let data = try Data(contentsOf: Vectors.shared("totp_lock/vectors.json"))
        guard case .object(let root) = try CanonicalJSON.parse(Array(data)),
              case .object(let o)? = root["recovery"], let lock = o["lock"],
              case .array(let bad)? = o["malformed_codes"] else { throw CocoaError(.fileReadCorruptFile) }
        func s(_ k: String) throws -> String {
            guard case .string(let v)? = o[k] else { throw CocoaError(.fileReadCorruptFile) }
            return v
        }
        return RecoveryVector(code: try s("recovery_code"), typed: try s("recovery_code_typed"),
                              normalized: try s("normalized"), rkek: Vectors.hex(try s("rkek_hex")),
                              nonce: Vectors.hex(try s("rwrap_nonce_hex")), lock: lock,
                              malformed: bad.compactMap { $0.string }, wrongCode: try s("wrong_code"),
                              tab: try s("recovery_code_tab"))
    }

    func test_recovery_code_normalizes_and_refuses_malformed_codes() throws {
        let r = try Self.recoveryVector()
        XCTAssertEqual(TOTPRecoveryCode.normalize(r.code), r.normalized)
        XCTAssertEqual(TOTPRecoveryCode.normalize(r.typed), r.normalized)
        XCTAssertEqual(TOTPRecoveryCode.format(r.normalized), r.code)
        // L1 (round 4): ASCII-only normalization. A tab, a no-break space, spaces and "-" go, ASCII a-z is upper-cased;
        // "ß", "ſ" and an em space (U+2003) stay and make the code malformed.
        XCTAssertEqual(TOTPRecoveryCode.normalize(r.tab), r.normalized)
        XCTAssertEqual(r.malformed.count, 7)
        XCTAssertTrue(r.malformed.contains("ABCDE-FGHJK-LMNPQ-RSTUV-WXYZ\u{DF}"))
        XCTAssertTrue(r.malformed.contains("ABCDE-FGHJK-LMNPQ-RSTUV-WXY\u{17F}2"))
        XCTAssertTrue(r.malformed.contains("ABCDE\u{2003}FGHJK-LMNPQ-RSTUV-WXYZ2"))
        for bad in r.malformed { XCTAssertNil(TOTPRecoveryCode.normalize(bad), bad) }
        XCTAssertNil(TOTPRecoveryCode.normalize("abcde\u{3000}fghjk-lmnpq-rstuv-wxyz2"))
        XCTAssertNil(TOTPRecoveryCode.normalize("abcde\nfghjk-lmnpq-rstuv-wxyz2"))
        XCTAssertNil(TOTPRecoveryCode.normalize(String(repeating: "A", count: 400)))
        let lock = try XCTUnwrap(TOTPLockRecord(r.lock))
        for bad in r.malformed {
            XCTAssertThrowsError(try TOTPLock.unwrapRecovery(lock, code: bad)) { XCTAssertEqual($0 as? TOTPLockError, .recoveryFormat) }
        }
    }

    func test_recovery_code_generate_is_25_alphabet_characters_in_five_groups() {
        let code = TOTPRecoveryCode.generate(random: CountingRandom())
        let groups = code.split(separator: "-", omittingEmptySubsequences: false)
        XCTAssertEqual(groups.count, 5)
        XCTAssertTrue(groups.allSatisfy { $0.count == 5 })
        XCTAssertEqual(TOTPRecoveryCode.normalize(code)?.count, 25)
        XCTAssertNotEqual(TOTPRecoveryCode.generate(), TOTPRecoveryCode.generate())
    }

    func test_recovery_vector_rkek_wrap_and_both_ways_open() throws {
        let v = try Self.vector()
        let r = try Self.recoveryVector()
        let lock = try XCTUnwrap(TOTPLockRecord(r.lock))
        XCTAssertTrue(lock.hasRecovery)
        XCTAssertEqual(lock.json, r.lock)   // the pair is written back as read
        let rkek = try TOTPLock.deriveRKEK(normalizedCode: r.normalized, rsalt: try XCTUnwrap(lock.rsalt), lock: lock)
        XCTAssertEqual(Vectors.hexString(rkek), Vectors.hexString(r.rkek))
        // The password and the recovery code (typed loosely) both open the same TK.
        XCTAssertEqual(try TOTPLock.open(lock, password: v.password).currentKey(), v.tk)
        XCTAssertEqual(try TOTPLock.unwrapRecovery(lock, code: r.typed), v.tk)
        // Wrapping again with the vector's rsalt and nonce gives the stored pair exactly.
        let plain = TOTPLockRecord(keyID: lock.keyID, salt: lock.salt, iterations: 3, memoryKiB: 65536, parallelism: 4,
                                   wrapped: lock.wrapped)
        XCTAssertFalse(plain.hasRecovery)
        let again = try TOTPLock.addingRecovery(to: plain, tk: v.tk, code: r.code, rsalt: try XCTUnwrap(lock.rsalt), nonce: r.nonce)
        XCTAssertEqual(again, lock)
        // A wrong code is a wrong password (a counted try); a lock without the pair cannot be recovered.
        XCTAssertThrowsError(try TOTPLock.unwrapRecovery(lock, code: r.wrongCode)) { XCTAssertEqual($0 as? TOTPLockError, .wrongPassword) }
        XCTAssertThrowsError(try TOTPLock.unwrapRecovery(plain, code: r.code)) { XCTAssertEqual($0 as? TOTPLockError, .noRecovery) }
    }

    func test_recovery_pair_is_both_or_neither_and_strict() throws {
        let r = try Self.recoveryVector()
        guard case .object(let o) = r.lock, case .string(let rwrappedText)? = o["rwrapped"] else { return XCTFail("lock") }
        var onlySalt = o; onlySalt["rwrapped"] = nil
        var onlyWrapped = o; onlyWrapped["rsalt"] = nil
        var short = o; short["rwrapped"] = .string(Base64.encode(Array(try Base64.decodeStrict(rwrappedText).dropLast())))
        var shortSalt = o; shortSalt["rsalt"] = .string(Base64.encode([UInt8](repeating: 1, count: 15)))
        var extra = o; extra["rnote"] = .string("x")
        for bad in [onlySalt, onlyWrapped, short, shortSalt, extra] { XCTAssertNil(TOTPLockRecord(.object(bad))) }
        var neither = o; neither["rsalt"] = nil; neither["rwrapped"] = nil
        XCTAssertNotNil(TOTPLockRecord(.object(neither)))
        // A sealed dict whose lock has only one half is refused too.
        let v = try Self.vector()
        var t = v.totp
        t["lock"] = .object(onlySalt)
        XCTAssertThrowsError(try TOTPLock.checkDict(t))
    }

    func test_new_locks_carry_the_pair_and_change_password_keeps_it() throws {
        let made = try TOTPLock.create(password: "a long 2fa password", random: CountingRandom())
        XCTAssertTrue(made.lock.hasRecovery)
        XCTAssertNotNil(TOTPRecoveryCode.normalize(made.recoveryCode))
        XCTAssertEqual(try TOTPLock.unwrapRecovery(made.lock, code: made.recoveryCode), try made.keys.currentKey())
        let tk = try made.keys.currentKey()
        let changed = try TOTPLock.makeLock(tk: tk, keyID: made.lock.keyID, password: "another 2fa password",
                                            random: SystemRandomSource(), keeping: made.lock)
        XCTAssertEqual(changed.rsalt, made.lock.rsalt)
        XCTAssertEqual(changed.rwrapped, made.lock.rwrapped)
        XCTAssertNotEqual(changed.wrapped, made.lock.wrapped)
        XCTAssertEqual(try TOTPLock.unwrapRecovery(changed, code: made.recoveryCode), tk)
    }

    func test_recover_makes_a_new_password_lock_that_keeps_the_pair() throws {
        let v = try Self.vector()
        let r = try Self.recoveryVector()
        let lock = try XCTUnwrap(TOTPLockRecord(r.lock))
        XCTAssertThrowsError(try TOTPLock.recover(lock, code: r.code, newPassword: "short")) {
            XCTAssertEqual($0 as? TOTPLockError, .passwordTooShort)
        }
        let recovered = try TOTPLock.recover(lock, code: r.typed, newPassword: "a brand new 2fa password")
        XCTAssertEqual(recovered.lock.keyID, lock.keyID)
        XCTAssertEqual(recovered.lock.rsalt, lock.rsalt)
        XCTAssertEqual(recovered.lock.rwrapped, lock.rwrapped)
        XCTAssertEqual(try recovered.keys.currentKey(), v.tk)
        XCTAssertEqual(try TOTPLock.open(recovered.lock, password: "a brand new 2fa password").currentKey(), v.tk)
        XCTAssertThrowsError(try TOTPLock.open(recovered.lock, password: v.password)) {
            XCTAssertEqual($0 as? TOTPLockError, .wrongPassword)
        }
        // A new recovery code replaces the pair; the old code stops working on the new lock.
        let renewed = try TOTPLock.newRecovery(for: recovered.lock, tk: v.tk)
        XCTAssertNotEqual(renewed.lock.rsalt, lock.rsalt)
        XCTAssertEqual(try TOTPLock.unwrapRecovery(renewed.lock, code: renewed.code), v.tk)
        XCTAssertThrowsError(try TOTPLock.unwrapRecovery(renewed.lock, code: r.code)) {
            XCTAssertEqual($0 as? TOTPLockError, .wrongPassword)
        }
    }

    // MARK: key ring (contract section 8: keys per key_id)

    func test_ring_reads_every_unlocked_key_and_skips_wiped_ones() throws {
        let a = keys([UInt8](repeating: 1, count: 32), keyID: "aaaaaaaaaaaaaaaa")
        let b = keys([UInt8](repeating: 2, count: 32), keyID: "bbbbbbbbbbbbbbbb")
        XCTAssertNil(TOTPLockKeys.ring([]))
        XCTAssertTrue(TOTPLockKeys.ring([a]) === a)
        let ring = try XCTUnwrap(TOTPLockKeys.ring([a, b]))
        XCTAssertTrue(ring.canOpen("aaaaaaaaaaaaaaaa")); XCTAssertTrue(ring.canOpen("bbbbbbbbbbbbbbbb"))
        XCTAssertFalse(ring.canOpen("cccccccccccccccc"))
        XCTAssertEqual(try ring.key(for: "bbbbbbbbbbbbbbbb"), [UInt8](repeating: 2, count: 32))
        XCTAssertFalse(ring.shouldTry(Self.fakeLock("cccccccccccccccc")))
        b.wipe()
        XCTAssertFalse(ring.canOpen("bbbbbbbbbbbbbbbb"))
        XCTAssertTrue(ring.canOpen("aaaaaaaaaaaaaaaa"))
        XCTAssertFalse(ring.isWiped)
        a.wipe()
        XCTAssertTrue(ring.isWiped)
    }

    // MARK: shared collections (contract section 8)

    static let otherCollectionID = "22222222-2222-4333-8444-555555555555"
    static let personalKeyID = "aaaaaaaaaaaaaaaa", shareKeyID = "bbbbbbbbbbbbbbbb"
    static let typedA = "88888888-aaaa-4000-8000-0000000000b1", typedB = "88888888-aaaa-4000-8000-0000000000b2"

    static func fakeLock(_ keyID: String) -> TOTPLockRecord {
        TOTPLockRecord(keyID: keyID, salt: [UInt8](repeating: 1, count: 16), iterations: 1, memoryKiB: 8192, parallelism: 1,
                       wrapped: [UInt8](repeating: 9, count: 60))
    }

    func sealed(_ keyID: String) throws -> [String: JSONValue] {
        try TOTPLock.sealing(Self.plainTOTP, keys: keys([UInt8](repeating: 3, count: 32), keyID: keyID), lock: Self.fakeLock(keyID))
    }

    /// A typed item (app login) `id` with `totp`, in `collections`.
    func addTyped(_ records: inout [String: JSONValue], id: String, totp: [String: JSONValue], collections: [String]) throws {
        var app = AppLoginTests.minimal
        app["id"] = .string(id)
        app["payload"] = .object(["totp": .object(totp)])
        records[id] = Wrapper.make(ns: .item, record: try Normalise.normalForm(ns: .item, record: .object(app)))
        if let m = try CollectionCatalog.membershipWrapper(itemID: id, ids: collections) {
            records[CollectionStates.membershipPrefix + id] = m
        }
    }

    func share(_ records: inout [String: JSONValue], _ cid: String) {
        records[CollectionStates.linkPrefix + cid] = .object(["record": .object(["collection_id": .string(cid)])])
    }

    func test_web_logins_stay_personal_and_typed_items_follow_the_share() throws {
        // A web login and a typed item, both plain, in one shared collection.
        var records = try sharedSnapshot(totp: Self.plainTOTP, member: true, shared: true).records
        try addTyped(&records, id: Self.typedA, totp: Self.plainTOTP, collections: [Self.collectionID])
        var g = TOTPShareLocks.governance(StoreSnapshot(records: records, revision: 1), personalPref: nil, sharePrefs: [:])
        XCTAssertEqual(g.sharedRecords, [Self.typedA])
        XCTAssertEqual(g.personal.plainCount, 1)          // the web login
        XCTAssertEqual(g.sharedPlain, 1)                  // the typed item
        XCTAssertEqual(g.personal.sharedPlain, 1)
        XCTAssertEqual(g.governor(ofItem: Self.entryID), .personal)
        XCTAssertEqual(g.governor(ofItem: Self.typedA), .sharedPlain)
        XCTAssertNil(g.lock(of: Self.collectionID))
        // M2 (round 4): with a plain 2FA secret in the collection and nothing sealed, the owner's pref does not turn
        // the share lock on (it was turned off elsewhere): no lock, and the pref is stale (dropped).
        let prefs = [Self.collectionID: Self.fakeLock(Self.shareKeyID)]
        g = TOTPShareLocks.governance(StoreSnapshot(records: records, revision: 1), personalPref: nil, sharePrefs: prefs)
        XCTAssertNil(g.lock(of: Self.collectionID))
        XCTAssertEqual(g.shares[Self.collectionID]?.prefIsStale, true)
        XCTAssertEqual(g.governor(ofItem: Self.typedA), .sharedPlain)
        // With no 2FA secret in the collection yet (the owner turned it on before adding codes), the pref says on.
        let empty = try sharedSnapshot(totp: Self.plainTOTP, member: true, shared: true).records
        g = TOTPShareLocks.governance(StoreSnapshot(records: empty, revision: 1), personalPref: nil, sharePrefs: prefs)
        XCTAssertEqual(g.lock(of: Self.collectionID)?.keyID, Self.shareKeyID)
        XCTAssertEqual(g.shares[Self.collectionID]?.prefIsStale, false)
        XCTAssertEqual(g.sharedPlain, 0)
        XCTAssertTrue(g.wouldGovern(Self.collectionID, ns: "item", kind: "app_login", collections: [Self.collectionID]))
        XCTAssertFalse(g.wouldGovern(Self.collectionID, ns: "entry", kind: "web", collections: [Self.collectionID]))
        // L11: an item with no kind is never governed by a share.
        XCTAssertEqual(g.governor(ns: "item", kind: nil, collections: [Self.collectionID]), .personal)
    }

    func test_members_learn_the_share_lock_from_sealed_items() throws {
        var records: [String: JSONValue] = [:]
        share(&records, Self.collectionID)
        try addTyped(&records, id: Self.typedA, totp: try sealed(Self.shareKeyID), collections: [Self.collectionID])
        try addTyped(&records, id: Self.typedB, totp: Self.plainTOTP, collections: [Self.collectionID])
        let g = TOTPShareLocks.governance(StoreSnapshot(records: records, revision: 1), personalPref: nil, sharePrefs: [:])
        XCTAssertEqual(g.lock(of: Self.collectionID), Self.fakeLock(Self.shareKeyID))
        XCTAssertEqual(g.shares[Self.collectionID]?.sealedCount, 1)
        XCTAssertEqual(g.shares[Self.collectionID]?.plainCount, 1)
        XCTAssertEqual(g.sharedLocked, 1)
        XCTAssertEqual(g.sharedPlain, 0)
        XCTAssertEqual(g.collection(forKeyID: Self.shareKeyID), Self.collectionID)
        XCTAssertFalse(g.personal.enabled)
        // A stale owner pref (another key_id) gives way to the data's lock.
        let stale = TOTPShareLocks.governance(StoreSnapshot(records: records, revision: 1), personalPref: nil,
                                              sharePrefs: [Self.collectionID: Self.fakeLock("cccccccccccccccc")])
        XCTAssertEqual(stale.lock(of: Self.collectionID)?.keyID, Self.shareKeyID)
        XCTAssertEqual(stale.shares[Self.collectionID]?.prefIsStale, true)
    }

    func test_the_lowest_locked_collection_governs() throws {
        var records: [String: JSONValue] = [:]
        share(&records, Self.collectionID); share(&records, Self.otherCollectionID)
        // A in both collections (plain), B only in the higher one (sealed under its share key).
        try addTyped(&records, id: Self.typedA, totp: Self.plainTOTP, collections: [Self.collectionID, Self.otherCollectionID])
        try addTyped(&records, id: Self.typedB, totp: try sealed(Self.shareKeyID), collections: [Self.otherCollectionID])
        let g = TOTPShareLocks.governance(StoreSnapshot(records: records, revision: 1), personalPref: nil, sharePrefs: [:])
        XCTAssertNil(g.lock(of: Self.collectionID))
        XCTAssertEqual(g.governor(ofItem: Self.typedA), .share(Self.otherCollectionID))
        XCTAssertEqual(g.governor(ofItem: Self.typedB), .share(Self.otherCollectionID))
        // Turning the lower collection's lock on would take A over.
        XCTAssertTrue(g.wouldGovern(Self.collectionID, ns: "item", kind: "app_login",
                                    collections: [Self.collectionID, Self.otherCollectionID]))
        XCTAssertEqual(g.governor(ns: "item", kind: "app_login", collections: [Self.collectionID]), .sharedPlain)
        XCTAssertEqual(g.governor(ns: "entry", kind: "web", collections: [Self.otherCollectionID]), .personal)
        // Local copies decide by their own kind and collection_ids.
        XCTAssertEqual(g.governor(ofCopy: ["kind": .string("app_login"), "collection_ids": .array([.string(Self.otherCollectionID)])]),
                       .share(Self.otherCollectionID))
        XCTAssertEqual(g.governor(ofCopy: ["kind": .string("web"), "collection_ids": .array([.string(Self.otherCollectionID)])]),
                       .personal)
    }

    func test_personal_and_share_scopes_never_touch_each_others_copies() throws {
        var records: [String: JSONValue] = [:]
        share(&records, Self.collectionID)
        try addTyped(&records, id: Self.typedA, totp: try sealed(Self.shareKeyID), collections: [Self.collectionID])
        let g = TOTPShareLocks.governance(StoreSnapshot(records: records, revision: 1), personalPref: nil, sharePrefs: [:])
        let ids: JSONValue = .array([.string(Self.collectionID)])
        let typedCopy: JSONValue = .object(["kind": .string("app_login"), "collection_ids": ids,
                                            "payload": .object(["totp": .object(Self.plainTOTP)])])
        let webCopy: JSONValue = .object(["kind": .string("web"), "collection_ids": ids, "totp": .object(Self.plainTOTP)])
        let payload: JSONValue = .object(["items": .array([typedCopy, webCopy])])
        let removeAll: ([String: JSONValue]) throws -> [String: JSONValue]? = { _ in nil }
        let personal = try TOTPLock.mapAll(payload, scope: g.personalScope(), removeAll)
        let webStripped: JSONValue = .object(["kind": .string("web"), "collection_ids": ids])
        XCTAssertEqual(personal, .object(["items": .array([typedCopy, webStripped])]))
        let shared = try TOTPLock.mapAll(payload, scope: g.shareScope(Self.collectionID), removeAll)
        let typedStripped: JSONValue = .object(["kind": .string("app_login"), "collection_ids": ids, "payload": .object([:])])
        XCTAssertEqual(shared, .object(["items": .array([typedStripped, webCopy])]))
    }

    func test_a_personal_sealed_record_in_a_shared_collection_does_not_make_a_share_lock() throws {
        var records = try sharedSnapshot(totp: try sealed(Self.personalKeyID), member: false, shared: false).records
        share(&records, Self.collectionID)
        try addTyped(&records, id: Self.typedA, totp: try sealed(Self.personalKeyID), collections: [Self.collectionID])
        let g = TOTPShareLocks.governance(StoreSnapshot(records: records, revision: 1), personalPref: nil, sharePrefs: [:])
        XCTAssertEqual(g.personal.lock?.keyID, Self.personalKeyID)
        XCTAssertEqual(g.personal.sealedCount, 1)
        XCTAssertNil(g.lock(of: Self.collectionID))
        XCTAssertEqual(g.governor(ofItem: Self.typedA), .sharedPlain)
    }

    func test_resealing_moves_a_secret_between_locks() throws {
        let personal = keys([UInt8](repeating: 3, count: 32), keyID: Self.personalKeyID)
        let shareKeys = keys([UInt8](repeating: 3, count: 32), keyID: Self.shareKeyID)
        let ring = try XCTUnwrap(TOTPLockKeys.ring([personal, shareKeys]))
        let start = try sealed(Self.personalKeyID)
        XCTAssertThrowsError(try TOTPLock.resealing(start, to: Self.fakeLock(Self.shareKeyID), keys: personal)) {
            XCTAssertEqual($0 as? TOTPLockError, .locked)
        }
        let moved = try TOTPLock.resealing(start, to: Self.fakeLock(Self.shareKeyID), keys: ring)
        XCTAssertEqual(TOTPLock.lockOf(moved)?.keyID, Self.shareKeyID)
        XCTAssertEqual(try TOTPLock.secretOf(moved, keys: ring), "JBSWY3DPEHPK3PXP")
        let plain = try TOTPLock.resealing(moved, to: nil, keys: ring)
        XCTAssertFalse(TOTPLock.isSealed(plain))
        XCTAssertEqual(try TOTPLock.resealing(moved, to: Self.fakeLock(Self.shareKeyID), keys: nil), moved)
        XCTAssertEqual(try TOTPLock.resealing(Self.plainTOTP, to: nil, keys: nil), Self.plainTOTP)
    }

    // MARK: contract 8: stop sharing and turning a share lock off

    static let thirdKeyID = "cccccccccccccccc"

    func firstTOTP(_ records: [String: JSONValue], _ id: String) -> [String: JSONValue]? {
        records[id].flatMap { TOTPLock.allTOTP(in: $0).first }
    }

    func test_stop_sharing_restores_share_sealed_items_plain_or_under_the_personal_lock() throws {
        // Personal lock off: the share-sealed item becomes plain in the same save; a locked share key refuses.
        var records: [String: JSONValue] = [:]
        share(&records, Self.collectionID)
        try addTyped(&records, id: Self.typedA, totp: try sealed(Self.shareKeyID), collections: [Self.collectionID])
        let before = StoreSnapshot(records: records, revision: 1)
        var after = before
        after.records[CollectionStates.linkPrefix + Self.collectionID] = nil
        let prefs = [Self.collectionID: Self.fakeLock(Self.shareKeyID)]
        let shareKeys = keys([UInt8](repeating: 3, count: 32), keyID: Self.shareKeyID)
        XCTAssertThrowsError(try TOTPLock.restoringAfterStop(before: before, after: after, collectionID: Self.collectionID,
                                                             personalPref: nil, sharePrefs: prefs, keys: nil, now: 2_000)) {
            XCTAssertEqual($0 as? TOTPLockError, .locked)
        }
        let plain = try TOTPLock.restoringAfterStop(before: before, after: after, collectionID: Self.collectionID,
                                                    personalPref: nil, sharePrefs: prefs, keys: shareKeys, now: 2_000)
        XCTAssertNil(plain[CollectionStates.linkPrefix + Self.collectionID])
        let t = try XCTUnwrap(firstTOTP(plain, Self.typedA))
        XCTAssertFalse(TOTPLock.isSealed(t))
        XCTAssertEqual(t["secret"], .string("JBSWY3DPEHPK3PXP"))

        // Personal lock on (a sealed web login): the item moves under the personal lock, which needs both keys.
        var withPersonal = try sharedSnapshot(totp: try sealed(Self.personalKeyID), member: false, shared: true).records
        try addTyped(&withPersonal, id: Self.typedA, totp: try sealed(Self.shareKeyID), collections: [Self.collectionID])
        let before2 = StoreSnapshot(records: withPersonal, revision: 1)
        var after2 = before2
        after2.records[CollectionStates.linkPrefix + Self.collectionID] = nil
        XCTAssertThrowsError(try TOTPLock.restoringAfterStop(before: before2, after: after2, collectionID: Self.collectionID,
                                                             personalPref: nil, sharePrefs: prefs, keys: shareKeys, now: 2_000)) {
            XCTAssertEqual($0 as? TOTPLockError, .locked)
        }
        let personal = keys([UInt8](repeating: 3, count: 32), keyID: Self.personalKeyID)
        let ring = try XCTUnwrap(TOTPLockKeys.ring([personal, shareKeys]))
        let moved = try TOTPLock.restoringAfterStop(before: before2, after: after2, collectionID: Self.collectionID,
                                                    personalPref: nil, sharePrefs: prefs, keys: ring, now: 2_000)
        let m = try XCTUnwrap(firstTOTP(moved, Self.typedA))
        XCTAssertEqual(TOTPLock.lockOf(m)?.keyID, Self.personalKeyID)
        XCTAssertEqual(try TOTPLock.secretOf(m, keys: ring), "JBSWY3DPEHPK3PXP")
        // The personal login is untouched.
        XCTAssertEqual(moved[Self.entryID], withPersonal[Self.entryID])
    }

    func test_stop_sharing_without_a_share_lock_changes_nothing() throws {
        var records: [String: JSONValue] = [:]
        share(&records, Self.collectionID)
        try addTyped(&records, id: Self.typedA, totp: Self.plainTOTP, collections: [Self.collectionID])
        let before = StoreSnapshot(records: records, revision: 1)
        var after = before
        after.records[CollectionStates.linkPrefix + Self.collectionID] = nil
        XCTAssertEqual(try TOTPLock.restoringAfterStop(before: before, after: after, collectionID: Self.collectionID,
                                                       personalPref: nil, sharePrefs: [:], keys: nil, now: 2_000), after.records)
    }

    // MARK: round 4: the exact current share lock, one shared collection per locked code, share start

    func test_current_share_lock_counts_only_items_in_exactly_that_collection() throws {
        // H3 S1: X is in both collections and sealed under the higher one's key; nothing else. Neither collection
        // adopts that key (X is in two shared collections), so the lower one never seals under a foreign key.
        var records: [String: JSONValue] = [:]
        share(&records, Self.collectionID); share(&records, Self.otherCollectionID)
        try addTyped(&records, id: Self.typedA, totp: try sealed(Self.shareKeyID),
                     collections: [Self.collectionID, Self.otherCollectionID])
        let g = TOTPShareLocks.governance(StoreSnapshot(records: records, revision: 1), personalPref: nil, sharePrefs: [:])
        XCTAssertNil(g.lock(of: Self.collectionID))
        XCTAssertNil(g.lock(of: Self.otherCollectionID))
        XCTAssertEqual(g.governor(ofItem: Self.typedA), .sharedPlain)
        // An item only in the higher collection teaches that collection its lock; the lower one still has none.
        try addTyped(&records, id: Self.typedB, totp: try sealed(Self.shareKeyID), collections: [Self.otherCollectionID])
        let h = TOTPShareLocks.governance(StoreSnapshot(records: records, revision: 1), personalPref: nil, sharePrefs: [:])
        XCTAssertNil(h.lock(of: Self.collectionID))
        XCTAssertEqual(h.lock(of: Self.otherCollectionID)?.keyID, Self.shareKeyID)
        XCTAssertEqual(h.governor(ofItem: Self.typedA), .share(Self.otherCollectionID))
    }

    func test_the_pref_never_chooses_the_key_id() throws {
        let a = Self.fakeLock(Self.shareKeyID), c = Self.fakeLock(Self.thirdKeyID)
        // One dict each: the smaller key_id wins, whatever the pref says.
        let one = try TOTPLock.sealing(Self.plainTOTP, keys: keys([UInt8](repeating: 3, count: 32), keyID: Self.shareKeyID), lock: a)
        let other = try TOTPLock.sealing(Self.plainTOTP, keys: keys([UInt8](repeating: 3, count: 32), keyID: Self.thirdKeyID), lock: c)
        XCTAssertEqual(TOTPShareLocks.currentLock(exclusive: [other, one], pref: c, ignoring: []), a)
        // More dicts win.
        XCTAssertEqual(TOTPShareLocks.currentLock(exclusive: [other, one, other], pref: a, ignoring: []), c)
        // The personal key_id never counts; then nothing sealed is left and a 2FA secret exists: no lock.
        XCTAssertNil(TOTPShareLocks.currentLock(exclusive: [one], pref: c, ignoring: [Self.shareKeyID]))
        // Two lock records of one key_id: the more common, then the pref, then the smaller `wrapped`.
        let a2 = TOTPLockRecord(keyID: Self.shareKeyID, salt: a.salt, iterations: 1, memoryKiB: 8192, parallelism: 1,
                                wrapped: [UInt8](repeating: 8, count: 60))
        let one2 = try TOTPLock.sealing(Self.plainTOTP, keys: keys([UInt8](repeating: 3, count: 32), keyID: Self.shareKeyID), lock: a2)
        XCTAssertEqual(TOTPShareLocks.currentLock(exclusive: [one, one2], pref: a, ignoring: []), a)
        XCTAssertEqual(TOTPShareLocks.currentLock(exclusive: [one, one2], pref: nil, ignoring: []), a2)
        XCTAssertEqual(TOTPShareLocks.currentLock(exclusive: [one, one2, one2], pref: a, ignoring: []), a2)
        // Nothing at all: the pref.
        XCTAssertEqual(TOTPShareLocks.currentLock(exclusive: [], pref: c, ignoring: []), c)
        XCTAssertNil(TOTPShareLocks.currentLock(exclusive: [Self.plainTOTP], pref: c, ignoring: []))
    }

    func test_a_locked_code_stays_in_one_shared_collection() throws {
        // H1: C2 is locked (an item only there is sealed under its key); A (with a 2FA secret) is only in C1.
        var records: [String: JSONValue] = [:]
        share(&records, Self.collectionID); share(&records, Self.otherCollectionID)
        try addTyped(&records, id: Self.typedA, totp: Self.plainTOTP, collections: [Self.collectionID])
        try addTyped(&records, id: Self.typedB, totp: try sealed(Self.shareKeyID), collections: [Self.otherCollectionID])
        let snap = StoreSnapshot(records: records, revision: 1)
        let g = TOTPShareLocks.governance(snap, personalPref: nil, sharePrefs: [:])
        XCTAssertFalse(g.isMultiLocked(Self.typedA, in: records))
        // Adding A to the locked collection, or B to another shared one, is refused.
        XCTAssertTrue(g.isMultiLocked(ns: "item", kind: "app_login", collections: [Self.collectionID, Self.otherCollectionID]))
        // Web logins are never shared, and a second collection that is not shared does not count.
        XCTAssertFalse(g.isMultiLocked(ns: "entry", kind: "web", collections: [Self.collectionID, Self.otherCollectionID]))
        XCTAssertFalse(g.isMultiLocked(ns: "item", kind: "app_login", collections: [Self.otherCollectionID, "not-shared"]))
        // Two shared collections, neither locked: allowed.
        var plain: [String: JSONValue] = [:]
        share(&plain, Self.collectionID); share(&plain, Self.otherCollectionID)
        try addTyped(&plain, id: Self.typedA, totp: Self.plainTOTP, collections: [Self.collectionID, Self.otherCollectionID])
        let p = TOTPShareLocks.governance(StoreSnapshot(records: plain, revision: 1), personalPref: nil, sharePrefs: [:])
        XCTAssertFalse(p.isMultiLocked(Self.typedA, in: plain))
        // ...but turning either share lock on is refused while A is in both.
        XCTAssertTrue(p.blocksTurningOn(Self.collectionID, in: StoreSnapshot(records: plain, revision: 1)))
        XCTAssertTrue(p.blocksTurningOn(Self.otherCollectionID, in: StoreSnapshot(records: plain, revision: 1)))
        XCTAssertFalse(g.blocksTurningOn(Self.collectionID, in: snap))
        XCTAssertFalse(TOTPShareLocks.isOwner(Self.collectionID, in: snap))
    }

    func test_sharing_a_collection_restores_personal_sealed_items_plain_in_the_same_save() throws {
        // H2: the personal lock is on (a sealed web login); A in C is sealed under it. Sharing C opens A.
        var records = try sharedSnapshot(totp: try sealed(Self.personalKeyID), member: false, shared: false).records
        try addTyped(&records, id: Self.typedA, totp: try sealed(Self.personalKeyID), collections: [Self.collectionID])
        let before = StoreSnapshot(records: records, revision: 1)
        var after = before
        share(&after.records, Self.collectionID)
        XCTAssertThrowsError(try TOTPLock.restoringForShareStart(before: before, after: after, collectionID: Self.collectionID,
                                                                 personalPref: nil, sharePrefs: [:], keys: nil, now: 2_000)) {
            XCTAssertEqual($0 as? TOTPLockError, .locked)
        }
        let personal = keys([UInt8](repeating: 3, count: 32), keyID: Self.personalKeyID)
        let out = try TOTPLock.restoringForShareStart(before: before, after: after, collectionID: Self.collectionID,
                                                      personalPref: nil, sharePrefs: [:], keys: personal, now: 2_000)
        let t = try XCTUnwrap(firstTOTP(out, Self.typedA))
        XCTAssertFalse(TOTPLock.isSealed(t))
        XCTAssertEqual(t["secret"], .string("JBSWY3DPEHPK3PXP"))
        XCTAssertEqual(out[Self.entryID], records[Self.entryID])   // the web login stays personal and sealed
        XCTAssertNotNil(out[CollectionStates.linkPrefix + Self.collectionID])
        // Nothing sealed in it: unchanged.
        var clean = try sharedSnapshot(totp: Self.plainTOTP, member: false, shared: false).records
        try addTyped(&clean, id: Self.typedA, totp: Self.plainTOTP, collections: [Self.collectionID])
        let cleanBefore = StoreSnapshot(records: clean, revision: 1)
        var cleanAfter = cleanBefore
        share(&cleanAfter.records, Self.collectionID)
        XCTAssertEqual(try TOTPLock.restoringForShareStart(before: cleanBefore, after: cleanAfter, collectionID: Self.collectionID,
                                                           personalPref: nil, sharePrefs: [:], keys: nil, now: 2_000),
                       cleanAfter.records)
        // H1: a 2FA item of the collection is also in a share-locked collection: refused.
        var multi = clean
        share(&multi, Self.otherCollectionID)
        try addTyped(&multi, id: Self.typedA, totp: Self.plainTOTP, collections: [Self.collectionID, Self.otherCollectionID])
        try addTyped(&multi, id: Self.typedB, totp: try sealed(Self.shareKeyID), collections: [Self.otherCollectionID])
        let multiBefore = StoreSnapshot(records: multi, revision: 1)
        var multiAfter = multiBefore
        share(&multiAfter.records, Self.collectionID)
        XCTAssertThrowsError(try TOTPLock.restoringForShareStart(before: multiBefore, after: multiAfter,
                                                                 collectionID: Self.collectionID, personalPref: nil,
                                                                 sharePrefs: [:], keys: nil, now: 2_000)) {
            XCTAssertEqual($0 as? TOTPLockError, .shareMulti)
        }
    }

    // MARK: round 5

    func test_sharing_checks_the_locked_collections_of_the_vault_before_the_share() throws {
        // N1: A is the only item of share-locked C2 (kB) and is also in C, which is being shared. After the start A is
        // in two shared collections, so C2 has no current lock any more; the check reads the vault before.
        var records: [String: JSONValue] = [:]
        share(&records, Self.otherCollectionID)
        try addTyped(&records, id: Self.typedA, totp: try sealed(Self.shareKeyID),
                     collections: [Self.collectionID, Self.otherCollectionID])
        let before = StoreSnapshot(records: records, revision: 1)
        XCTAssertEqual(TOTPShareLocks.governance(before, personalPref: nil, sharePrefs: [:])
            .lock(of: Self.otherCollectionID)?.keyID, Self.shareKeyID)
        var after = before
        share(&after.records, Self.collectionID)
        XCTAssertNil(TOTPShareLocks.governance(after, personalPref: nil, sharePrefs: [:]).lock(of: Self.otherCollectionID))
        let shareKeys = keys([UInt8](repeating: 3, count: 32), keyID: Self.shareKeyID)
        XCTAssertThrowsError(try TOTPLock.restoringForShareStart(before: before, after: after, collectionID: Self.collectionID,
                                                                 personalPref: nil, sharePrefs: [:], keys: shareKeys,
                                                                 now: 2_000)) {
            XCTAssertEqual($0 as? TOTPLockError, .shareMulti)
        }
    }

    func test_the_personal_key_id_is_excluded_even_while_the_personal_lock_is_off() throws {
        // N8: this device's personal pref is kA but its personal secrets are plain (personal lock off). A in shared C
        // is sealed under kA: kA is still this device's personal key_id, so C has no current lock.
        var records = try sharedSnapshot(totp: Self.plainTOTP, member: false, shared: false).records
        share(&records, Self.collectionID)
        try addTyped(&records, id: Self.typedA, totp: try sealed(Self.personalKeyID), collections: [Self.collectionID])
        let snap = StoreSnapshot(records: records, revision: 1)
        let g = TOTPShareLocks.governance(snap, personalPref: Self.fakeLock(Self.personalKeyID), sharePrefs: [:])
        XCTAssertFalse(g.personal.enabled)
        XCTAssertNil(g.lock(of: Self.collectionID))
        // A device without that personal key_id (a member) takes kA as C's lock.
        XCTAssertEqual(TOTPShareLocks.governance(snap, personalPref: nil, sharePrefs: [:]).lock(of: Self.collectionID)?.keyID,
                       Self.personalKeyID)
    }

    func test_a_member_leaving_restores_with_the_share_key_and_removes_without_it() throws {
        // N5: A in shared C is sealed under C's share lock (kB); B is plain. The member leaves: never refused.
        var records: [String: JSONValue] = [:]
        share(&records, Self.collectionID)
        try addTyped(&records, id: Self.typedA, totp: try sealed(Self.shareKeyID), collections: [Self.collectionID])
        try addTyped(&records, id: Self.typedB, totp: Self.plainTOTP, collections: [Self.collectionID])
        let before = StoreSnapshot(records: records, revision: 1)
        var after = before
        after.records[CollectionStates.linkPrefix + Self.collectionID] = nil
        let shareKeys = keys([UInt8](repeating: 3, count: 32), keyID: Self.shareKeyID)
        XCTAssertEqual(TOTPLock.lockedOnLeave(before, collectionID: Self.collectionID, personalPref: nil, sharePrefs: [:],
                                              keys: nil), 1)
        XCTAssertEqual(TOTPLock.lockedOnLeave(before, collectionID: Self.collectionID, personalPref: nil, sharePrefs: [:],
                                              keys: shareKeys), 0)
        // The share key is locked: A's sealed 2FA secret goes from this copy; B is untouched.
        let removed = try TOTPLock.restoringAfterStop(before: before, after: after, collectionID: Self.collectionID,
                                                      personalPref: nil, sharePrefs: [:], keys: nil, now: 2_000,
                                                      member: true)
        XCTAssertNotNil(removed[Self.typedA])
        XCTAssertNil(firstTOTP(removed, Self.typedA))
        XCTAssertEqual(removed[Self.typedB], records[Self.typedB])
        // The owner's stop with the same locked key is refused instead.
        XCTAssertThrowsError(try TOTPLock.restoringAfterStop(before: before, after: after, collectionID: Self.collectionID,
                                                             personalPref: nil, sharePrefs: [:], keys: nil, now: 2_000)) {
            XCTAssertEqual($0 as? TOTPLockError, .locked)
        }
        // Unlocked: A is re-stored under its governing lock (plain: no personal lock).
        let kept = try TOTPLock.restoringAfterStop(before: before, after: after, collectionID: Self.collectionID,
                                                   personalPref: nil, sharePrefs: [:], keys: shareKeys, now: 2_000,
                                                   member: true)
        let t = try XCTUnwrap(firstTOTP(kept, Self.typedA))
        XCTAssertFalse(TOTPLock.isSealed(t))
        XCTAssertEqual(t["secret"], .string("JBSWY3DPEHPK3PXP"))
        // Unlocked share key, locked personal key while the personal lock is on: kept plain, never removed.
        let personalOn = TOTPLock.leftBehind(try sealed(Self.shareKeyID), shareKeyID: Self.shareKeyID,
                                             target: Self.fakeLock(Self.personalKeyID), keys: shareKeys,
                                             random: CountingRandom())
        XCTAssertEqual(personalOn?["secret"], .string("JBSWY3DPEHPK3PXP"))
    }

    func test_forgetting_a_link_runs_the_re_store_in_the_same_save() throws {
        // N2: ShareGroups.forgetLink passes the snapshot without the link to the hook and commits what it returns.
        var records: [String: JSONValue] = [:]
        share(&records, Self.collectionID)
        try addTyped(&records, id: Self.typedA, totp: try sealed(Self.shareKeyID), collections: [Self.collectionID])
        let store = MemoryStore(StoreSnapshot(records: records, revision: 1))
        var seen: StoreSnapshot?
        try ShareGroups.forgetLink(store: store, collectionID: Self.collectionID) { before, after, cid in
            XCTAssertEqual(cid, Self.collectionID)
            XCTAssertNotNil(before.records[CollectionStates.linkPrefix + cid])
            seen = after
            return try TOTPLock.restoringAfterStop(before: before, after: after, collectionID: cid, personalPref: nil,
                                                   sharePrefs: [:], keys: nil, now: 2_000, member: true)
        }
        XCTAssertNil(seen?.records[CollectionStates.linkPrefix + Self.collectionID])
        let stored = try store.load()
        XCTAssertNil(stored.records[CollectionStates.linkPrefix + Self.collectionID])
        XCTAssertNil(firstTOTP(stored.records, Self.typedA))
    }

    func test_password_length_counts_unicode_scalars_after_nfc() {
        // L10: four graphemes of two scalars each (no precomposed form) are eight; "e" + U+0301 composes to one.
        let marks = String(repeating: "a\u{0335}", count: 4)
        XCTAssertEqual(marks.count, 4)
        XCTAssertEqual(TOTPLock.passwordLength(marks), 8)
        XCTAssertTrue(TOTPLock.isLongEnough(marks))
        XCTAssertEqual(TOTPLock.passwordLength(String(repeating: "e\u{0301}", count: 8)), 8)
        XCTAssertFalse(TOTPLock.isLongEnough("e\u{0301}e\u{0301}e\u{0301}e\u{0301}"))
        XCTAssertNoThrow(try TOTPLock.makeLock(tk: [UInt8](repeating: 1, count: 32), keyID: Self.shareKeyID, password: marks,
                                               random: CountingRandom()))
    }

    func test_share_lock_off_hands_items_to_a_higher_locked_collection() throws {
        // typedA is in both collections and was re-stored under the higher collection's lock; typedB is only there.
        var records: [String: JSONValue] = [:]
        share(&records, Self.collectionID); share(&records, Self.otherCollectionID)
        try addTyped(&records, id: Self.typedA, totp: try sealed(Self.thirdKeyID),
                     collections: [Self.collectionID, Self.otherCollectionID])
        try addTyped(&records, id: Self.typedB, totp: try sealed(Self.thirdKeyID), collections: [Self.otherCollectionID])
        let g = TOTPShareLocks.governance(StoreSnapshot(records: records, revision: 1), personalPref: nil, sharePrefs: [:])
        // The lower collection does not adopt the higher one's lock.
        XCTAssertNil(g.lock(of: Self.collectionID))
        XCTAssertEqual(g.lock(of: Self.otherCollectionID)?.keyID, Self.thirdKeyID)
        XCTAssertEqual(g.governor(ofItem: Self.typedA), .share(Self.otherCollectionID))

        // With the lower collection locked by its owner, turning it off hands its items to the higher lock.
        var mine = records
        try addTyped(&mine, id: Self.typedA, totp: try sealed(Self.shareKeyID),
                     collections: [Self.collectionID, Self.otherCollectionID])
        let owner = TOTPShareLocks.governance(StoreSnapshot(records: mine, revision: 1), personalPref: nil,
                                              sharePrefs: [Self.collectionID: Self.fakeLock(Self.shareKeyID)])
        XCTAssertEqual(owner.governor(ofItem: Self.typedA), .share(Self.collectionID))
        XCTAssertEqual(owner.governor(ns: nil, kind: "app_login", collections: [Self.collectionID, Self.otherCollectionID],
                                      ignoringLockOf: Self.collectionID), .share(Self.otherCollectionID))
        XCTAssertEqual(owner.governor(ns: nil, kind: "app_login", collections: [Self.collectionID],
                                      ignoringLockOf: Self.collectionID), .sharedPlain)
    }
}

private extension JSONValue {
    var string: String? { if case .string(let s) = self { return s }; return nil }
}
