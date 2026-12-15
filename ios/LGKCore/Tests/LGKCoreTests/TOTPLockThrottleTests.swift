import XCTest
@testable import LGKCore

/// An in-memory Keychain for the saved 2FA wrong-try counts: reads or writes can be made to fail.
final class MemoryThrottleKeychain: TOTPThrottleKeychain, @unchecked Sendable {
    struct Failed: Error {}
    private let lock = NSLock()
    private var items: [String: Data] = [:]
    private var readsFail = false
    private var writesFail = false

    func set(readsFail: Bool? = nil, writesFail: Bool? = nil) {
        lock.withLock {
            if let readsFail { self.readsFail = readsFail }
            if let writesFail { self.writesFail = writesFail }
        }
    }

    var all: [String: Data] { lock.withLock { items } }

    func put(_ account: String, _ data: Data) { lock.withLock { items[account] = data } }

    func read(_ account: String) throws -> Data? {
        try lock.withLock {
            if readsFail { throw Failed() }
            return items[account]
        }
    }

    func write(_ account: String, _ data: Data) throws {
        try lock.withLock {
            if writesFail { throw Failed() }
            items[account] = data
        }
    }

    func delete(_ account: String) throws {
        try lock.withLock {
            if writesFail { throw Failed() }
            items[account] = nil
        }
    }
}

/// Owner decision D7: the 2FA lock's wrong-try wait and count survive a restart (the Windows build's
/// `totp_lock_throttle` and Android's `TotpLockState` follow the same rule).
final class TOTPLockThrottleTests: XCTestCase {
    let keyID = "0123456789abcdef"
    let otherKeyID = "fedcba9876543210"
    let wall = Date(timeIntervalSince1970: 1_800_000_000)
    let start = ContinuousClock.now

    func throttle(_ keychain: MemoryThrottleKeychain) -> TOTPLockThrottle {
        TOTPLockThrottle(store: TOTPThrottleStore(keychain: keychain))
    }

    /// `count` wrong tries of `keyID`, all at `wall` and `start`.
    func failed(_ t: inout TOTPLockThrottle, _ count: Int) {
        for _ in 0..<count { t.noteFailure(keyIDs: [keyID], instant: start, wall: wall) }
    }

    func testWaitsFollowTheSharedRule() {
        XCTAssertEqual((0...12).map { TOTPLockThrottle.fullWait(failures: $0) },
                       [0, 0, 0, 0, 0, 30, 60, 120, 240, 480, 900, 900, 900])
        var t = TOTPLockThrottle()
        failed(&t, 4)
        XCTAssertNil(t.remaining(keyID: keyID, instant: start, wall: wall))
        failed(&t, 1)
        XCTAssertEqual(t.remaining(keyID: keyID, instant: start, wall: wall), 30)
        XCTAssertEqual(t.remaining(keyID: keyID, instant: start + .seconds(29), wall: wall), 1)
        XCTAssertNil(t.remaining(keyID: keyID, instant: start + .seconds(30), wall: wall))
        XCTAssertNil(t.remaining(keyID: otherKeyID, instant: start, wall: wall))
        XCTAssertEqual(t.longestRemaining(instant: start), 30)
    }

    func testARestartKeepsTheWaitAndTheCount() {
        let keychain = MemoryThrottleKeychain()
        var before = throttle(keychain)
        failed(&before, 6)
        XCTAssertEqual(before.remaining(keyID: keyID, instant: start, wall: wall), 60)
        // A new process: its monotonic clock starts anywhere; the wall clock moved on 10 s.
        var after = throttle(keychain)
        let later = start + .seconds(5_000)
        XCTAssertEqual(after.remaining(keyID: keyID, instant: later, wall: wall + 10), 50)
        XCTAssertEqual(after.failures(keyID: keyID, instant: later, wall: wall + 10), 6)
        XCTAssertNil(after.remaining(keyID: keyID, instant: later + .seconds(50), wall: wall + 10))
    }

    func testFourWrongTriesStillCountAfterARestart() {
        let keychain = MemoryThrottleKeychain()
        var before = throttle(keychain)
        failed(&before, 4)
        var after = throttle(keychain)
        XCTAssertEqual(after.failures(keyID: keyID, instant: start, wall: wall), 4)
        XCTAssertNil(after.remaining(keyID: keyID, instant: start, wall: wall))
        after.noteFailure(keyIDs: [keyID], instant: start, wall: wall)
        XCTAssertEqual(after.remaining(keyID: keyID, instant: start, wall: wall), 30)
    }

    func testAClockSetBackNeverLengthensTheWait() {
        let keychain = MemoryThrottleKeychain()
        var before = throttle(keychain)
        failed(&before, 5)
        var after = throttle(keychain)
        XCTAssertEqual(after.remaining(keyID: keyID, instant: start, wall: wall - 86_400), 30)
        // Within one process the wall clock plays no part.
        XCTAssertEqual(after.remaining(keyID: keyID, instant: start + .seconds(10), wall: wall + 86_400), 20)
    }

    func testAClockSetForwardEndsTheWaitButKeepsTheCount() {
        let keychain = MemoryThrottleKeychain()
        var before = throttle(keychain)
        failed(&before, 5)
        var after = throttle(keychain)
        XCTAssertNil(after.remaining(keyID: keyID, instant: start, wall: wall + 3_600))
        XCTAssertEqual(after.failures(keyID: keyID, instant: start, wall: wall + 3_600), 5)
        after.noteFailure(keyIDs: [keyID], instant: start, wall: wall + 3_600)
        XCTAssertEqual(after.remaining(keyID: keyID, instant: start, wall: wall + 3_600), 60)
    }

    func testNoSavedCountIsAFreshStart() {
        var t = throttle(MemoryThrottleKeychain())
        XCTAssertEqual(t.failures(keyID: keyID, instant: start, wall: wall), 0)
        XCTAssertNil(t.remaining(keyID: keyID, instant: start, wall: wall))
        XCTAssertEqual(TOTPThrottleStore(keychain: MemoryThrottleKeychain()).load(keyID: keyID), .missing)
    }

    func testADamagedSavedCountIsFiveWrongTriesWithNoWaitAndIsSavedAgain() throws {
        let account = TOTPThrottleStore.account(keyID)
        let damaged: [Data] = [
            Data("not json".utf8),
            Data(#"{"v":1,"id":"fedcba9876543210","failures":2,"locked_until_ms":0}"#.utf8),   // another key's count
            Data(#"{"v":2,"id":"0123456789abcdef","failures":2,"locked_until_ms":0}"#.utf8),
            Data(#"{"v":1,"id":"0123456789abcdef","failures":-1,"locked_until_ms":0}"#.utf8),
            Data(#"{"v":1,"id":"0123456789abcdef","failures":2,"locked_until_ms":-5}"#.utf8),
            Data(#"{"v":1,"id":"0123456789abcdef","failures":2}"#.utf8),
        ]
        for data in damaged {
            let keychain = MemoryThrottleKeychain()
            keychain.put(account, data)
            let store = TOTPThrottleStore(keychain: keychain)
            XCTAssertEqual(store.load(keyID: keyID), .damaged)
            var t = throttle(keychain)
            XCTAssertEqual(t.failures(keyID: keyID, instant: start, wall: wall), 5)
            XCTAssertNil(t.remaining(keyID: keyID, instant: start, wall: wall))
            XCTAssertEqual(store.load(keyID: keyID), .found(TOTPThrottleRecord(failures: 5, lockedUntil: nil)))
            t.noteFailure(keyIDs: [keyID], instant: start, wall: wall)
            XCTAssertEqual(t.remaining(keyID: keyID, instant: start, wall: wall), 60)
        }
    }

    func testAKeychainThatCannotBeReadCountsAsDamaged() {
        let keychain = MemoryThrottleKeychain()
        keychain.set(readsFail: true)
        XCTAssertEqual(TOTPThrottleStore(keychain: keychain).load(keyID: keyID), .damaged)
        var t = throttle(keychain)
        XCTAssertEqual(t.failures(keyID: keyID, instant: start, wall: wall), 5)
        XCTAssertNil(t.remaining(keyID: keyID, instant: start, wall: wall))
        // Saved again for the next launch.
        keychain.set(readsFail: false)
        XCTAssertEqual(TOTPThrottleStore(keychain: keychain).load(keyID: keyID),
                       .found(TOTPThrottleRecord(failures: 5, lockedUntil: nil)))
    }

    func testASuccessDeletesTheSavedCount() {
        let keychain = MemoryThrottleKeychain()
        var t = throttle(keychain)
        t.noteFailure(keyIDs: [keyID, otherKeyID], instant: start, wall: wall)
        failed(&t, 5)
        t.noteSuccess(keyID: keyID)
        XCTAssertNil(t.remaining(keyID: keyID, instant: start, wall: wall))
        XCTAssertEqual(t.failures(keyID: keyID, instant: start, wall: wall), 0)
        XCTAssertEqual(TOTPThrottleStore(keychain: keychain).load(keyID: keyID), .missing)
        // Only that key id's count: the other one stays.
        var after = throttle(keychain)
        XCTAssertEqual(after.failures(keyID: keyID, instant: start, wall: wall), 0)
        XCTAssertEqual(after.failures(keyID: otherKeyID, instant: start, wall: wall), 1)
    }

    func testAFailedDeleteDoesNotBringTheOldCountBackInThisProcess() {
        let keychain = MemoryThrottleKeychain()
        var t = throttle(keychain)
        failed(&t, 5)
        keychain.set(writesFail: true)
        t.noteSuccess(keyID: keyID)
        XCTAssertNil(t.remaining(keyID: keyID, instant: start, wall: wall))
        XCTAssertEqual(t.failures(keyID: keyID, instant: start, wall: wall), 0)
    }

    func testAFailingWriteLeavesTheThrottleWorkingInThisProcess() {
        let keychain = MemoryThrottleKeychain()
        keychain.set(writesFail: true)
        var t = throttle(keychain)
        failed(&t, 5)
        XCTAssertEqual(t.remaining(keyID: keyID, instant: start, wall: wall), 30)
        failed(&t, 1)
        XCTAssertEqual(t.remaining(keyID: keyID, instant: start, wall: wall), 60)
        XCTAssertTrue(keychain.all.isEmpty)
    }

    func testOneTryCountsOnceForEachKeyID() {
        let keychain = MemoryThrottleKeychain()
        var t = throttle(keychain)
        for _ in 0..<5 { t.noteFailure(keyIDs: [keyID, otherKeyID], instant: start, wall: wall) }
        XCTAssertEqual(t.failures(keyID: keyID, instant: start, wall: wall), 5)
        XCTAssertEqual(t.failures(keyID: otherKeyID, instant: start, wall: wall), 5)
        XCTAssertEqual(Set(keychain.all.keys), [TOTPThrottleStore.account(keyID), TOTPThrottleStore.account(otherKeyID)])
    }

    func testOnlyTheCountAndTheEndOfTheWaitAreSaved() throws {
        let keychain = MemoryThrottleKeychain()
        var t = throttle(keychain)
        failed(&t, 5)
        XCTAssertEqual(Array(keychain.all.keys), ["totp-lock-throttle/" + keyID])
        let data = try XCTUnwrap(keychain.all.values.first)
        let object = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(Set(object.keys), ["v", "id", "failures", "locked_until_ms"])
        XCTAssertEqual(object["id"] as? String, keyID)
        XCTAssertEqual(object["failures"] as? Int, 5)
        XCTAssertEqual((object["locked_until_ms"] as? NSNumber)?.int64Value, 1_800_000_030_000)
        // Below the free tries there is no end of a wait.
        let fresh = MemoryThrottleKeychain()
        var u = throttle(fresh)
        failed(&u, 1)
        XCTAssertEqual(TOTPThrottleStore(keychain: fresh).load(keyID: keyID),
                       .found(TOTPThrottleRecord(failures: 1, lockedUntil: nil)))
    }

    func testASavedCountIsReadOnlyOncePerProcess() {
        let keychain = MemoryThrottleKeychain()
        var t = throttle(keychain)
        XCTAssertEqual(t.failures(keyID: keyID, instant: start, wall: wall), 0)
        // A count written by something else later is not read again here.
        var other = throttle(keychain)
        failed(&other, 5)
        XCTAssertNil(t.remaining(keyID: keyID, instant: start, wall: wall))
    }
}
