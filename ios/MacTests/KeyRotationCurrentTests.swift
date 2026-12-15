import XCTest
@testable import AppSharedMac

/// The roll-forward removes old store generations only when CURRENT names a complete one.
final class KeyRotationCurrentTests: XCTestCase {
    private var dir: URL!

    override func setUp() {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("lgk-rotate-current-\(UUID().uuidString)", isDirectory: true)
    }

    override func tearDown() { try? FileManager.default.removeItem(at: dir) }

    private func write(_ text: String, _ rel: String) throws {
        let url = dir.appendingPathComponent(rel)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(text.utf8).write(to: url)
    }

    private func exists(_ rel: String) -> Bool { FileManager.default.fileExists(atPath: dir.appendingPathComponent(rel).path) }

    /// A committed staging (READY, no staged master-key.json) with two live generations; CURRENT names g2.
    private func stage() throws {
        try write("old", "g1/state.blob")
        try write("new", "g2/state.blob")
        try write("2\n", "CURRENT")
        try write("", "\(KeyRotation.stagingName)/READY")
    }

    func testUnreadableCurrentRemovesNoGeneration() throws {
        try stage()
        XCTAssertThrowsError(try KeyRotation.settleLocked(directory: dir) { step in
            if step == .filesMoved { try FileManager.default.removeItem(at: self.dir.appendingPathComponent("CURRENT")) }
        }) { error in
            XCTAssertEqual(error as? KeyRotation.RollForwardError, KeyRotation.RollForwardError(step: .removeOld))
        }
        XCTAssertTrue(exists("g1/state.blob"))
        XCTAssertTrue(exists("g2/state.blob"))
        XCTAssertTrue(exists("\(KeyRotation.stagingName)/READY"), "the staging stays for the next attempt")

        // CURRENT back: the retry removes only the old generation.
        try write("2\n", "CURRENT")
        try KeyRotation.settleLocked(directory: dir) { _ in }
        XCTAssertFalse(exists("g1"))
        XCTAssertTrue(exists("g2/state.blob"))
        XCTAssertFalse(exists(KeyRotation.stagingName))
    }

    func testCurrentNamingAMissingGenerationRemovesNothing() throws {
        try stage()
        try write("7\n", "CURRENT")
        XCTAssertThrowsError(try KeyRotation.settleLocked(directory: dir) { _ in })
        XCTAssertTrue(exists("g1/state.blob"))
        XCTAssertTrue(exists("g2/state.blob"))
    }

    func testGarbledCurrentRemovesNothing() throws {
        try stage()
        try write("2x\n", "CURRENT")
        XCTAssertThrowsError(try KeyRotation.settleLocked(directory: dir) { _ in })
        XCTAssertTrue(exists("g1/state.blob"))
        XCTAssertTrue(exists("g2/state.blob"))
    }
}
