import XCTest
@testable import LocalGateKeys

/// A waiting row's VoiceOver label and the iPad codes strip's three-across tile width.
@MainActor
final class WaitingRowAndCodesStripTests: XCTestCase {
    func testBadgeReadsProRequired() {
        XCTAssertEqual(WaitingItems.badge, "Pro required")
    }

    func testCapsuleSpansMostOfTheRowUpToACap() {
        XCTAssertEqual(WaitingForProRow.capsuleWidth(row: 300), 180, accuracy: 0.01)
        XCTAssertEqual(WaitingForProRow.capsuleWidth(row: 900), WaitingForProRow.capsuleMaxWidth, accuracy: 0.01)
        XCTAssertEqual(WaitingForProRow.capsuleWidth(row: -5), 0, accuracy: 0.01)
    }

    func testRowAccessibilityLabelIsTitleThenBadge() {
        XCTAssertEqual(WaitingItems.rowAccessibilityLabel(title: "GitHub", badge: "Pro required"), "GitHub, Pro required")
        XCTAssertEqual(WaitingItems.rowAccessibilityLabel(title: "", badge: "Pro required"), "Pro required")
        XCTAssertEqual(WaitingItems.rowAccessibilityLabel(title: "Mail"), "Mail, \(WaitingItems.badge)")
    }

    func testThreeTilesFillTheStripWithTheGaps() {
        // 3 tiles + 2 gaps of 12 = 300.
        XCTAssertEqual(CodesRow.tileWidth(stripWidth: 300, gap: 12), 92)
        let width = CodesRow.tileWidth(stripWidth: 412, gap: 12)
        XCTAssertLessThanOrEqual(width * 3 + 12 * 2, 412)
        XCTAssertGreaterThan(width * 3 + 12 * 2 + 3, 412)
    }

    func testTileWidthRoundsDownAndNeverGoesNegative() {
        XCTAssertEqual(CodesRow.tileWidth(stripWidth: 301, gap: 12), 92)
        XCTAssertEqual(CodesRow.tileWidth(stripWidth: 10, gap: 12), 0)
        XCTAssertEqual(CodesRow.tileWidth(stripWidth: 300, gap: 12, count: 0), 0)
    }
}
