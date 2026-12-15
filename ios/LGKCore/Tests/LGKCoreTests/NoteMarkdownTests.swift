import XCTest
@testable import LGKCore

/// `tests/vectors/markdown/cases.json`: the Markdown subset for notes. Every platform parser returns exactly
/// the vector's nodes. Mirror of Kotlin `NoteMarkdownTest`.
final class NoteMarkdownTests: XCTestCase {
    struct Case: Decodable {
        let name: String
        let input: String
        let nodes: [MDNode]
    }

    func testVectors() throws {
        let data = try Data(contentsOf: Vectors.shared("markdown/cases.json"))
        let cases = try JSONDecoder().decode([Case].self, from: data)
        XCTAssertGreaterThanOrEqual(cases.count, 35)
        for c in cases {
            XCTAssertEqual(NoteMarkdown.parse(c.input), c.nodes, "vector \(c.name)")
        }
    }

    func testEmptyInputGivesNoNodes() {
        XCTAssertEqual(NoteMarkdown.parse(""), [])
    }

    /// Every unclosed `*` used to rescan to the end; the skip and closer tables keep it linear.
    func testUnclosedStarsParseInLinearTime() {
        // Best of three runs at two sizes: four times the input may take about four times as long, never the
        // sixteen times a quadratic rescan would; the absolute floor keeps a fast run from failing on noise.
        func time(_ count: Int) -> TimeInterval {
            let text = String(repeating: "*a ", count: count)
            var best = TimeInterval.infinity
            for _ in 0..<3 {
                let start = Date()
                let nodes = NoteMarkdown.parse(text)
                best = min(best, Date().timeIntervalSince(start))
                XCTAssertEqual(nodes, [.paragraph([.text(text)])])
            }
            return best
        }
        let small = time(6666), large = time(4 * 6666)
        XCTAssertLessThan(large, max(small * 8, 0.05), "small \(small) s, large \(large) s")
        XCTAssertLessThan(large, 10)
    }
}
