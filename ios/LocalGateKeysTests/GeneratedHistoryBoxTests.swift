import XCTest
import AppShared
@testable import LocalGateKeys

/// Recently generated passwords in the app (contract 2026-12-01, G3, G8, G9): what the generator records, and the
/// list's reads and writes through the unlock's local data.
@MainActor
final class GeneratedHistoryBoxTests: XCTestCase {
    var settings: AppSettings!
    var pasteboard: FakePasteboard!
    var local: InMemoryPhoneLocal!
    var saved: [String] = []
    var box: GeneratedHistoryBox!
    /// Each read or write is one second later, so the list order is known.
    var tick: Int64 = 1_800_000_000

    override func setUp() async throws {
        settings = AppSettings(defaults: UserDefaults(suiteName: "genhistory-\(UUID().uuidString)")!)
        pasteboard = FakePasteboard()
        local = InMemoryPhoneLocal()
        saved = []
        tick = 1_800_000_000
        box = GeneratedHistoryBox()
        box.clock = { [unowned self] in
            tick += 1
            return tick
        }
        attach()
    }

    private func attach() {
        let local = local!
        box.attach(GeneratedHistoryBox.Host(
            load: { local.localData },
            commit: { data in try local.commitLocalData(data) },
            savedPasswords: { [unowned self] in saved }))
    }

    private func model() -> GeneratorModel {
        GeneratorModel(defaults: GeneratorDefaults(settings: settings), random: CountingRandom(),
                       clipboard: SecretClipboard(pasteboard: pasteboard, clock: TestClock(1_800_000_000), settings: settings),
                       history: box)
    }

    private var stored: [GeneratedHistory.Entry] { local.localData?.generatedHistory ?? [] }

    func test_copy_records_and_regenerate_does_not() {
        let m = model()
        m.start()
        m.regenerate()
        XCTAssertTrue(stored.isEmpty, "opening the generator or a re-roll records nothing")
        m.copy()
        XCTAssertEqual(stored.map(\.value), [m.value])
        XCTAssertEqual(box.entries.map(\.value), [m.value])
    }

    func test_use_records_with_the_editor_title_or_website() {
        let m = model()
        m.historyLabel = "  Bank  "
        m.start()
        let value = m.value
        m.use(dismiss: {}, deliver: { _ in })
        XCTAssertEqual(stored.first?.value, value)
        XCTAssertEqual(stored.first?.label, "Bank")
        XCTAssertNil(stored.first?.origin)

        let web = model()
        web.historyOrigin = "https://Example.com/login"
        web.historyLabel = "Example"
        web.start()
        web.regenerate()
        web.copy()
        let made = stored.first { $0.value == web.value }
        XCTAssertEqual(made?.origin, "https://example.com")
        XCTAssertNil(made?.label, "the label is left out when the website is known")
    }

    func test_locked_records_nothing() {
        box.detach()
        let m = model()
        m.start()
        m.copy()
        XCTAssertTrue(stored.isEmpty)
        XCTAssertTrue(box.entries.isEmpty)
    }

    func test_a_saved_password_leaves_the_list_on_the_next_read() {
        XCTAssertTrue(box.record("Gen-1"))
        XCTAssertTrue(box.record("Gen-2"))
        saved = ["Gen-1"]
        box.reload()
        XCTAssertEqual(box.entries.map(\.value), ["Gen-2"])
        XCTAssertEqual(stored.map(\.value), ["Gen-2"], "the pruned list is written back")
        XCTAssertFalse(box.record("Gen-1"), "a saved password is not kept")
    }

    func test_delete_and_clear() throws {
        XCTAssertTrue(box.record("Gen-1"))
        XCTAssertTrue(box.record("Gen-2"))
        let first = try XCTUnwrap(box.entries.last?.id)
        box.delete(first)
        box.delete(first)
        XCTAssertEqual(box.entries.map(\.value), ["Gen-2"])
        XCTAssertEqual(box.value(of: first), nil)
        box.clear()
        XCTAssertTrue(box.entries.isEmpty)
        XCTAssertTrue(stored.isEmpty)
    }

    func test_failed_save_keeps_nothing() {
        local.failSaves = true
        XCTAssertFalse(box.record("Gen-1"))
        XCTAssertTrue(box.entries.isEmpty)
    }

    func test_texts_never_carry_the_value() {
        let entry = GeneratedHistory.Entry(id: "00000000000000aa", value: "Secret-Value-1", createdAt: 1_800_000_000,
                                           origin: "https://example.com")
        for text in [GeneratedHistoryBox.rowLabel(entry), GeneratedHistoryBox.copyLabel(entry),
                     GeneratedHistoryBox.revealLabel(entry), GeneratedHistoryBox.deleteLabel(entry),
                     GeneratedHistoryBox.madeFor(entry)] {
            XCTAssertFalse(text.contains("Secret-Value-1"), text)
            XCTAssertTrue(text.contains("example.com"), text)
        }
        let bare = GeneratedHistory.Entry(id: "00000000000000ab", value: "x", createdAt: 1)
        XCTAssertEqual(GeneratedHistoryBox.madeFor(bare), "No site")
    }
}
