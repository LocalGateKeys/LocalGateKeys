import XCTest
import ImageIO
import UniformTypeIdentifiers
import AppShared
@testable import LocalGateKeys

/// Custom item icons on the iPhone (contract 2026-11-30 I5/I6): the picture scaler, the saving helper, what the vault
/// list reads, and that icon states stay out of every export and go with a deleted item.
@MainActor
final class ItemIconTests: XCTestCase {
    static let noteID = "11111111-1111-4111-8111-111111111111"
    static let loginID = "22222222-2222-4222-8222-222222222222"
    static let noteRecord = rec(["id": .string(noteID), "kind": .string("note"), "title": .string("Cabin"),
                                 "payload": rec(["body": .string("x"), "fields": .array([])]),
                                 "created_at": .int(1_790_000_000), "updated_at": .int(1_790_000_000)])
    static let loginRecord = rec(["id": .string(loginID), "kind": .string("web"), "label": .string("Bank"),
                                  "username": .string("sam"), "password": .string("hunter2"),
                                  "scope": rec(["origin": .string("https://bank.example")]), "updated_at": .int(1_790_000_000)])
    let clock = TestClock(1_800_000_000)

    /// A `width` x `height` opaque picture encoded as `type`.
    static func picture(width: Int, height: Int, type: UTType = .png) throws -> Data {
        let space = try XCTUnwrap(CGColorSpace(name: CGColorSpace.sRGB))
        let context = try XCTUnwrap(CGContext(data: nil, width: width, height: height, bitsPerComponent: 8, bytesPerRow: 0,
                                              space: space, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue))
        context.setFillColor(red: 0.1, green: 0.4, blue: 0.9, alpha: 1)
        context.fill(CGRect(x: 0, y: 0, width: width, height: height))
        let image = try XCTUnwrap(context.makeImage())
        let out = NSMutableData()
        let dest = try XCTUnwrap(CGImageDestinationCreateWithData(out, type.identifier as CFString, 1, nil))
        CGImageDestinationAddImage(dest, image, nil)
        XCTAssertTrue(CGImageDestinationFinalize(dest))
        return out as Data
    }

    /// The IHDR width and height of PNG bytes.
    static func size(_ png: [UInt8]) -> (Int, Int) {
        func be(_ at: Int) -> Int { png[at..<(at + 4)].reduce(0) { $0 << 8 | Int($1) } }
        return (be(16), be(20))
    }

    // MARK: scaler

    func testTheScalerFitsInside96KeepsTheShapeAndNeverEnlarges() throws {
        let wide = try XCTUnwrap(ItemIconPicture.scaled(try Self.picture(width: 300, height: 150)))
        XCTAssertTrue(IconStates.pngBytesOK(wide))
        XCTAssertEqual(Self.size(wide).0, 96)
        XCTAssertEqual(Self.size(wide).1, 48)
        let jpeg = try XCTUnwrap(ItemIconPicture.scaled(try Self.picture(width: 120, height: 400, type: .jpeg)))
        XCTAssertTrue(IconStates.pngBytesOK(jpeg))
        XCTAssertEqual(Self.size(jpeg).1, 96)
        let small = try XCTUnwrap(ItemIconPicture.scaled(try Self.picture(width: 20, height: 10)))
        XCTAssertEqual(Self.size(small).0, 20, "a small picture is not enlarged")
        XCTAssertEqual(Self.size(small).1, 10)
        XCTAssertNil(ItemIconPicture.scaled(Data("not a picture".utf8)))
        XCTAssertNil(ItemIconPicture.scaled(Data()))
        XCTAssertNil(ItemIconPicture.scaled(Data(count: ItemIconPicture.maxInputBytes + 1)), "over 5 MB is refused")
    }

    func testFittedSizes() {
        func fit(_ w: Int, _ h: Int, _ side: Int) -> [Int] {
            let f = ItemIconPicture.fitted(width: w, height: h, side: side)
            return [f.width, f.height]
        }
        XCTAssertEqual(fit(300, 150, 96), [96, 48])
        XCTAssertEqual(fit(50, 20, 96), [50, 20])
        XCTAssertEqual(fit(1, 1000, 96), [1, 96])
        XCTAssertEqual(fit(1000, 1000, 64), [64, 64])
    }

    func testEverySymbolHasAnSFSymbolAndAName() {
        for name in IconStates.glyphs {
            XCTAssertNotNil(ItemIconPicture.symbolName(name), name)
            XCTAssertNotEqual(ItemIconText.glyph(name), "", name)
        }
        XCTAssertNil(ItemIconPicture.symbolName("rocket_ship"), "an unknown symbol falls through to automatic")
    }

    // MARK: saving and reading

    func testSavingAChoiceThenClearingIt() throws {
        let store = MemoryStore(snapshot([Self.noteRecord, Self.loginRecord]))
        let tasks = FakeBackgroundTasks()
        XCTAssertEqual(ItemIconSave.apply(.glyph("key"), itemID: Self.noteID, store: store, clock: clock, background: tasks), .saved)
        XCTAssertEqual(VaultItem.items(from: store.snapshot).first { $0.id == Self.noteID }?.icon?.choice, .glyph("key"))
        XCTAssertEqual(ItemIconSave.apply(.glyph("key"), itemID: Self.noteID, store: store, clock: clock, background: tasks),
                       .unchanged)
        XCTAssertEqual(ItemIconSave.apply(.logo("Bad-Name"), itemID: Self.noteID, store: store, clock: clock,
                                          background: tasks), .failed(ItemIconText.badPicture))
        XCTAssertEqual(ItemIconSave.apply(.glyph("key"), itemID: "33333333-3333-4333-8333-333333333333", store: store,
                                          clock: clock, background: tasks), .failed(ItemIconText.failed))
        XCTAssertEqual(ItemIconSave.apply(nil, itemID: Self.noteID, store: store, clock: clock, background: tasks), .saved)
        XCTAssertNil(VaultItem.items(from: store.snapshot).first { $0.id == Self.noteID }?.icon)
        XCTAssertTrue(tasks.open.isEmpty)
    }

    func testTheVaultListAndExportsNeverShowAnIconState() async throws {
        var snap = snapshot([Self.noteRecord, Self.loginRecord])
        let change = try XCTUnwrap(try ItemIcons.set(itemID: Self.noteID, to: .glyph("key"), in: snap, now: 1_800_000_000))
        snap.records = change.records
        let items = VaultItem.items(from: snap)
        XCTAssertEqual(Set(items.map(\.id)), [Self.noteID, Self.loginID])
        XCTAssertEqual(items.first { $0.id == Self.noteID }?.icon?.choice, .glyph("key"))
        XCTAssertNil(items.first { $0.id == Self.loginID }?.icon)

        let store = MemoryStore(snap)
        let exporter = VaultExporter(store: store, isPro: { false }, appVersion: "1.2.0",
                                     fallbackDeviceID: { "0123456789abcdef0123456789abcdef" },
                                     now: { Date(timeIntervalSince1970: 1_800_000_000) }, random: SystemRandomSource())
        XCTAssertEqual(Set(try exporter.cxfChoices().map(\.id)), [Self.noteID, Self.loginID])
        XCTAssertFalse(try exporter.csvText().contains(IconStates.prefix))
        let password = "correct horse battery"
        let data = try await exporter.encryptedBackupData(password: password, confirmation: password)
        let payload = try PhoneBackup.open(data, password: password)
        XCTAssertEqual(Set(payload.states.map(\.id)), [Self.noteID, Self.loginID], "a backup carries no icon state")
    }

    func testDeletingAnItemDropsItsIcon() throws {
        var snap = snapshot([Self.noteRecord])
        snap.records = try XCTUnwrap(try ItemIcons.set(itemID: Self.noteID, to: .glyph("key"), in: snap,
                                                       now: 1_800_000_000)).records
        let store = MemoryStore(snap)
        XCTAssertEqual(EditorModel.delete(id: IconStates.prefix + Self.noteID, store: store, clock: clock,
                                          background: FakeBackgroundTasks()), .unchanged, "an icon state is not an item")
        XCTAssertEqual(EditorModel.delete(id: Self.noteID, store: store, clock: clock, background: FakeBackgroundTasks()), .saved)
        XCTAssertNil(store.snapshot.records[IconStates.prefix + Self.noteID])
    }
}
