import XCTest
@testable import LGKCore

final class NativeFrameTests: XCTestCase {
    private func pipe() -> (read: FileHandle, write: FileHandle) {
        let p = Pipe()
        return (p.fileHandleForReading, p.fileHandleForWriting)
    }

    private func lengthBytes(_ n: UInt32) -> Data {
        var v = n
        return withUnsafeBytes(of: &v) { Data($0) }
    }

    func testRoundTrip() throws {
        let p = pipe()
        let payload = Data(#"{"hello":"world"}"#.utf8)
        try NativeFrame.write(payload, to: p.write)
        try p.write.close()
        XCTAssertEqual(try NativeFrame.read(from: p.read), payload)
        XCTAssertNil(try NativeFrame.read(from: p.read))
    }

    func testEOFReturnsNil() throws {
        let p = pipe()
        try p.write.close()
        XCTAssertNil(try NativeFrame.read(from: p.read))
    }

    func testTruncatedLengthThrows() throws {
        let p = pipe()
        p.write.write(Data([1, 0]))
        try p.write.close()
        XCTAssertThrowsError(try NativeFrame.read(from: p.read))
    }

    func testTruncatedBodyThrows() throws {
        let p = pipe()
        p.write.write(lengthBytes(10) + Data([1, 2, 3]))
        try p.write.close()
        XCTAssertThrowsError(try NativeFrame.read(from: p.read))
    }

    func testOversizeThrows() throws {
        let p = pipe()
        p.write.write(lengthBytes(UInt32(NativeFrame.maxLength + 1)))
        try p.write.close()
        XCTAssertThrowsError(try NativeFrame.read(from: p.read)) {
            XCTAssertEqual($0 as? NativeFrame.Error, .tooLarge)
        }
    }

    func testWriteOversizeThrows() throws {
        let p = pipe()
        XCTAssertThrowsError(try NativeFrame.write(Data(count: NativeFrame.maxLength + 1), to: p.write))
    }
}
