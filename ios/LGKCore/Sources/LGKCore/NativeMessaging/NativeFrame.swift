import Foundation

/// Browser native-messaging framing: a 4-byte native-endian length, then that many bytes of JSON.
/// Chrome, Edge and Firefox cap a message from the host at 1 MiB; the same cap is applied on read.
public enum NativeFrame {
    public enum Error: Swift.Error, Equatable { case tooLarge, truncated }

    public static let maxLength = 1 << 20

    /// The next message, or nil at a clean end of input. Throws on a short header or body, or a length above 1 MiB.
    public static func read(from handle: FileHandle) throws -> Data? {
        guard let header = try readExactly(4, from: handle) else { return nil }
        let length = header.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }
        guard Int(length) <= maxLength else { throw Error.tooLarge }
        if length == 0 { return Data() }
        guard let body = try readExactly(Int(length), from: handle) else { throw Error.truncated }
        return body
    }

    public static func write(_ data: Data, to handle: FileHandle) throws {
        guard data.count <= maxLength else { throw Error.tooLarge }
        var length = UInt32(data.count)
        var frame = withUnsafeBytes(of: &length) { Data($0) }
        frame.append(data)
        try handle.write(contentsOf: frame)
    }

    /// nil when the input ends before the first byte; throws `.truncated` when it ends part-way.
    private static func readExactly(_ count: Int, from handle: FileHandle) throws -> Data? {
        var buffer = Data()
        while buffer.count < count {
            guard let chunk = try handle.read(upToCount: count - buffer.count), !chunk.isEmpty else {
                if buffer.isEmpty { return nil }
                throw Error.truncated
            }
            buffer.append(chunk)
        }
        return buffer
    }
}
