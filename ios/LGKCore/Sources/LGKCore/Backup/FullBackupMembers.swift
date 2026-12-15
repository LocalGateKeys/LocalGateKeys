import Crypto
import Foundation

/// What a full backup holds once every member has been authenticated, without the attachment sidecars' bytes
/// (`FullBackup.verify`): the sidecars were authenticated and their framing checked exactly as `open` does, then
/// dropped. For restore tests and checks, which never restore attachments.
public struct FullBackupSummary: Equatable, Sendable {
    public let profileName: String
    public let createdAt: Int64?
    /// The Windows `vault.json` envelope, sealed with the master password (`DesktopVaultFile`).
    public let vault: Data
    public let settings: Data
    public let generation: Data?
    /// Every manifest row, attachments included (member order).
    public let entries: [FullBackupEntry]

    /// How many attachment sidecars the backup holds.
    public var attachmentCount: Int { entries.filter { $0.kind == .attachment }.count }

    init(_ contents: FullBackupContents) {
        profileName = contents.profileName; createdAt = contents.createdAt; vault = contents.vault
        settings = contents.settings; generation = contents.generation; entries = contents.entries
    }
}

/// The member pass shared by the v2 and v3 readers, once the manifest is open and the member set matches it.
enum FullBackupMembers {
    /// The most plaintext kept while a backup is opened: the archive cap (2 GiB). Every member's plaintext is smaller
    /// than its blob, so no backup the archive cap lets through reaches it; it bounds `open` explicitly all the same.
    static let maxRetainedBytes = FullBackupV2.maxBackupBytes

    /// One authenticated member until every member has passed: its bytes, or (an attachment that is not kept) only
    /// the outcome of its sidecar framing check.
    private enum Kept {
        case body(Data)
        case sidecar(Result<Int, Error>)
    }

    /// Reads, decrypts and checks the members one at a time: a member's ciphertext is dropped before the next one is
    /// read. Every member's tag, size and SHA-256 pass before any is parsed as JSON (the vault, settings and
    /// generation checks and the sidecar comparison run after the loop, in member order, as before). With
    /// `keepAttachments` false a sidecar's bytes are dropped right after its framing is measured; the measured result
    /// (or its error) is applied after the loop at the place the bytes would have been checked, so every refusal and
    /// its order are those of a full open. `aadPrefix` is the reader's AAD up to and including the manifest digest.
    static func open(_ reader: ZipReader, _ zipEntries: [String: ZipEntry], entries: [FullBackupEntry],
                     manifest: [String: JSONValue], aadPrefix: [UInt8], key: [UInt8], keepAttachments: Bool,
                     retainLimit: Int = FullBackupMembers.maxRetainedBytes,
                     progress: (String, Int, Int) -> Void, cancel: () -> Bool) throws -> FullBackupContents {
        func check() throws { if cancel() { throw FullBackupError.cancelled } }
        var kept: [Kept] = []
        kept.reserveCapacity(entries.count)
        var retained = 0
        for (index, entry) in entries.enumerated() {
            try check()
            let z = zipEntries[entry.member]!
            guard z.uncompressedSize == entry.size + 12 + 16 else {
                throw FullBackupError.invalid("Full backup member size does not match its manifest")
            }
            let blob = Array(try FullBackupV3.read(reader, z, limit: FullBackupV2.maxMemberBytes + 64 * 1024))
            let body = try FullBackupV3.openBlob(blob, key: key, aad: aadPrefix + Array(entry.member.utf8))
            guard body.count == entry.size, lowerHex(SHA256.hash(data: body)) == entry.sha256 else {
                throw FullBackupError.memberAuthentication
            }
            if entry.kind == .attachment, !keepAttachments, let id = entry.attachmentID {
                kept.append(.sidecar(Result<Int, Error>(catching: {
                    try FullBackupManifest.sidecarSize(Data(body), expectedID: id)
                })))
            } else {
                retained += body.count
                guard retained <= retainLimit else { throw FullBackupError.tooLarge }
                kept.append(.body(Data(body)))
            }
            progress("import", index + 1, entries.count)
        }
        var vault: Data?, settings: Data?, generation: Data?
        var attachments: [FullBackupAttachment] = []
        for (entry, member) in zip(entries, kept) {
            switch (entry.kind, member) {
            case (.vault, .body(let body)):
                do { _ = try FullBackupManifest.object(Array(body), label: "Vault") } catch {
                    throw FullBackupError.invalid("Full backup contains an invalid encrypted vault")
                }
                vault = body
            case (.settings, .body(let body)):
                guard body.count <= FullBackupV2.maxSettingsBytes else { throw FullBackupError.invalid("Restored settings are too large") }
                _ = try FullBackupManifest.object(Array(body), label: "Restored settings")
                settings = body
            case (.generation, .body(let body)):
                try FullBackupManifest.validateGeneration(Array(body))
                generation = body
            case (.attachment, .body(let body)):
                let id = entry.attachmentID!
                guard try FullBackupManifest.sidecarSize(body, expectedID: id) == entry.sidecarSize else {
                    throw FullBackupError.invalid("Attachment sidecar metadata does not match its manifest")
                }
                attachments.append(FullBackupAttachment(id: id, data: body, sidecarSize: entry.sidecarSize!))
            case (.attachment, .sidecar(let measured)):
                guard try measured.get() == entry.sidecarSize else {
                    throw FullBackupError.invalid("Attachment sidecar metadata does not match its manifest")
                }
            case (_, .sidecar):
                // Only attachments are measured instead of kept.
                throw FullBackupError.invalid("Full backup is missing required profile data")
            }
        }
        guard let vault, let settings else { throw FullBackupError.invalid("Full backup is missing required profile data") }
        try check()
        return FullBackupContents(profileName: FullBackupManifest.string(manifest["profile_name"])!,
                                  createdAt: FullBackupManifest.int(manifest["created_at"]), vault: vault,
                                  settings: settings, generation: generation, attachments: attachments, entries: entries)
    }
}
