import Crypto

/// A rotation note that is not accepted (desktop `rotation_note.NoteError`); `code` is one of `malformed`,
/// `too-many`, `wrong-group`, `wrong-epoch`, `bad-mac`.
public struct RotationNoteError: Error, Equatable, Sendable, CustomStringConvertible {
    public let code: String
    public init(_ code: String) { self.code = code }
    public var description: String { code }
}

/// One verified rotation note (format 2, signed by the rotating device; desktop `rotation_note.Note`); `raw` is its
/// exact bytes. `message` (`signLabel` + canonical body) and `sig` (the raw 64-byte signature) are what `signedBy`
/// checks; as on the desktop they are not part of equality.
public struct RotationNote: Equatable, Sendable {
    public let groupID: String
    public let epoch: Int64
    public let removed: [String]
    /// The device that made the rotation and signed the note (never in `removed`).
    public let signer: String
    public let raw: [UInt8]
    let message: [UInt8]
    let sig: [UInt8]

    init(groupID: String, epoch: Int64, removed: [String], signer: String, raw: [UInt8], message: [UInt8] = [],
         sig: [UInt8] = []) {
        self.groupID = groupID
        self.epoch = epoch
        self.removed = removed
        self.signer = signer
        self.raw = raw
        self.message = message
        self.sig = sig
    }

    public static func == (a: RotationNote, b: RotationNote) -> Bool {
        a.groupID == b.groupID && a.epoch == b.epoch && a.removed == b.removed && a.signer == b.signer && a.raw == b.raw
    }

    /// Format 2 (desktop `rotation_note.NOTE_FORMAT`; security re-review R4-I1 added `signer` and `sig`).
    public static let format: Int64 = 2
    /// HKDF info prefix of the MAC key; the epoch follows in ASCII decimal (desktop `NOTE_INFO`, unchanged).
    public static let info = Array("localgatekeys|sync|rotation-note|v1|".utf8)
    /// Prefix of the signed message (desktop `SIGN_LABEL`); the canonical body follows.
    public static let signLabel = Array("localgatekeys|sync|rotation-note|v2|".utf8)
    public static let suffix = ".lgkrot"
    /// At most this many removed ids per note (desktop `MAX_NOTE_REMOVED`).
    public static let maxRemoved = 1024
    /// At most this many bytes per note (desktop `MAX_NOTE_BYTES`, 136 KiB: 1024 ids of 128 characters, the
    /// 128-character signer and the signature included).
    public static let maxBytes = 136 * 1024
    static let fields: Set<String> = ["format", "group_id", "epoch", "removed", "signer", "mac", "sig"]

    /// The file name of the note for `epoch`, in the folder's `removed/` directory (desktop `note_name`).
    public static func name(_ epoch: Int64) -> String { "epoch-\(epoch)\(suffix)" }

    /// The folder path of the note for `epoch`.
    public static func path(_ epoch: Int64) -> String { "\(RemovalNotice.removedDir)/\(name(epoch))" }

    static func less(_ a: String, _ b: String) -> Bool { Array(a.utf8).lexicographicallyPrecedes(Array(b.utf8)) }

    /// HMAC-SHA256 of the canonical `body` under HKDF-SHA256(G(N), salt = group id, info = `info` + N).
    static func mac(_ gk: GroupKey, _ body: [String: JSONValue]) throws -> [UInt8] {
        let key = CryptoBox.hkdf(ikm: gk.key, salt: Array(gk.groupID.utf8), info: info + Array(String(gk.epoch).utf8),
                                 length: 32)
        let message = try CanonicalJSON.encode(.object(body), dialect: .utf8)
        return Array(HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: key)))
    }

    /// The note bytes for the rotation to `gk` made by `signer` against `removed` (sorted, duplicates dropped),
    /// desktop `make_note`: `malformed` for an invalid id or a list naming `signer` (checked first), `too-many` over
    /// `maxRemoved` ids. The body (the note without `mac` and `sig`) is MACed under `gk` and signed with the
    /// record-signing key of `signer`.
    public static func make(_ gk: GroupKey, removed: some Sequence<String>, signer: DeviceIdentity) throws -> [UInt8] {
        let ids = Set(removed).sorted(by: less)
        guard ids.allSatisfy(Identifier.isValid), Identifier.isValid(signer.deviceID), !ids.contains(signer.deviceID)
        else { throw RotationNoteError("malformed") }
        guard ids.count <= maxRemoved else { throw RotationNoteError("too-many") }
        var o: [String: JSONValue] = ["format": .int(format), "group_id": .string(gk.groupID), "epoch": .int(gk.epoch),
                                      "removed": .array(ids.map { .string($0) }), "signer": .string(signer.deviceID)]
        do {
            let sig = try signer.sign(signLabel + (try CanonicalJSON.encode(.object(o), dialect: .utf8)))
            guard sig.count == 64 else { throw RotationNoteError("malformed") }
            o["mac"] = .string(Base64.encode(try mac(gk, o)))
            o["sig"] = .string(Base64.encode(sig))
            return try CanonicalJSON.encode(.object(o), dialect: .utf8)
        } catch {
            throw RotationNoteError("malformed")
        }
    }

    /// The note `raw` if it is a valid note for `gk` (its shape, its group, its epoch, MAC under its key), desktop
    /// `verify_note`. Checks in the order `malformed`, `wrong-group`, `wrong-epoch`, `bad-mac`. The signature is NOT
    /// checked here (`signedBy`).
    public static func verify(_ raw: [UInt8], _ gk: GroupKey) throws -> RotationNote {
        guard raw.count <= maxBytes, case .object(let o)? = try? CanonicalJSON.parse(raw), Set(o.keys) == fields,
              o["format"] == .int(format), case .string(let group)? = o["group_id"], Identifier.isValid(group),
              case .int(let epoch)? = o["epoch"], RemovalNotice.isInt(epoch), epoch != 0,
              case .string(let signer)? = o["signer"], Identifier.isValid(signer),
              case .string(let macText)? = o["mac"], case .string(let sigText)? = o["sig"],
              case .array(let list)? = o["removed"], list.count <= maxRemoved
        else { throw RotationNoteError("malformed") }
        var removed: [String] = []
        for v in list {
            guard case .string(let id) = v, Identifier.isValid(id) else { throw RotationNoteError("malformed") }
            removed.append(id)
        }
        guard removed == Set(removed).sorted(by: less), !removed.contains(signer),
              (try? CanonicalJSON.encode(.object(o), dialect: .utf8)) == raw,
              let mac = try? Base64.decodeStrict(macText), mac.count == 32,
              let sig = try? Base64.decodeStrict(sigText), sig.count == 64 else { throw RotationNoteError("malformed") }
        guard RemovalNotice.same(group, gk.groupID) else { throw RotationNoteError("wrong-group") }
        guard epoch == gk.epoch else { throw RotationNoteError("wrong-epoch") }
        var body = o
        body["mac"] = nil
        body["sig"] = nil
        guard let want = try? Self.mac(gk, body), Keyring.constantTimeEqual(mac, want),
              let signed = try? CanonicalJSON.encode(.object(body), dialect: .utf8) else {
            throw RotationNoteError("bad-mac")
        }
        return RotationNote(groupID: group, epoch: epoch, removed: removed, signer: signer, raw: raw,
                            message: signLabel + signed, sig: sig)
    }

    /// True when the note (from `verify`) carries a valid signature by `publicKey` (raw 32-byte Ed25519), the key the
    /// caller trusts for `signer` (desktop `signed_by`).
    public func signedBy(_ publicKey: [UInt8]) -> Bool {
        guard publicKey.count == 32, !message.isEmpty, sig.count == 64 else { return false }
        return DeviceIdentity.verify(signature: sig, message: message, publicKey: publicKey)
    }
}
