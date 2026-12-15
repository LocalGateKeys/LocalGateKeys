import Foundation

/// `recovery-words.bin` (owner decision 2026-11-27, Android `RecoveryWords`): this device's 24-word recovery phrase,
/// kept so Settings can show it again after the master password. Sealed with a key derived from the vault's local key,
/// so it opens only while the vault is open; it is device-local like `app-password.json` and never synced.
///
/// Format: `LGKRW` 0x01 | salt 16 | nonce 12 | AES-256-GCM(phrase UTF-8) with the 6-byte header as AAD.
/// Key: HKDF-SHA256(local key, salt, "localgatekeys|recovery-words|v1").
public enum RecoveryWords {
    static let magic: [UInt8] = Array("LGKRW".utf8) + [1]
    static let info = Array("localgatekeys|recovery-words|v1".utf8)
    static let saltCount = 16
    static let nonceCount = 12

    public static func seal(localKey: [UInt8], phrase: String, random: any RandomSource) throws -> [UInt8] {
        guard localKey.count == 32 else { throw RecoveryPhraseError("Invalid key-wrapping parameters") }
        let salt = random.bytes(count: saltCount), nonce = random.bytes(count: nonceCount)
        var key = CryptoBox.hkdf(ikm: localKey, salt: salt, info: info, length: 32)
        var plain = Array(phrase.utf8)
        defer {
            for i in key.indices { key[i] = 0 }
            for i in plain.indices { plain[i] = 0 }
        }
        let sealed = try CryptoBox.sealGCM(key: key, nonce: nonce, plaintext: plain, aad: magic)
        return magic + salt + nonce + sealed
    }

    /// The phrase, or nil when `bytes` is damaged or was sealed with another key.
    public static func open(localKey: [UInt8], bytes: [UInt8]) -> String? {
        let head = magic.count, body = magic.count + saltCount + nonceCount
        guard localKey.count == 32, bytes.count >= body + 16, Array(bytes[0..<head]) == magic else { return nil }
        let salt = Array(bytes[head..<(head + saltCount)])
        let nonce = Array(bytes[(head + saltCount)..<body])
        var key = CryptoBox.hkdf(ikm: localKey, salt: salt, info: info, length: 32)
        defer { for i in key.indices { key[i] = 0 } }
        guard var plain = try? CryptoBox.openGCM(key: key, nonce: nonce, ciphertext: Array(bytes[body...]), aad: magic) else {
            return nil
        }
        defer { for i in plain.indices { plain[i] = 0 } }
        return String(decoding: plain, as: UTF8.self)
    }
}

extension MasterKeyFile {
    /// Same password wrapper (and factors), a new recovery wrapper from a fresh 24-word phrase: the old phrase stops
    /// opening this file (Android `AppPasswordRecord.withNewPhrase`). The new wrapper is opened once with the new
    /// phrase's entropy and must give `localKey` before it is returned. Nothing is written.
    public func withNewPhrase(localKey: [UInt8], random: any RandomSource) throws -> (file: MasterKeyFile, phrase: String) {
        guard localKey.count == 32 else { throw RecoveryPhraseError("Invalid key-wrapping parameters") }
        var entropy = Data(random.bytes(count: 32))
        defer { entropy.resetBytes(in: 0..<entropy.count) }
        let phrase = try BIP39.phrase(entropy: entropy)
        let wrapper = try RecoveryWrapper.seal(localKey: localKey, entropy: entropy, random: random)
        var back = try RecoveryWrapper.open(wrapper, entropy: entropy)
        defer { for i in back.indices { back[i] = 0 } }
        var diff: UInt8 = back.count == localKey.count ? 0 : 1
        for (a, b) in zip(back, localKey) { diff |= a ^ b }
        guard diff == 0 else { throw MasterKeyError.corrupt }
        var out = self
        out.recovery = wrapper
        return (out, phrase)
    }
}
