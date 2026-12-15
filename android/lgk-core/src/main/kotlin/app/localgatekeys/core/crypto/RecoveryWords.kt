package app.localgatekeys.core.crypto

import app.localgatekeys.core.primitives.CryptoBox
import app.localgatekeys.core.primitives.CryptoBoxException
import app.localgatekeys.core.primitives.RandomSource

/**
 * `recovery-words.bin` (owner decision 2026-11-27): this device's 24-word recovery phrase, kept so Settings can show it
 * again after the master password. Sealed with a key derived from the vault's local key, so it opens only while the
 * vault is open; it is device-local like `app-password.bin` and never synced or backed up.
 *
 * Format: `LGKRW` 0x01 | salt 16 | nonce 12 | AES-256-GCM(phrase UTF-8) with the 6-byte header as AAD.
 * Key: HKDF-SHA256(local key, salt, "localgatekeys|recovery-words|v1").
 */
object RecoveryWords {
    private val MAGIC = byteArrayOf('L'.code.toByte(), 'G'.code.toByte(), 'K'.code.toByte(), 'R'.code.toByte(), 'W'.code.toByte(), 1)
    private val INFO = "localgatekeys|recovery-words|v1".toByteArray(Charsets.US_ASCII)
    private const val SALT = 16
    private const val NONCE = 12

    fun seal(localKey: ByteArray, phrase: String, random: RandomSource): ByteArray {
        require(localKey.size == 32) { "local key must be 32 bytes" }
        val salt = random.bytes(SALT)
        val nonce = random.bytes(NONCE)
        val key = CryptoBox.hkdf(localKey, salt, INFO, 32)
        val plain = phrase.toByteArray(Charsets.UTF_8)
        try {
            return MAGIC + salt + nonce + CryptoBox.sealGcm(key, nonce, plain, MAGIC)
        } finally {
            key.fill(0); plain.fill(0)
        }
    }

    /** The phrase, or null when [bytes] is damaged or was sealed with another key. */
    fun open(localKey: ByteArray, bytes: ByteArray): String? {
        if (localKey.size != 32 || bytes.size < MAGIC.size + SALT + NONCE + 16) return null
        if (!bytes.copyOf(MAGIC.size).contentEquals(MAGIC)) return null
        val salt = bytes.copyOfRange(MAGIC.size, MAGIC.size + SALT)
        val nonce = bytes.copyOfRange(MAGIC.size + SALT, MAGIC.size + SALT + NONCE)
        val key = CryptoBox.hkdf(localKey, salt, INFO, 32)
        try {
            val plain = CryptoBox.openGcm(key, nonce, bytes.copyOfRange(MAGIC.size + SALT + NONCE, bytes.size), MAGIC)
            try { return String(plain, Charsets.UTF_8) } finally { plain.fill(0) }
        } catch (e: CryptoBoxException) {
            return null
        } finally {
            key.fill(0)
        }
    }
}
