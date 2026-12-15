package app.localgatekeys.android.vault

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import app.localgatekeys.android.settings.KeyValueStore
import app.localgatekeys.core.primitives.Hex
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey

/**
 * The persisted wrong-try throttle of one 2FA key id: how many wrong tries since its last success, and the wall-clock
 * moment (milliseconds since the epoch, 0: none) before which no try is allowed.
 */
data class TotpThrottleRecord(val failures: Int, val lockedUntilWallMillis: Long)

/** What [TotpThrottleStore.read] found for a key id. */
sealed class TotpThrottleRead {
    /** No record: a fresh throttle. */
    object Missing : TotpThrottleRead()

    /** A record that cannot be read or fails its integrity check. */
    object Damaged : TotpThrottleRead()

    data class Found(val record: TotpThrottleRecord) : TotpThrottleRead()
}

/** Where [TotpLockState] keeps each key id's throttle across process restarts. */
interface TotpThrottleStore {
    fun read(keyId: String): TotpThrottleRead
    fun write(keyId: String, record: TotpThrottleRecord)
    fun delete(keyId: String)
}

/** A keyed MAC (HMAC-SHA256); null when its key cannot be used now. */
fun interface RecordMac {
    fun mac(data: ByteArray): ByteArray?
}

/**
 * [TotpThrottleStore] over a private [KeyValueStore] (`totp_throttle` SharedPreferences on the phone: app-private,
 * excluded from backup, readable while the vault is locked).
 *
 * The 2FA key id is a random id stored in the vault's lock record; it never depends on a password or code that was
 * tried. Each record is filed under the first 16 bytes of `MAC("name" | key id)`, so the file does not list the vault's
 * key ids, and holds `v1:<failures>:<lockedUntil>:<MAC("v1" | name | failures | lockedUntil)>`, so a record edited,
 * forged or copied to another key id's name fails its check. Writes are durable (on disk when the call returns);
 * a write that fails leaves the in-memory throttle in force.
 */
class SealedTotpThrottleStore(private val store: KeyValueStore, private val mac: RecordMac) : TotpThrottleStore {

    private fun name(keyId: String): String? {
        val m = mac.mac("name|$keyId".toByteArray(Charsets.UTF_8)) ?: return null
        return PREFIX + Hex.lower(m.copyOf(16))
    }

    private fun tag(name: String, failures: Int, until: Long): ByteArray? =
        mac.mac("v1|$name|$failures|$until".toByteArray(Charsets.UTF_8))

    override fun read(keyId: String): TotpThrottleRead {
        // No usable MAC key: the record cannot be found or checked, so it counts as damaged, never as absent.
        val name = name(keyId) ?: return TotpThrottleRead.Damaged
        val raw = store.getString(name) ?: return TotpThrottleRead.Missing
        val parts = raw.split(':')
        if (parts.size != 4 || parts[0] != "v1") return TotpThrottleRead.Damaged
        val failures = parts[1].toIntOrNull()
        val until = parts[2].toLongOrNull()
        if (failures == null || until == null || failures < 0 || until < 0) return TotpThrottleRead.Damaged
        val stored = try { Hex.decode(parts[3]) } catch (e: Exception) { return TotpThrottleRead.Damaged }
        val expected = tag(name, failures, until) ?: return TotpThrottleRead.Damaged
        if (!MessageDigest.isEqual(stored, expected)) return TotpThrottleRead.Damaged
        return TotpThrottleRead.Found(TotpThrottleRecord(failures, until))
    }

    override fun write(keyId: String, record: TotpThrottleRecord) {
        val name = name(keyId) ?: return
        val t = tag(name, record.failures, record.lockedUntilWallMillis) ?: return
        store.putString(name, "v1:${record.failures}:${record.lockedUntilWallMillis}:${Hex.lower(t)}", durable = true)
    }

    override fun delete(keyId: String) {
        val name = name(keyId) ?: return
        store.remove(name, durable = true)
    }

    companion object {
        private const val PREFIX = "totp.throttle."
    }
}

/**
 * HMAC-SHA256 under an Android Keystore key that needs no user authentication (so the throttle is checked while the
 * vault is locked). The key never leaves the Keystore; it is created on first use.
 */
class KeystoreRecordMac(private val alias: String = ALIAS) : RecordMac {
    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore")
        gen.init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN).build())
        return gen.generateKey()
    }

    override fun mac(data: ByteArray): ByteArray? = try {
        Mac.getInstance("HmacSHA256").apply { init(key()) }.doFinal(data)
    } catch (e: Exception) {
        null
    }

    companion object {
        const val ALIAS = "totp-throttle-v1"
    }
}
