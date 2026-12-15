package app.localgatekeys.android.backup

import app.localgatekeys.android.R
import app.localgatekeys.android.access.AccessGate
import app.localgatekeys.android.i18n.Txt
import app.localgatekeys.android.vault.TotpState
import app.localgatekeys.core.json.JsonValue
import app.localgatekeys.core.records.Namespace
import app.localgatekeys.core.sync.ItemStore
import app.localgatekeys.core.sync.StoreSnapshot
import app.localgatekeys.core.sync.itemRecords
import app.localgatekeys.core.totp.TotpLock
import java.net.URLEncoder
import java.time.Instant
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext

/**
 * The CSV text of the live website logins (ios VaultExporter.csvText and LGKCore CSVExport): Apple Passwords' layout
 * `Title,URL,Username,Password,Notes,OTPAuth`, RFC 4180 quoting, CRLF after every row. Passkeys cannot go in a CSV.
 * Travel-hidden items and view-only-on-phones logins stay out, as in the CXF export; a 2FA secret behind the 2FA lock
 * goes out only while the codes are unlocked ([unseal] null), otherwise it is left out and [Rows.totpLeftOut] says so.
 */
object CsvExport {
    val HEADER = listOf("Title", "URL", "Username", "Password", "Notes", "OTPAuth")

    class Rows(val text: String, val count: Int, val totpLeftOut: Boolean) {
        override fun toString(): String = "CsvExport.Rows(count=$count)"
    }

    private fun str(v: JsonValue?): String = (v as? JsonValue.Str)?.v ?: ""

    fun build(
        s: StoreSnapshot,
        hidden: Set<String>,
        unseal: (Map<String, JsonValue>) -> String? = { TotpState.secretOf(it) },
    ): Rows {
        class Row(val title: String, val url: String, val username: String, val password: String, val notes: String, val otp: String)
        val rows = ArrayList<Row>()
        var leftOut = false
        for ((id, wrapper) in s.itemRecords) {
            if (s.meta[id]?.deleted == true || id in hidden) continue
            val w = (wrapper as? JsonValue.Obj)?.fields ?: continue
            if (str(w["ns"]) != Namespace.ENTRY.wire) continue
            val r = (w["record"] as? JsonValue.Obj)?.fields ?: continue
            if (str(r["kind"]) != "web" || AccessGate.effective(r).phoneView) continue
            val title = str(r["label"])
            val totp = (r["totp"] as? JsonValue.Obj)?.fields
            val secret = totp?.let { unseal(it) }
            if (totp != null && secret == null && TotpLock.isSealed(totp)) leftOut = true
            rows.add(
                Row(
                    title, str((r["scope"] as? JsonValue.Obj)?.fields?.get("origin")), str(r["username"]), str(r["password"]), str(r["notes"]),
                    if (totp != null && !secret.isNullOrEmpty()) otpauth(totp, secret, title) else "",
                ),
            )
        }
        rows.sortWith(compareBy<Row>({ it.title.lowercase() }, { it.url }, { it.username }))
        val out = StringBuilder(row(HEADER))
        for (r in rows) out.append(row(listOf(inert(r.title), inert(r.url), r.username, r.password, inert(r.notes), r.otp)))
        return Rows(out.toString(), rows.size, leftOut)
    }

    /** As ios VaultExporter.otpauth: the label percent-encoded (unreserved characters kept), then secret, algorithm, digits, period. */
    internal fun otpauth(totp: Map<String, JsonValue>, secret: String, label: String): String {
        val name = URLEncoder.encode(label.ifEmpty { "LocalGateKeys" }, "UTF-8").replace("+", "%20").replace("*", "%2A").replace("%7E", "~")
        val sb = StringBuilder("otpauth://totp/$name?secret=$secret")
        (totp["algorithm"] as? JsonValue.Str)?.let { sb.append("&algorithm=").append(it.v) }
        (totp["digits"] as? JsonValue.Int)?.let { sb.append("&digits=").append(it.v) }
        (totp["period"] as? JsonValue.Int)?.let { sb.append("&period=").append(it.v) }
        return sb.toString()
    }

    /**
     * A free-text cell (title, URL, notes) that starts with `=`, `+`, `-`, `@`, tab or CR gets a leading `'`, so a
     * spreadsheet shows it as text instead of running it as a formula. The username and password stay exact: they
     * must sign in as they are after an import (a phone-number username starts with `+`, a generated password often
     * with a symbol), and the OTPAuth cell always starts with `otpauth://`.
     */
    internal fun inert(s: String): String = if (s.isNotEmpty() && s[0] in FORMULA_STARTS) "'$s" else s

    private const val FORMULA_STARTS = "=+-@\t\r"

    private fun row(fields: List<String>): String = fields.joinToString(",") { field(it) } + "\r\n"

    private fun field(s: String): String =
        if (s.any { it == ',' || it == '"' || it == '\r' || it == '\n' }) "\"" + s.replace("\"", "\"\"") + "\"" else s

    /** The file name the save picker suggests (the iPhone's): `LocalGateKeys-Export-YYYY-MM-DD.csv`. */
    fun fileName(now: Long, zone: java.time.ZoneId = java.time.ZoneId.systemDefault()): String =
        "LocalGateKeys-Export-" + Instant.ofEpochSecond(now).atZone(zone).toLocalDate() + ".csv"
}

/**
 * Settings › Sync & data › Import & Export › Export as CSV: after the warning, the owner check ([confirmOwner], the one
 * the CXF export asks) and only then the vault is read; [make] hands the bytes to the save picker, [written] reports the
 * result and zeroes them. A declined check makes nothing.
 */
class CsvExportFlow(
    private val store: () -> ItemStore,
    private val confirmOwner: suspend () -> Boolean,
    private val io: CoroutineContext,
    private val t: Txt,
    private val hidden: () -> Set<String> = { emptySet() },
) {
    data class State(val working: Boolean = false, val message: String? = null)

    private val _state = MutableStateFlow(State())
    val state: StateFlow<State> = _state.asStateFlow()
    private var pending: ByteArray? = null
    private var note: String? = null

    suspend fun make(): ByteArray? {
        if (_state.value.working) return null
        _state.update { State(working = true) }
        try {
            if (!confirmOwner()) {
                _state.update { it.copy(message = t.s(R.string.cxf_export_declined)) }
                return null
            }
            val rows = withContext(io) { CsvExport.build(store().load(), hidden()) }
            clear()
            note = if (rows.totpLeftOut) t.s(R.string.csv_export_totp_left_out) else null
            return rows.text.toByteArray(Charsets.UTF_8).also { pending = it }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            _state.update { it.copy(message = t.s(R.string.csv_export_failed)) }
        } finally {
            _state.update { it.copy(working = false) }
        }
        return null
    }

    /** The save picker's answer (true written, false failed, null dropped); the bytes are zeroed either way. */
    fun written(ok: Boolean?) {
        clear()
        _state.update {
            when (ok) {
                true -> it.copy(message = listOfNotNull(t.s(R.string.csv_export_saved), note).joinToString("\n"))
                false -> it.copy(message = t.s(R.string.csv_export_failed))
                null -> it.copy(message = null)
            }
        }
    }

    /** The picker closed without a place: nothing written, nothing shown. */
    fun cancelled() {
        clear()
        _state.update { it.copy(message = null) }
    }

    fun clear() {
        pending?.fill(0)
        pending = null
    }

    override fun toString(): String = "CsvExportFlow(state=${_state.value})"
}
