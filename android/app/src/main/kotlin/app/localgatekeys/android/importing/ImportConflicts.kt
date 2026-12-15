package app.localgatekeys.android.importing

import app.localgatekeys.core.importing.ImportFormat
import app.localgatekeys.core.json.JsonValue

/** What the person chose for a group of logins with different passwords (spec 2026-11-21 rule 5). */
enum class ConflictDecision { PICK, KEEP_BOTH, SKIP }

/**
 * One distinct password of a conflict group: [vault] when it is the vault entry's current password, [rowIds] the import
 * rows that carry it (file order), [date] (Unix seconds) the newest of their dates, null when none has one. toString
 * leaves the password out.
 */
data class ConflictOption(val password: String, val vault: Boolean, val rowIds: List<Int>, val date: Long?) {
    /** `••••••••` and the last 4 characters (all dots for a password of 4 or fewer). */
    val masked: String
        get() {
            val n = password.codePointCount(0, password.length)
            return MASK + if (n > 4) password.substring(password.offsetByCodePoints(0, n - 4)) else ""
        }

    override fun toString(): String = "ConflictOption(vault=$vault, rows=$rowIds, date=$date)"

    companion object {
        const val MASK = "••••••••"
    }
}

/**
 * Logins of one review with the same site and username but different passwords (rule 1), with the live vault entry
 * that has them, if any. [options] are ordered vault first, then file order; [picked] indexes them. [decided] turns
 * true once the person chose here (the list's check mark). toString shows no values.
 */
data class ImportConflict(
    val id: Int,
    val origin: String,
    val username: String,
    val title: String,
    val targetId: String?,
    val targetRecord: JsonValue?,
    val rowIds: List<Int>,
    val options: List<ConflictOption>,
    val defaultPick: Int,
    val decision: ConflictDecision = ConflictDecision.PICK,
    val picked: Int = defaultPick,
    val decided: Boolean = false,
) {
    val hasVault: Boolean get() = targetId != null

    /** Skip is offered only when the vault has the login. */
    val choices: List<ConflictDecision>
        get() = if (hasVault) ConflictDecision.entries else listOf(ConflictDecision.PICK, ConflictDecision.KEEP_BOTH)

    override fun toString(): String =
        "ImportConflict(id=$id, rows=$rowIds, options=${options.size}, vault=$hasVault, decision=$decision, picked=$picked)"

    companion object {
        /**
         * Rule 4: the option with the newest date; on a tie (or all undated) the vault's password when it is among them,
         * else the first in file order.
         */
        fun defaultPick(options: List<ConflictOption>): Int {
            if (options.isEmpty()) return 0
            val newest = options.maxOf { it.date ?: Long.MIN_VALUE }
            val tied = options.indices.filter { (options[it].date ?: Long.MIN_VALUE) == newest }
            if (tied.size == 1) return tied[0]
            return tied.firstOrNull { options[it].vault } ?: tied.minBy { options[it].rowIds.firstOrNull() ?: Int.MAX_VALUE }
        }
    }
}

/** Where an import came from: the `from-<slug>` tag (rule 6) and the app name shown as an option's source. */
object ImportProvenance {
    fun slug(format: ImportFormat?): String? = when (format) {
        null -> null
        ImportFormat.APPLE_CSV -> "safari"
        ImportFormat.CHROME -> "chrome"
        ImportFormat.FIREFOX -> "firefox"
        ImportFormat.BITWARDEN, ImportFormat.BITWARDEN_ENCRYPTED -> "bitwarden"
        ImportFormat.ONE_PASSWORD_1PUX, ImportFormat.ONE_PASSWORD_CSV -> "1password"
        ImportFormat.LAST_PASS -> "lastpass"
        ImportFormat.KEEPASS_KDBX, ImportFormat.KEEPASS_XML, ImportFormat.KEEPASS_CSV -> "keepass"
        ImportFormat.PROTON_PASS -> "protonpass"
        ImportFormat.DASHLANE -> "dashlane"
        ImportFormat.GENERIC -> "csv"
        ImportFormat.CXF -> "apple-passwords"
        ImportFormat.NORD_PASS -> "nordpass"
        ImportFormat.KEEPER -> "keeper"
        ImportFormat.ENPASS -> "enpass"
        ImportFormat.ROBO_FORM -> "roboform"
    }

    fun tag(format: ImportFormat?): String? = slug(format)?.let { "from-$it" }

    /** The source app's name (a brand, never translated). */
    fun appName(format: ImportFormat?): String = when (format) {
        null, ImportFormat.GENERIC -> "CSV"
        ImportFormat.APPLE_CSV -> "Safari"
        ImportFormat.CHROME -> "Chrome"
        ImportFormat.FIREFOX -> "Firefox"
        ImportFormat.BITWARDEN, ImportFormat.BITWARDEN_ENCRYPTED -> "Bitwarden"
        ImportFormat.ONE_PASSWORD_1PUX, ImportFormat.ONE_PASSWORD_CSV -> "1Password"
        ImportFormat.LAST_PASS -> "LastPass"
        ImportFormat.KEEPASS_KDBX, ImportFormat.KEEPASS_XML, ImportFormat.KEEPASS_CSV -> "KeePass"
        ImportFormat.PROTON_PASS -> "Proton Pass"
        ImportFormat.DASHLANE -> "Dashlane"
        ImportFormat.CXF -> "Apple Passwords"
        ImportFormat.NORD_PASS -> "NordPass"
        ImportFormat.KEEPER -> "Keeper"
        ImportFormat.ENPASS -> "Enpass"
        ImportFormat.ROBO_FORM -> "RoboForm"
    }

    /** [tags] with [tag] added when it fits (20 tags, 40 characters); never fails, never drops a tag. */
    fun withTag(tags: List<String>, tag: String?): List<String> {
        if (tag == null || tag in tags || tags.size >= ImportReview.MAX_TAGS || tag.length > ImportReview.MAX_TAG_LENGTH) return tags
        return tags + tag
    }
}
