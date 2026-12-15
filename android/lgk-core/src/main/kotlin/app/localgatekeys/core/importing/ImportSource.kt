package app.localgatekeys.core.importing

/**
 * The import sources the apps understand; [raw] values match the iPhone/Mac `ImportFormat` (vectors use them).
 * Android reads every one of them ([supported]), as the PC and the iPhone do.
 */
enum class ImportFormat(val raw: String, val label: String) {
    APPLE_CSV("appleCSV", "Safari passwords CSV"),
    CHROME("chrome", "Chrome / Edge / Brave passwords CSV"),
    FIREFOX("firefox", "Firefox logins CSV"),
    BITWARDEN("bitwarden", "Bitwarden JSON"),
    BITWARDEN_ENCRYPTED("bitwardenEncrypted", "Bitwarden password-protected JSON"),
    ONE_PASSWORD_1PUX("onePassword1PUX", "1Password export (.1pux)"),
    ONE_PASSWORD_CSV("onePasswordCSV", "1Password CSV"),
    LAST_PASS("lastPass", "LastPass CSV"),
    KEEPASS_KDBX("keePassKDBX", "KeePass 2 database (.kdbx)"),
    KEEPASS_XML("keePassXML", "KeePass 2 XML export"),
    KEEPASS_CSV("keePassCSV", "KeePass / KeePassXC CSV"),
    PROTON_PASS("protonPass", "Proton Pass export (.zip / JSON)"),
    DASHLANE("dashlane", "Dashlane export (.zip of CSV files)"),
    GENERIC("generic", "Generic CSV (choose columns)"),
    CXF("cxf", "Credential Exchange"),
    NORD_PASS("nordPass", "NordPass CSV"),
    KEEPER("keeper", "Keeper export (JSON or CSV)"),
    ENPASS("enpass", "Enpass JSON"),
    ROBO_FORM("roboForm", "RoboForm CSV"),
    ;

    /** Whether this phone can read the format (every format the PC and the iPhone import). */
    val supported: Boolean get() = this in SUPPORTED

    /** The format asks for the file's password before it is read. */
    val needsPassword: Boolean get() = this == BITWARDEN_ENCRYPTED || this == KEEPASS_KDBX

    /** The format can also be opened with a key file (instead of, or as well as, the password), as on the PC. */
    val acceptsKeyFile: Boolean get() = this == KEEPASS_KDBX

    companion object {
        private val SUPPORTED = setOf(
            APPLE_CSV, CHROME, FIREFOX, BITWARDEN, BITWARDEN_ENCRYPTED, ONE_PASSWORD_1PUX, ONE_PASSWORD_CSV, LAST_PASS, KEEPASS_KDBX,
            KEEPASS_XML, KEEPASS_CSV, PROTON_PASS, DASHLANE, GENERIC, CXF, NORD_PASS, KEEPER, ENPASS, ROBO_FORM,
        )

        fun fromRaw(raw: String): ImportFormat? = entries.firstOrNull { it.raw == raw }
    }
}

/** Column indices chosen for a CSV the app does not recognise. */
data class GenericCsvMapping(
    val title: Int? = null,
    val url: Int? = null,
    val username: Int? = null,
    val password: Int? = null,
    val notes: Int? = null,
    val totp: Int? = null,
)

/**
 * [password] opens an encrypted export and [keyFile] (a KeePass key file's bytes) a KeePass database that uses one;
 * both are used once and never stored. toString never shows them.
 */
class ImportOptions(val password: String? = null, val mapping: GenericCsvMapping? = null, val keyFile: ByteArray? = null) {
    override fun toString(): String =
        "ImportOptions(password=${if (password == null) "none" else "set"}, keyFile=${if (keyFile == null) "none" else "set"}, mapping=$mapping)"
}

data class ImportCustomField(val name: String, val value: String, val hidden: Boolean) {
    override fun toString(): String = "ImportCustomField(name=$name, hidden=$hidden)"
}

/**
 * One item parsed from an import source, before it becomes a vault record (the iPhone's `ImportCandidate`, flattened).
 * [totp] is an `otpauth://` URI or "". [card] keys: cardholder, number, expiry (MM/YYYY), cvv, pin, brand; [identity]
 * keys as on Windows (name, given_name, email, ...). [passkey]: a [Kind.PASSKEY]'s vault payload ([CxfImport.PASSKEY_KEYS],
 * the private key included). toString shows no values.
 */
data class ImportCandidate(
    val kind: Kind,
    val title: String,
    val username: String = "",
    val password: String = "",
    val urls: List<String> = emptyList(),
    val notes: String = "",
    val totp: String = "",
    val folder: String = "",
    val tags: List<String> = emptyList(),
    val customFields: List<ImportCustomField> = emptyList(),
    val favourite: Boolean = false,
    val created: Long? = null,
    val modified: Long? = null,
    val sourceRow: Int? = null,
    val card: Map<String, String> = emptyMap(),
    val identity: Map<String, String> = emptyMap(),
    val passkey: Map<String, String> = emptyMap(),
) {
    enum class Kind(val raw: String) { LOGIN("login"), NOTE("note"), CARD("card"), IDENTITY("identity"), PASSKEY("passkey") }

    override fun toString(): String = "ImportCandidate(kind=$kind, row=$sourceRow, fields=${customFields.size})"
}

/**
 * A source item that was not imported, or a note about what was left out (the Windows diagnostics). [message] is
 * English; [code] and [args], when set, let the app show it in the person's language (e.g. [CxfImport.SKIPPED_TYPES]).
 */
data class ImportSkip(val row: Int? = null, val message: String, val code: String? = null, val args: List<String> = emptyList())

data class ImportResult(val candidates: List<ImportCandidate> = emptyList(), val skipped: List<ImportSkip> = emptyList())

/** An import that failed; [message] is the Windows wording (never a value from the file). */
class ImportException(val kind: Kind, val detail: String = "") : Exception(kind.name) {
    enum class Kind { TOO_LARGE, TOO_MANY_ROWS, UNKNOWN_FORMAT, MALFORMED, NEEDS_PASSWORD, WRONG_PASSWORD, UNSUPPORTED }

    override val message: String
        get() = when (kind) {
            Kind.TOO_LARGE -> "Import source exceeds 8 MiB"
            Kind.TOO_MANY_ROWS -> "At most ${Py.thousands(ImportSource.MAX_RECORDS)} records per import"
            Kind.UNKNOWN_FORMAT -> "The file could not be recognised as a password-manager export; it may be damaged."
            Kind.MALFORMED, Kind.UNSUPPORTED -> detail
            Kind.NEEDS_PASSWORD -> "This export is password protected"
            Kind.WRONG_PASSWORD -> detail.ifEmpty { "Wrong password or corrupted export (MAC mismatch)" }
        }

    val isWrongPassword: Boolean get() = kind == Kind.WRONG_PASSWORD

    companion object {
        /** A PGP-encrypted Proton Pass export (the app shows its own text for it). */
        const val PROTON_PASS_ENCRYPTED =
            "This Proton Pass export is PGP-encrypted, which LocalGateKeys cannot open. In Proton Pass choose " +
                "Settings > Export, turn off 'Encrypt with PGP' and import the resulting .zip (or export as CSV)."

        fun malformed(m: String) = ImportException(Kind.MALFORMED, m)
    }
}

/** Runs the importer for a format (Windows `load_records`), with the Windows caps. */
object ImportSource {
    const val MAX_SOURCE_BYTES = 8 * 1024 * 1024

    /** The largest file the phone opens at all (archives, and the picker's read limit). */
    const val MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
    /** Records per import: the vault limit (owner decisions 2026-11-19); a CSV with more rows stops at the same cap. */
    const val MAX_RECORDS = 20_000
    const val MAX_DIAGNOSTICS = 50

    fun candidates(data: ByteArray, format: ImportFormat, options: ImportOptions = ImportOptions()): ImportResult {
        if (data.size > MAX_ARCHIVE_BYTES) throw ImportException.malformed("Import source exceeds 64 MiB")
        val result = when (format) {
            ImportFormat.APPLE_CSV, ImportFormat.CHROME, ImportFormat.FIREFOX -> BrowserCsv.load(data)
            ImportFormat.BITWARDEN -> BitwardenJson.candidates(data, options)
            ImportFormat.BITWARDEN_ENCRYPTED -> BitwardenEncrypted.candidates(data, options)
            ImportFormat.ONE_PASSWORD_1PUX -> OnePassword1pux.candidates(data)
            ImportFormat.ONE_PASSWORD_CSV -> OnePasswordCsv.candidates(data)
            ImportFormat.LAST_PASS -> LastPassCsv.candidates(data)
            ImportFormat.KEEPASS_KDBX -> Kdbx.candidates(data, options)
            ImportFormat.KEEPASS_XML -> KeePassXml.candidates(data)
            ImportFormat.KEEPASS_CSV -> KeePassCsv.candidates(data)
            ImportFormat.PROTON_PASS -> ProtonPass.candidates(data)
            ImportFormat.DASHLANE -> Dashlane.candidates(data)
            ImportFormat.GENERIC -> GenericCsv.candidates(data, options)
            ImportFormat.CXF -> CxfImport.candidates(data)
            ImportFormat.NORD_PASS -> NordPassCsv.candidates(data)
            ImportFormat.KEEPER -> KeeperImport.candidates(data)
            ImportFormat.ENPASS -> EnpassJson.candidates(data)
            ImportFormat.ROBO_FORM -> RoboFormCsv.candidates(data)
        }
        return result.copy(skipped = capDiagnostics(result.skipped))
    }

    internal fun capDiagnostics(list: List<ImportSkip>): List<ImportSkip> {
        if (list.size <= MAX_DIAGNOSTICS) return list
        val extra = list.size - MAX_DIAGNOSTICS
        return list.take(MAX_DIAGNOSTICS) + ImportSkip(message = "...and ${Py.thousands(extra)} more ${if (extra == 1) "message" else "messages"}.")
    }
}
