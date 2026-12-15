package app.localgatekeys.core.importing

/**
 * Dashlane CSV files (credentials, secure notes, payments, IDs, personal info, legacy single file); the zip of all five
 * is opened through [ZipReader] (Windows `load_dashlane_zip`).
 */
internal object Dashlane {
    private val ID_TYPES = mapOf(
        "card" to "ID card", "passport" to "Passport", "license" to "Driving licence", "driver_license" to "Driving licence",
        "social_security" to "Social security number", "tax_number" to "Tax number",
    )
    private val PERSONAL_MAP = listOf(
        "first name" to "given_name", "middle name" to "middle_name", "last name" to "family_name", "email" to "email",
        "phone number" to "phone", "address" to "address_line1", "country" to "country", "state" to "state", "city" to "city",
        "zip" to "postal_code", "job title" to "job_title", "url" to "website",
    )
    val ZIP_FILES = listOf("credentials.csv", "securenotes.csv", "payments.csv", "ids.csv", "personalinfo.csv")
    const val MAX_ZIP_MEMBER_BYTES = 8 * 1024 * 1024
    private const val CORRUPT = "The Dashlane archive is corrupted or unsupported"
    private val SPACE = setOf(0x20, 0x09, 0x0A, 0x0D, 0x0B, 0x0C)

    /** Windows `classify_header`. */
    fun classify(header: List<String>): String {
        val keys = header.map(CsvTable::normalizeHeader).toSet()
        fun has(vararg s: String) = keys.containsAll(s.toList())
        if (has("cc number", "account name") || has("cc number", "expiration month")) return "payments"
        if (has("first name", "last name", "item name")) return "personal"
        if (has("type", "number", "name", "issue date", "expiration date")) return "ids"
        if (has("title", "password") && keys.any { it in setOf("username2", "otpsecret", "otpurl", "category") }) return "credentials"
        if (keys == setOf("title", "note") || keys == setOf("title", "note", "category")) return "notes"
        if (has("title", "url", "password")) return "credentials"
        return ""
    }

    fun candidates(data: ByteArray): ImportResult {
        val source = ImportText.bounded(data, ImportSource.MAX_ARCHIVE_BYTES)
        if (source.size >= 2 && source[0] == 0x50.toByte() && source[1] == 0x4B.toByte()) return zip(source)
        val records = ArrayList<ImportRecord>()
        val diagnostics = ArrayList<String>()
        load(ImportText.text(source), null, records, diagnostics)
        return ImportRules.result(records, diagnostics)
    }

    /** Windows `_load_text`: one CSV, its layout from the header (unknown columns: credentials, or skipped in a zip). */
    private fun load(text: String, name: String?, records: MutableList<ImportRecord>, diagnostics: MutableList<String>) {
        val (header, rows) = CsvTable.read(text)
        var layout = classify(header)
        if (layout.isEmpty()) {
            if (name != null) { diagnostics.add("$name: columns not recognised; skipped."); return }
            layout = "credentials"
        }
        val offset = records.size
        when (layout) {
            "notes" -> notes(rows, records)
            "payments" -> payments(rows, records)
            "ids" -> ids(rows, records)
            "personal" -> personal(rows, records)
            else -> credentials(rows, records)
        }
        // Row numbers repeat across the files of a zip.
        if (name != null) for (i in offset until records.size) records[i].row = null
    }

    /** Windows `load_dashlane_zip`: every recognised CSV, matched by file name in any folder. */
    private fun zip(source: ByteArray): ImportResult {
        val reader = try {
            ZipReader(source, ImportSource.MAX_ARCHIVE_BYTES, ZipReader.DEFAULT_MAX_ENTRIES)
        } catch (e: ZipReader.ZipException) {
            throw ProtonPass.archiveError(e.failure, CORRUPT)
        }
        val members = HashMap<String, ZipEntry>()
        for (e in reader.entries()) members[Py.casefold(e.name.split('/').last())] = e
        val records = ArrayList<ImportRecord>()
        val diagnostics = ArrayList<String>()
        var found = false
        for (name in ZIP_FILES) {
            val e = members[name] ?: continue
            if (e.uncompressedSize > MAX_ZIP_MEMBER_BYTES || e.isEncrypted || !(e.method == 0 || e.method == 8)) {
                throw ImportException.malformed("$name inside the zip is too large, encrypted or unsupported")
            }
            val raw = try {
                reader.read(e, MAX_ZIP_MEMBER_BYTES)
            } catch (x: ZipReader.ZipException) {
                if (x.failure == ZipReader.Failure.TOO_LARGE) throw ImportException.malformed("$name inside the zip is too large")
                throw ProtonPass.archiveError(x.failure, CORRUPT)
            }
            found = true
            if (raw.any { (it.toInt() and 0xFF) !in SPACE }) {
                load(ImportText.decode(raw), name, records, diagnostics)
                ImportRules.checkCount(records.size)
            }
        }
        if (!found) {
            throw ImportException.malformed("The zip archive does not contain Dashlane CSV files (credentials.csv, securenotes.csv, ...)")
        }
        return ImportRules.result(records, diagnostics)
    }

    private fun credentials(rows: List<CsvRow>, out: MutableList<ImportRecord>) {
        for (row in rows) {
            val title = row.pick("title")
            val note = row.pick("note", "notes")
            val url = row.pick("url")
            val username = row.pick("username", "login", "email")
            val password = row.pick("password")
            if (url.isEmpty() && username.isEmpty() && password.isEmpty()) {
                out.add(ImportRecord(kind = "note", title = title, notes = note, folder = row.pick("category"), row = row.number))
                continue
            }
            val r = loginRecord(
                title.ifEmpty { url }, username, password, url, note, ImportRules.totpUri(row.pick("otpUrl", "otpSecret", "totp"), title),
                row.pick("category"), row = row.number,
            )
            for (extra in listOf("username2", "username3")) {
                val value = row.pick(extra)
                if (value.isNotEmpty() && value != username) r.addField("Alternative username", value)
            }
            out.add(r)
        }
    }

    private fun notes(rows: List<CsvRow>, out: MutableList<ImportRecord>) {
        for (row in rows) {
            out.add(ImportRecord(kind = "note", title = row.pick("title"), notes = row.pick("note", "notes"), folder = row.pick("category"), row = row.number))
        }
    }

    private fun payments(rows: List<CsvRow>, out: MutableList<ImportRecord>) {
        for (row in rows) {
            val kind = Py.casefold(row.pick("type"))
            val named = row.pick("account_name", "name")
            val title = named.ifEmpty { if (kind == "bank") "Bank account" else "Payment card" }
            val r: ImportRecord
            if (kind in setOf("", "credit_card", "payment_card", "card") && row.pick("cc_number").isNotEmpty()) {
                r = ImportRecord(kind = "card", title = title, notes = row.pick("note"), row = row.number)
                r.card.putAll(
                    ImportRecord.cleanCard(
                        linkedMapOf(
                            "cardholder" to row.pick("account_holder"), "number" to row.pick("cc_number"), "cvv" to row.pick("code"),
                            "expiry" to ImportRules.cardExpiry(row.pick("expiration_month"), row.pick("expiration_year")),
                        ),
                    ),
                )
                r.addField("Issuing bank", row.pick("issuing_bank"))
                r.addField("Country", row.pick("country"))
            } else {
                r = ImportRecord(kind = "note", title = title, notes = row.pick("note"), row = row.number)
                r.addField("Dashlane payment type", kind.ifEmpty { "unknown" })
                r.addField("Account holder", row.pick("account_holder"))
                r.addField("Account number", row.pick("account_number"), hidden = true)
                r.addField("Routing number", row.pick("routing_number"), hidden = true)
                r.addField("Card number", row.pick("cc_number"), hidden = true)
                r.addField("Bank", row.pick("issuing_bank"))
                r.addField("Country", row.pick("country"))
            }
            out.add(r)
        }
    }

    private fun ids(rows: List<CsvRow>, out: MutableList<ImportRecord>) {
        for (row in rows) {
            val kind = Py.casefold(row.pick("type"))
            val fallback = Py.capitalize(kind.replace("_", " "))
            val label = ID_TYPES[kind] ?: fallback.ifEmpty { "ID document" }
            val name = row.pick("name")
            val r = ImportRecord(kind = "note", title = if (name.isEmpty()) label else "$label - $name", row = row.number)
            r.addField("Document type", label)
            r.addField("Number", row.pick("number"), hidden = true)
            r.addField("Name", name)
            for ((column, field) in listOf(
                "issue_date" to "Issue date", "expiration_date" to "Expiry date", "place_of_issue" to "Place of issue", "state" to "State",
            )) {
                r.addField(field, row.pick(column))
            }
            out.add(r)
        }
    }

    private fun personal(rows: List<CsvRow>, out: MutableList<ImportRecord>) {
        for (row in rows) {
            val values = LinkedHashMap<String, String>()
            for ((column, target) in PERSONAL_MAP) {
                val v = row.values[column] ?: ""
                if (v.isNotEmpty() && values[target] == null) values[target] = v
            }
            val full = Py.split(listOf("given_name", "middle_name", "family_name").joinToString(" ") { values[it] ?: "" })
            if (full.isNotEmpty()) values["name"] = full.joinToString(" ")
            var title = row.pick("item_name", "title")
            if (title.isEmpty()) title = values["name"] ?: ""
            if (title.isEmpty()) title = Py.capitalize(row.pick("type"))
            if (title.isEmpty()) title = "Personal info"
            val r = ImportRecord(kind = "identity", title = title, row = row.number)
            r.identity.putAll(values)
            for ((column, field) in listOf(
                "date_of_birth" to "Date of birth", "place_of_birth" to "Place of birth", "login" to "Login",
                "address_recipient" to "Recipient", "address_building" to "Building", "address_apartment" to "Apartment",
                "address_floor" to "Floor", "address_door_code" to "Door code",
            )) {
                r.addField(field, row.pick(column), hidden = column == "address_door_code")
            }
            out.add(r)
        }
    }
}
