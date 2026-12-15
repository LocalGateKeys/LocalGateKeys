package app.localgatekeys.core.importing

/** A login record with its credentials (the Swift `ImportRecord(kind: "login", ...)` initialiser). */
internal fun loginRecord(
    title: String,
    username: String,
    password: String,
    url: String,
    notes: String,
    totp: String,
    folder: String = "",
    favourite: Boolean = false,
    created: Long? = null,
    modified: Long? = null,
    row: Int? = null,
): ImportRecord {
    val r = ImportRecord(kind = "login", title = title, notes = notes, folder = folder, favourite = favourite, created = created, modified = modified, row = row)
    r.username = username
    r.password = password
    if (url.isNotEmpty()) r.urls.add(url)
    r.totp = totp
    return r
}

/** LastPass CSV (`url,username,password,totp,extra,name,grouping,fav`), templated secure notes included. */
internal object LastPassCsv {
    const val SECURE_NOTE_URL = "http://sn"
    private val CARD_FIELDS = mapOf(
        "name on card" to "cardholder", "number" to "number", "security code" to "cvv",
        "expiration date" to "expiry", "type" to "brand", "pin" to "pin",
    )
    private val ADDRESS_FIELDS = mapOf(
        "first name" to "given_name", "middle name" to "middle_name", "last name" to "family_name", "company" to "company",
        "address 1" to "address_line1", "address 2" to "address_line2", "city / town" to "city", "state" to "state",
        "zip / postal code" to "postal_code", "country" to "country", "email address" to "email", "phone" to "phone",
        "mobile phone" to "phone", "username" to "username",
    )

    data class SecureNote(val type: String, val fields: List<Pair<String, String>>, val notes: String)

    /** Windows `parse_secure_note`: (type, fields in order, free notes). */
    fun parseSecureNote(extra: String): SecureNote {
        val lines = Py.splitlines(extra)
        val first = lines.firstOrNull()
        if (first == null || !first.startsWith("NoteType:")) return SecureNote("", emptyList(), extra)
        val type = Py.strip(first.substring("NoteType:".length))
        val fields = ArrayList<Pair<String, String>>()
        val notes = ArrayList<String>()
        var inNotes = false
        for (line in lines.drop(1)) {
            if (inNotes) { notes.add(line); continue }
            if (line.startsWith("Notes:")) {
                inNotes = true
                val remainder = line.substring("Notes:".length)
                if (remainder.isNotEmpty()) notes.add(remainder)
                continue
            }
            val p = Py.partition(line, ':')
            if (p != null) {
                val k = Py.strip(p.first)
                val i = fields.indexOfFirst { it.first == k }
                if (i >= 0) fields[i] = k to p.second else fields.add(k to p.second)
            } else if (Py.strip(line).isNotEmpty()) {
                notes.add(line)
            }
        }
        return SecureNote(type, fields, notes.joinToString("\n"))
    }

    private fun noteRecord(title: String, extra: String, folder: String, favourite: Boolean, number: Int): ImportRecord {
        val (type, fields, notes) = parseSecureNote(extra)
        val kind = Py.casefold(type)
        if (kind == "address") {
            val r = ImportRecord(kind = "identity", title = title, notes = notes, folder = folder, favourite = favourite, row = number)
            for ((key, value) in fields) {
                val target = ADDRESS_FIELDS[Py.casefold(key)]
                if (target == "username") continue
                if (target != null && value.isNotEmpty() && r.identity[target].isNullOrEmpty()) r.identity[target] = value
            }
            val name = Py.split(listOf("given_name", "middle_name", "family_name").joinToString(" ") { r.identity[it] ?: "" })
            if (name.isNotEmpty()) r.identity["name"] = name.joinToString(" ")
            for ((key, value) in fields) {
                if (ADDRESS_FIELDS[Py.casefold(key)] == null && value.isNotEmpty() && Py.casefold(key) !in setOf("language", "title")) {
                    r.addField(key, value)
                }
            }
            return r
        }
        if (kind == "credit card") {
            val r = ImportRecord(kind = "card", title = title, notes = notes, folder = folder, favourite = favourite, row = number)
            for ((key, raw) in fields) {
                var target = CARD_FIELDS[Py.casefold(key)]
                var value = raw
                if (target == "expiry") {
                    val parsed = ImportRules.cardExpiry(raw)
                    if (parsed.isEmpty()) target = null else value = parsed
                }
                if (target != null && value.isNotEmpty() && r.card[target].isNullOrEmpty()) {
                    r.card[target] = Py.strip(value)
                } else if (value.isNotEmpty() && Py.casefold(key) != "language") {
                    val hidden = listOf("number", "code", "pin").any { Py.casefold(key).contains(it) }
                    r.addField(key, value, hidden)
                }
            }
            return r
        }
        if (type.isNotEmpty()) {
            val r = ImportRecord(kind = "note", title = title, notes = notes, folder = folder, favourite = favourite, row = number)
            r.addField("LastPass note type", type)
            for ((key, value) in fields) {
                if (value.isEmpty() || Py.casefold(key) == "language") continue
                val hidden = listOf("password", "pin", "secret", "number", "code", "key").any { Py.casefold(key).contains(it) }
                r.addField(key, value, hidden)
            }
            return r
        }
        return ImportRecord(kind = "note", title = title, notes = extra, folder = folder, favourite = favourite, row = number)
    }

    fun candidates(data: ByteArray): ImportResult {
        val (_, rows) = CsvTable.read(ImportText.text(data))
        val records = ArrayList<ImportRecord>()
        for (row in rows) {
            val url = Py.strip(row.pick("url"))
            val name = row.pick("name")
            val folder = row.pick("grouping").replace("\\", "/")
            val favourite = ImportRules.truthy(row.pick("fav"))
            val extra = row.pick("extra")
            if (Py.casefold(url) == SECURE_NOTE_URL || (url.isEmpty() && row.pick("username").isEmpty() && row.pick("password").isEmpty())) {
                records.add(noteRecord(name, extra, folder, favourite, row.number))
                continue
            }
            records.add(
                loginRecord(
                    name.ifEmpty { url }, row.pick("username"), row.pick("password"), url, extra,
                    ImportRules.totpUri(row.pick("totp"), name), folder, favourite, row = row.number,
                ),
            )
        }
        return ImportRules.result(records, emptyList())
    }
}

/** 1Password 8 CSV (1Password 7 column names accepted too). */
internal object OnePasswordCsv {
    fun candidates(data: ByteArray): ImportResult {
        val (_, rows) = CsvTable.read(ImportText.text(data))
        val records = ArrayList<ImportRecord>()
        for (row in rows) {
            val title = row.pick("title")
            val url = row.pick("url", "website", "urls")
            val username = row.pick("username")
            val password = row.pick("password")
            val notes = row.pick("notes", "notesplain")
            val r = if (url.isEmpty() && username.isEmpty() && password.isEmpty()) {
                ImportRecord(kind = "note", title = title, notes = notes, row = row.number)
            } else {
                loginRecord(
                    title.ifEmpty { url }, username, password, url, notes,
                    ImportRules.totpUri(row.pick("otpauth", "one-time password", "totp"), title), row = row.number,
                )
            }
            r.favourite = ImportRules.truthy(row.pick("favorite"))
            if (ImportRules.truthy(row.pick("archived"))) r.folder = "Archive"
            r.tags = row.pick("tags").replace(";", ",").split(",").map { Py.strip(it) }.filter { it.isNotEmpty() }
            records.add(r)
            ImportRules.checkCount(records.size)
        }
        return ImportRules.result(records, emptyList())
    }
}

/** KeePass 2 (`Account,Login Name,...`) and KeePassXC (`Group,Title,...`) CSV exports. */
internal object KeePassCsv {
    /** Windows `strip_root_group`. */
    fun stripRootGroup(group: String): String {
        val parts = group.replace("\\", "/").split("/").filter { Py.strip(it).isNotEmpty() }.toMutableList()
        if (parts.isNotEmpty() && Py.casefold(parts[0]) in setOf("root", "database", "passwords")) parts.removeAt(0)
        return parts.joinToString("/")
    }

    fun candidates(data: ByteArray): ImportResult {
        val (_, rows) = CsvTable.read(ImportText.text(data))
        val records = ArrayList<ImportRecord>()
        for (row in rows) {
            val title = row.pick("title", "account")
            val url = row.pick("url", "web site")
            val username = row.pick("username", "login name")
            val password = row.pick("password")
            val notes = row.pick("notes", "comments")
            val folder = stripRootGroup(row.pick("group"))
            if (url.isEmpty() && username.isEmpty() && password.isEmpty()) {
                records.add(ImportRecord(kind = "note", title = title, notes = notes, folder = folder, row = row.number))
                continue
            }
            records.add(
                loginRecord(
                    title.ifEmpty { url }, username, password, url, notes, ImportRules.totpUri(row.pick("totp", "otp"), title), folder,
                    created = ImportTime.parse(row.pick("created")), modified = ImportTime.parse(row.pick("last modified")), row = row.number,
                ),
            )
        }
        return ImportRules.result(records, emptyList())
    }
}
