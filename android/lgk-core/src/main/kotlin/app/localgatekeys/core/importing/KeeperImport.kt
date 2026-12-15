package app.localgatekeys.core.importing

/**
 * Keeper exports: the JSON export (`records` list) and the header-less CSV export
 * (`folder,title,login,password,url,notes,shared folder` then custom fields as name/value pairs).
 * Port of Windows `importers/keeper.py` (via Swift `KeeperImport`); the one-time password is the `TFC:Keeper`
 * (or `$oneTimeCode`) field.
 */
internal object KeeperImport {
    const val TOTP_FIELD = "TFC:Keeper"
    const val TOTP_NOTE_FIELD = "One-time password (otpauth)"
    private val HEADER_WORDS = setOf(
        "password", "pass", "pwd", "url", "website", "web site", "username", "user name",
        "login", "login name", "title", "name", "notes", "note", "folder", "group",
    )
    private val HIDDEN_PREFIXES = listOf("\$secret", "\$pinCode", "\$password")
    private val SPACE = setOf(0xFEFF, ' '.code, '\t'.code, '\r'.code, '\n'.code)

    fun candidates(data: ByteArray): ImportResult {
        val text = ImportText.text(data)
        if (Py.lstrip(text, SPACE).startsWith("{")) return json(text)
        return csv(text)
    }

    private fun folderPath(vararg parts: String): String {
        val out = ArrayList<String>()
        for (part in parts) out.addAll(part.replace("\\", "/").split("/").filter { Py.strip(it).isNotEmpty() })
        return out.joinToString("/")
    }

    private fun readRows(text: String): List<List<String>> {
        if (text.contains('\u0000')) throw ImportException.malformed("CSV contains null characters")
        val reader = CsvTable.Reader(text, ','.code)
        val out = ArrayList<List<String>>()
        while (true) {
            val row = reader.next() ?: break
            if (row.isEmpty() || row.all { Py.strip(it).isEmpty() }) continue
            out.add(row)
        }
        ImportRules.checkCount(out.size)
        return out
    }

    /** Windows `looks_like_keeper_csv`: no header row, at least six cells per row, a URL (or nothing) in the fifth. */
    fun looksLikeCsv(text: String): Boolean {
        val rows = try {
            readRows(text)
        } catch (e: ImportException) {
            return false
        }
        val first = rows.firstOrNull() ?: return false
        if (first.any { CsvTable.normalizeHeader(it) in HEADER_WORDS }) return false
        for (row in rows.take(200)) {
            if (row.size < 6) return false
            val url = Py.strip(row[4])
            if (url.isNotEmpty() && !url.contains("://") && !url.contains(".")) return false
        }
        return true
    }

    private fun record(title: String, username: String, password: String, url: String, notes: String, folder: String, number: Int): ImportRecord {
        if (url.isNotEmpty() || username.isNotEmpty() || password.isNotEmpty()) {
            return loginRecord(title.ifEmpty { url }, username, password, url, notes, "", folder, row = number)
        }
        return ImportRecord(kind = "note", title = title, notes = notes, folder = folder, row = number)
    }

    private fun applyTotp(record: ImportRecord, secret: String) {
        val uri = ImportRules.totpUri(secret, record.title)
        if (uri.isEmpty()) return
        if (record.kind == "login") record.totp = uri else record.addField(TOTP_NOTE_FIELD, uri, hidden = true)
    }

    private fun csv(text: String): ImportResult {
        val records = ArrayList<ImportRecord>()
        for ((i, row) in readRows(text).withIndex()) {
            val cells = if (row.size < 7) row + List(7 - row.size) { "" } else row
            val own = folderPath(cells[0])
            val r = record(cells[1], cells[2], cells[3], Py.strip(cells[4]), cells[5], own.ifEmpty { folderPath(cells[6]) }, i + 1)
            var totp = ""
            var index = 7
            while (index < cells.size) {
                val name = cells[index]
                val value = if (index + 1 < cells.size) cells[index + 1] else ""
                index += 2
                if (name == TOTP_FIELD && totp.isEmpty()) {
                    totp = value
                    continue
                }
                r.addField(name.ifEmpty { "Field" }, value)
            }
            applyTotp(r, totp)
            records.add(r)
        }
        return ImportRules.result(records, emptyList())
    }

    /** A custom field value: text and numbers as they are, a list joined with ", ", objects skipped. */
    private fun fieldText(value: PyJson): String {
        if (value is PyJson.Arr) return value.items.map { PyJson.scalarText(it) }.filter { it.isNotEmpty() }.joinToString(", ")
        return PyJson.scalarText(value)
    }

    /** `$text:Security question:1` -> `Security question`; `$email::1` -> `email`. */
    private fun fieldName(key: String): String {
        if (!key.startsWith("$")) return key
        val parts = key.substring(1).split(":")
        return if (parts.size > 1 && parts[1].isNotEmpty()) parts[1] else parts[0]
    }

    private fun jsonFolder(value: PyJson?): String {
        for (entry in value?.list ?: emptyList()) {
            if (!entry.isObject) continue
            val path = folderPath(PyJson.scalarText(entry["shared_folder"]), PyJson.scalarText(entry["folder"]))
            if (path.isNotEmpty()) return path
        }
        return ""
    }

    private fun json(text: String): ImportResult {
        val doc = try {
            PyJson.parse(text)
        } catch (e: Exception) {
            throw ImportException.malformed("The file looks like JSON but could not be parsed")
        }
        val list = doc["records"]
        if (!doc.isObject || list == null || !list.isList) throw ImportException(ImportException.Kind.UNKNOWN_FORMAT)
        val items = list.list
        ImportRules.checkCount(items.size)
        val records = ArrayList<ImportRecord>()
        for ((i, item) in items.withIndex()) {
            if (!item.isObject) continue
            val r = record(
                PyJson.scalarText(item["title"]), PyJson.scalarText(item["login"]), PyJson.scalarText(item["password"]),
                Py.strip(PyJson.scalarText(item["login_url"])), PyJson.scalarText(item["notes"]), jsonFolder(item["folders"]), i + 1,
            )
            var totp = ""
            val custom = item["custom_fields"]
            if (custom is PyJson.Obj) {
                val order = ArrayList<String>()
                val values = HashMap<String, PyJson>()
                for ((key, value) in custom.pairs) {
                    if (key !in values) order.add(key)
                    values[key] = value
                }
                for (key in order) {
                    val value = fieldText(values[key] ?: PyJson.Null)
                    if (value.isEmpty()) continue
                    if ((key == TOTP_FIELD || key.startsWith("\$oneTimeCode")) && totp.isEmpty()) {
                        totp = value
                        continue
                    }
                    val name = fieldName(key)
                    r.addField(name.ifEmpty { "Field" }, value, hidden = HIDDEN_PREFIXES.any { key.startsWith(it) })
                }
            }
            applyTotp(r, totp)
            records.add(r)
        }
        return ImportRules.result(records, emptyList())
    }
}
