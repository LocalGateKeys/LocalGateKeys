package app.localgatekeys.core.importing

/**
 * Enpass JSON export (`folders` plus `items` with `category` and typed `fields`). Port of Windows `importers/enpass.py`
 * (via Swift `EnpassJSON`): username, e-mail, password, URL and TOTP fields fill the login, other fields become custom
 * fields, trashed items are left out.
 */
internal object EnpassJson {
    const val TOTP_NOTE_FIELD = "One-time password (otpauth)"
    private val HIDDEN_TYPES = setOf("password", "pin", "totp")

    /** Windows `is_enpass_document`: an `items` list whose entries carry a text `category`. */
    fun isDocument(doc: PyJson): Boolean {
        val items = doc["items"] ?: return false
        if (!items.isList) return false
        return items.list.take(50).any { it.isObject && it["category"] is PyJson.Str }
    }

    /** uuid -> folder path (parents first, at most 10 levels). */
    private fun folders(doc: PyJson): Map<String, String> {
        val entries = HashMap<String, Pair<String, String>>()
        val order = ArrayList<String>()
        for (folder in doc["folders"]?.list ?: emptyList()) {
            if (!folder.isObject) continue
            val uuid = (folder["uuid"] as? PyJson.Str)?.v ?: continue
            if (uuid !in entries) order.add(uuid)
            entries[uuid] = PyJson.scalarText(folder["title"]) to PyJson.scalarText(folder["parent_uuid"])
        }
        val paths = HashMap<String, String>()
        for (uuid in order) {
            val parts = ArrayList<String>()
            var current = uuid
            for (i in 0 until 10) {
                val entry = entries[current] ?: break
                if (entry.first.isNotEmpty()) parts.add(0, entry.first)
                current = entry.second
            }
            paths[uuid] = parts.joinToString("/")
        }
        return paths
    }

    private fun truthy(v: PyJson?): Boolean = v?.truthy ?: false

    fun candidates(data: ByteArray): ImportResult {
        val text = ImportText.text(data)
        val doc = try {
            PyJson.parse(text)
        } catch (e: Exception) {
            throw ImportException.malformed("The file looks like JSON but could not be parsed")
        }
        val list = doc["items"]
        if (!doc.isObject || list == null || !list.isList) throw ImportException(ImportException.Kind.UNKNOWN_FORMAT)
        val items = list.list
        ImportRules.checkCount(items.size)
        val folderPaths = folders(doc)
        val records = ArrayList<ImportRecord>()
        for ((i, item) in items.withIndex()) {
            if (!item.isObject || truthy(item["trashed"])) continue
            val title = PyJson.scalarText(item["title"])
            var username = ""
            var password = ""
            var totp = ""
            var email = ""
            val urls = ArrayList<String>()
            val extra = ArrayList<Triple<String, String, Boolean>>()
            for (field in item["fields"]?.list ?: emptyList()) {
                if (!field.isObject || truthy(field["deleted"])) continue
                val kind = Py.casefold(PyJson.scalarText(field["type"]))
                val value = PyJson.scalarText(field["value"])
                if (value.isEmpty() || kind == "section") continue
                if (kind == "username" && username.isEmpty()) {
                    username = value
                } else if (kind == "email" && email.isEmpty()) {
                    email = value
                } else if (kind == "password" && password.isEmpty()) {
                    password = value
                } else if (kind == "url") {
                    if (value !in urls) urls.add(value)
                } else if (kind == "totp" && totp.isEmpty()) {
                    totp = value
                } else {
                    val label = PyJson.scalarText(field["label"])
                    val name = label.ifEmpty { kind.ifEmpty { "Field" } }
                    extra.add(Triple(name, value, truthy(field["sensitive"]) || kind in HIDDEN_TYPES))
                }
            }
            if (email.isNotEmpty()) {
                if (username.isNotEmpty()) extra.add(0, Triple("E-mail", email, false)) else username = email
            }
            var folder = ""
            for (id in item["folders"]?.list ?: emptyList()) {
                val path = (id as? PyJson.Str)?.let { folderPaths[it.v] }
                if (!path.isNullOrEmpty()) {
                    folder = path
                    break
                }
            }
            val isLogin = Py.casefold(PyJson.scalarText(item["category"])) != "note" &&
                (username.isNotEmpty() || password.isNotEmpty() || urls.isNotEmpty())
            val record = ImportRecord(
                kind = if (isLogin) "login" else "note", title = title.ifEmpty { urls.firstOrNull() ?: "" },
                notes = PyJson.scalarText(item["note"]), folder = folder, favourite = truthy(item["favorite"]),
                created = ImportTime.parse(item["createdAt"]), modified = ImportTime.parse(item["updated_at"]), row = i + 1,
            )
            if (isLogin) {
                record.username = username
                record.password = password
                record.urls.addAll(urls)
            } else {
                record.addField("Username", username)
                record.addField("Password", password, hidden = true)
                for (url in urls) record.addField("URL", url)
            }
            for ((name, value, hidden) in extra) record.addField(name, value, hidden)
            val uri = ImportRules.totpUri(totp, title)
            if (isLogin) record.totp = uri else record.addField(TOTP_NOTE_FIELD, uri, hidden = true)
            records.add(record)
        }
        return ImportRules.result(records, emptyList())
    }
}
