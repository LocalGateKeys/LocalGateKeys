package app.localgatekeys.core.importing

/**
 * NordPass CSV (`name,url,additional_urls,username,password,note,cardholdername,...,folder,...,type,custom_fields`).
 * Port of Windows `importers/nordpass.py` (via Swift `NordPassCSV`): folder rows are skipped, cards become cards,
 * identities become notes.
 */
internal object NordPassCsv {
    val KEYS = setOf("name", "url", "additional urls", "username", "password", "note", "folder", "type")
    private val IDENTITY_FIELDS = listOf(
        "full_name" to "Full name", "email" to "Email", "phone_number" to "Phone", "address1" to "Address line 1",
        "address2" to "Address line 2", "city" to "City", "state" to "State", "zipcode" to "ZIP code", "country" to "Country",
    )

    private fun jsonList(text: String): List<PyJson>? {
        if (!text.startsWith("[")) return null
        val value = try {
            PyJson.parse(text)
        } catch (e: Exception) {
            return null
        }
        return if (value.isList) value.list else null
    }

    /** Windows `additional_urls`: a JSON array of strings, else a comma or line separated list. */
    fun additionalUrls(raw: String): List<String> {
        val text = Py.strip(raw)
        if (text.isEmpty()) return emptyList()
        val items = jsonList(text)
        if (items != null) return items.mapNotNull { item -> (item as? PyJson.Str)?.let { Py.strip(it.v).ifEmpty { null } } }
        return text.replace("\n", ",").split(",").map { Py.strip(it) }.filter { it.isNotEmpty() }
    }

    /** Windows `add_custom_fields`: a JSON array of `{label, type, value}`, anything else kept as one field. */
    fun addCustomFields(record: ImportRecord, raw: String) {
        val text = Py.strip(raw)
        if (text.isEmpty()) return
        val items = jsonList(text)
        if (items == null) {
            record.addField("Custom fields", text)
            return
        }
        for (item in items) {
            if (!item.isObject) continue
            val label = PyJson.scalarText(item["label"])
            val alt = PyJson.scalarText(item["name"])
            val name = label.ifEmpty { alt.ifEmpty { "Field" } }
            val hidden = Py.casefold(Py.strip(PyJson.scalarText(item["type"]))) == "hidden"
            record.addField(name, PyJson.scalarText(item["value"]), hidden)
        }
    }

    fun candidates(data: ByteArray): ImportResult {
        val (_, rows) = CsvTable.read(ImportText.text(data))
        val records = ArrayList<ImportRecord>()
        for (row in rows) {
            val kind = Py.casefold(Py.strip(row.pick("type")))
            if (kind == "folder") continue
            val title = row.pick("name")
            val notes = row.pick("note")
            val folder = row.pick("folder")
            val record: ImportRecord
            if (kind == "credit_card") {
                record = ImportRecord(kind = "card", title = title.ifEmpty { "Payment card" }, notes = notes, folder = folder, row = row.number)
                record.card.putAll(
                    ImportRecord.cleanCard(
                        linkedMapOf(
                            "cardholder" to row.pick("cardholdername"), "number" to row.pick("cardnumber"),
                            "cvv" to row.pick("cvc"), "pin" to row.pick("pin"),
                            "expiry" to ImportRules.cardExpiry(row.pick("expirydate")),
                        ),
                    ),
                )
                record.addField("ZIP code", row.pick("zipcode"))
            } else if (kind == "identity") {
                record = ImportRecord(kind = "note", title = title, notes = notes, folder = folder, row = row.number)
                for ((column, name) in IDENTITY_FIELDS) record.addField(name, row.pick(column))
            } else {
                val url = row.pick("url")
                val urls = if (url.isEmpty()) ArrayList() else arrayListOf(url)
                for (extra in additionalUrls(row.pick("additional_urls"))) if (extra !in urls) urls.add(extra)
                val username = row.pick("username")
                val password = row.pick("password")
                if (kind == "note" || (urls.isEmpty() && username.isEmpty() && password.isEmpty())) {
                    record = ImportRecord(kind = "note", title = title, notes = notes, folder = folder, row = row.number)
                } else {
                    record = loginRecord(
                        title.ifEmpty { urls.firstOrNull() ?: "" }, username, password, "", notes,
                        ImportRules.totpUri(row.pick("totp"), title), folder, row = row.number,
                    )
                    record.urls.addAll(urls)
                }
            }
            addCustomFields(record, row.pick("custom_fields"))
            records.add(record)
        }
        return ImportRules.result(records, emptyList())
    }
}
