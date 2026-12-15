package app.localgatekeys.core.importing

/** Proton Pass exports (Windows `protonpass`): the unencrypted `data.json`, the zip holding it, and the CSV. */
internal object ProtonPass {
    const val ENCRYPTED_MESSAGE = ImportException.PROTON_PASS_ENCRYPTED
    const val MAX_DATA_BYTES = 16 * 1024 * 1024
    private const val CORRUPT = "The Proton Pass archive is corrupted or unsupported"
    private val ASCII_SPACE = setOf(0x20, 0x09, 0x0A, 0x0D, 0x0B, 0x0C)
    private val PGP = "-----BEGIN PGP MESSAGE-----".toByteArray(Charsets.US_ASCII)

    private val IDENTITY_MAP = listOf(
        "fullName" to "name", "firstName" to "given_name", "middleName" to "middle_name", "lastName" to "family_name",
        "email" to "email", "phoneNumber" to "phone", "organization" to "organization", "company" to "company",
        "jobTitle" to "job_title", "streetAddress" to "address_line1", "city" to "city", "stateOrProvince" to "state",
        "zipOrPostalCode" to "postal_code", "countryOrRegion" to "country", "website" to "website",
    )
    private val IDENTITY_HIDDEN = listOf(
        "socialSecurityNumber" to "Social security number", "passportNumber" to "Passport number", "licenseNumber" to "Licence number",
    )
    private val IDENTITY_EXTRA = listOf(
        "birthdate", "gender", "floor", "county", "secondPhoneNumber", "workPhoneNumber", "workEmail", "personalWebsite",
        "xHandle", "linkedin", "reddit", "facebook", "yahoo", "instagram",
    )
    private val IDENTITY_SECTIONS = listOf("extraPersonalDetails", "extraAddressDetails", "extraContactDetails", "extraWorkDetails")
    private val TYPE_LABELS = mapOf("alias" to "Email alias", "sshKey" to "SSH key", "wifi" to "Wi-Fi network", "custom" to "Custom item")

    private fun isPgp(b: ByteArray): Boolean {
        var k = 0
        while (k < b.size && (b[k].toInt() and 0xFF) in ASCII_SPACE) k++
        return b.size - k >= PGP.size && b.copyOfRange(k, k + PGP.size).contentEquals(PGP)
    }

    fun candidates(data: ByteArray): ImportResult {
        val source = ImportText.bounded(data, ImportSource.MAX_ARCHIVE_BYTES)
        if (source.size >= 2 && source[0] == 0x50.toByte() && source[1] == 0x4B.toByte()) return records(document(zipped(source)))
        if (isPgp(source)) throw ImportException.malformed(ENCRYPTED_MESSAGE)
        val text = ImportText.decode(source)
        if (Py.lstrip(text, setOf(0xFEFF, ' '.code, '\t'.code, '\r'.code, '\n'.code)).startsWith("{")) {
            if (source.size > MAX_DATA_BYTES) throw ImportException.malformed("data.json is too large")
            val doc = try {
                PyJson.parse(text)
            } catch (e: Exception) {
                throw ImportException.malformed("Proton Pass data.json is not valid JSON")
            }
            if (!doc.isObject) throw ImportException.malformed("Proton Pass data.json is not an export object")
            return records(doc)
        }
        return csv(ImportText.text(source))
    }

    /** Windows `read_data_json` for a zip: `Proton Pass/data.json`, else any `data.json`; PGP-encrypted exports refused. */
    private fun zipped(source: ByteArray): ByteArray {
        val reader = try {
            ZipReader(source, ImportSource.MAX_ARCHIVE_BYTES, ZipReader.DEFAULT_MAX_ENTRIES)
        } catch (e: ZipReader.ZipException) {
            throw archiveError(e.failure, CORRUPT)
        }
        val entries = reader.entries()
        if (entries.any { it.name == "Proton Pass/data.pgp" || it.name.endsWith(".pgp") }) throw ImportException.malformed(ENCRYPTED_MESSAGE)
        val e = reader.entry("Proton Pass/data.json") ?: entries.firstOrNull { it.name.split('/').last() == "data.json" }
            ?: throw ImportException.malformed("The zip archive does not contain a Proton Pass data.json")
        if (e.uncompressedSize > MAX_DATA_BYTES) throw ImportException.malformed("data.json is too large")
        if (e.isEncrypted || !(e.method == 0 || e.method == 8)) {
            throw ImportException.malformed("data.json is encrypted or compressed in an unsupported way")
        }
        return try {
            reader.read(e, MAX_DATA_BYTES)
        } catch (x: ZipReader.ZipException) {
            if (x.failure == ZipReader.Failure.TOO_LARGE) throw ImportException.malformed("data.json is too large")
            throw archiveError(x.failure, CORRUPT)
        }
    }

    /** The archive failures the iPhone maps through `OnePassword1PUX.archiveError(_:corrupt:)`. */
    fun archiveError(f: ZipReader.Failure, corrupt: String): ImportException = when (f) {
        ZipReader.Failure.CORRUPT, ZipReader.Failure.ZIP64, ZipReader.Failure.UNSUPPORTED_METHOD, ZipReader.Failure.ENCRYPTED ->
            ImportException.malformed(corrupt)
        else -> ImportException.malformed(f.message)
    }

    /** The JSON half of `read_data_json` (size, PGP armour, JSON object). */
    private fun document(raw: ByteArray): PyJson {
        if (raw.size > MAX_DATA_BYTES) throw ImportException.malformed("data.json is too large")
        if (isPgp(raw)) throw ImportException.malformed(ENCRYPTED_MESSAGE)
        val doc = try {
            PyJson.parse(ImportText.decode(raw))
        } catch (e: Exception) {
            throw ImportException.malformed("Proton Pass data.json is not valid JSON")
        }
        if (!doc.isObject) throw ImportException.malformed("Proton Pass data.json is not an export object")
        return doc
    }

    private fun dict(v: PyJson?): PyJson = if (v != null && v.isObject) v else PyJson.Obj(emptyList())
    private fun t(v: PyJson?): String = PyJson.scalarText(v)

    private fun extraFields(fields: PyJson?, r: ImportRecord, title: String) {
        for (field in fields?.list ?: emptyList()) {
            if (!field.isObject) continue
            val name = t(field["fieldName"]).ifEmpty { "Field" }
            val kind = Py.casefold(t(field["type"]))
            val data = dict(field["data"])
            if (kind == "totp") {
                val uri = t(data["totpUri"])
                if (uri.isNotEmpty() && r.totp.isEmpty() && r.kind == "login") r.totp = ImportRules.totpUri(uri, title)
                else r.addField(name, uri, hidden = true)
                continue
            }
            if (kind == "timestamp") { r.addField(name, t(data["timestamp"])); continue }
            r.addField(name, t(data["content"]), hidden = kind == "hidden")
        }
    }

    private fun sections(list: PyJson?, r: ImportRecord) {
        for (s in list?.list ?: emptyList()) if (s.isObject) extraFields(s["sectionFields"], r, r.title)
    }

    private fun itemRecord(item: PyJson, vault: String, row: Int): ImportRecord {
        val data = dict(item["data"])
        val metadata = dict(data["metadata"])
        val content = dict(data["content"])
        val kind = t(data["type"])
        val title = t(metadata["name"])
        val r = ImportRecord(
            kind = "note", title = title, notes = t(metadata["note"]), folder = vault, favourite = item["pinned"]?.truthy ?: false,
            created = ImportTime.parse(item["createTime"]), modified = ImportTime.parse(item["modifyTime"]), row = row,
        )
        when (kind) {
            "login" -> {
                val email = t(content["itemEmail"])
                val username = t(content["itemUsername"]).ifEmpty { t(content["username"]) }
                r.kind = "login"
                r.username = username.ifEmpty { email }
                r.password = t(content["password"])
                r.urls = (content["urls"]?.list ?: emptyList()).map(::t).filter { it.isNotEmpty() }.toMutableList()
                r.totp = ImportRules.totpUri(t(content["totpUri"]), title)
                if (email.isNotEmpty() && username.isNotEmpty() && email != username) r.addField("Email", email)
                if (content["passkeys"]?.truthy == true) {
                    r.addField(
                        "Passkeys",
                        "This login had a passkey in Proton Pass; passkeys cannot be " +
                            "exported, so sign in with the password and register a new passkey.",
                    )
                }
            }
            "note" -> {}
            "creditCard" -> {
                r.kind = "card"
                r.card.putAll(
                    ImportRecord.cleanCard(
                        linkedMapOf(
                            "cardholder" to t(content["cardholderName"]), "number" to t(content["number"]),
                            "cvv" to t(content["verificationNumber"]), "pin" to t(content["pin"]),
                            "expiry" to ImportRules.cardExpiry(t(content["expirationDate"])),
                        ),
                    ),
                )
                if (content["expirationDate"]?.truthy == true && r.card["expiry"].isNullOrEmpty()) {
                    r.addField("Expiry", t(content["expirationDate"]))
                }
            }
            "identity" -> {
                r.kind = "identity"
                for ((key, target) in IDENTITY_MAP) if (t(content[key]).isNotEmpty()) r.identity[target] = t(content[key])
                if (r.identity["name"] == null) {
                    val full = Py.split(listOf("given_name", "middle_name", "family_name").joinToString(" ") { r.identity[it] ?: "" })
                    if (full.isNotEmpty()) r.identity["name"] = full.joinToString(" ")
                }
                for ((key, label) in IDENTITY_HIDDEN) r.addField(label, t(content[key]), hidden = true)
                for (key in IDENTITY_EXTRA) r.addField(key, t(content[key]))
                for (key in IDENTITY_SECTIONS) extraFields(content[key], r, title)
                sections(content["extraSections"], r)
            }
            else -> {
                r.addField("Proton Pass item type", TYPE_LABELS[kind] ?: kind.ifEmpty { "unknown" })
                when (kind) {
                    "alias" -> r.addField("Alias address", t(item["aliasEmail"]))
                    "sshKey" -> {
                        r.addField("Private key", t(content["privateKey"]), hidden = true)
                        r.addField("Public key", t(content["publicKey"]))
                    }
                    "wifi" -> {
                        r.addField("Network name (SSID)", t(content["ssid"]))
                        r.addField("Wi-Fi password", t(content["password"]), hidden = true)
                        r.addField("Security", t(content["security"]))
                    }
                }
                sections(content["sections"], r)
            }
        }
        extraFields(data["extraFields"], r, title)
        return r
    }

    /** Windows `records_from_document`. */
    private fun records(doc: PyJson): ImportResult {
        if (doc["encrypted"]?.isTrue == true) throw ImportException.malformed(ENCRYPTED_MESSAGE)
        val vaults = doc["vaults"]
        if (vaults == null || !vaults.isObject) throw ImportException.malformed("Proton Pass export has no 'vaults' object")
        val records = ArrayList<ImportRecord>()
        val diagnostics = ArrayList<String>()
        var trashed = 0
        var index = 0
        for (vault in vaults.objectValues) {
            if (!vault.isObject) continue
            val name = t(vault["name"])
            for (item in vault["items"]?.list ?: emptyList()) {
                index++
                ImportRules.checkCount(index)
                if (!item.isObject) { diagnostics.add("Item $index: not an object; skipped."); continue }
                if (item["state"]?.equalsNumber(2) == true) { trashed++; continue }
                records.add(itemRecord(item, name, index))
            }
        }
        if (trashed > 0) diagnostics.add("$trashed items in the Proton Pass trash were not imported.")
        return ImportRules.result(records, diagnostics)
    }

    /** Windows `load_protonpass_csv`. */
    private fun csv(text: String): ImportResult {
        val (_, rows) = CsvTable.read(text)
        val records = ArrayList<ImportRecord>()
        val diagnostics = ArrayList<String>()
        for (row in rows) {
            val kind = Py.casefold(row.pick("type")).ifEmpty { "login" }
            val title = row.pick("name")
            val email = row.pick("email")
            val username = row.pick("username").ifEmpty { email }
            val r = ImportRecord(
                kind = "note", title = title, notes = row.pick("note"), folder = row.pick("vault"),
                created = ImportTime.parse(row.pick("createTime")), modified = ImportTime.parse(row.pick("modifyTime")), row = row.number,
            )
            if (kind == "login") {
                r.kind = "login"
                r.username = username
                r.password = row.pick("password")
                r.urls = row.pick("url").split(",").map { Py.strip(it) }.filter { it.isNotEmpty() }.toMutableList()
                r.totp = ImportRules.totpUri(row.pick("totp"), title)
                if (email.isNotEmpty() && email != username) r.addField("Email", email)
            } else if (kind != "note") {
                r.addField("Proton Pass item type", TYPE_LABELS[kind] ?: kind)
                r.addField("Email", email)
                r.addField("Username", row.pick("username"))
                r.addField("Password", row.pick("password"), hidden = true)
                r.addField("URL", row.pick("url"))
                if (kind == "creditcard" || kind == "identity") {
                    diagnostics.add(
                        "Row ${row.number}: Proton Pass CSV does not include $kind details; use the JSON export " +
                            "to import cards and identities fully.",
                    )
                }
            }
            records.add(r)
            ImportRules.checkCount(records.size)
        }
        return ImportRules.result(records, diagnostics)
    }
}
