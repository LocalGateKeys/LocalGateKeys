package app.localgatekeys.core.importing

/** RoboForm CSV (`Name,Url,MatchUrl,Login,Pwd,Note,Folder,RfFieldsV2`). Port of Windows `importers/roboform.py`. */
internal object RoboFormCsv {
    const val FIELDS_NAME = "RoboForm fields"

    /** Windows `folder_path`: `/Work/Sub` -> `Work/Sub`. */
    fun folderPath(folder: String): String =
        folder.replace("\\", "/").split("/").filter { Py.strip(it).isNotEmpty() }.joinToString("/")

    fun candidates(data: ByteArray): ImportResult {
        val (_, rows) = CsvTable.read(ImportText.text(data))
        val records = ArrayList<ImportRecord>()
        for (row in rows) {
            val title = row.pick("name")
            val url = row.pick("url")
            val match = row.pick("matchurl")
            val username = row.pick("login")
            val password = row.pick("pwd")
            val notes = row.pick("note")
            val folder = folderPath(row.pick("folder"))
            val record = if (url.isEmpty() && username.isEmpty() && password.isEmpty()) {
                ImportRecord(kind = "note", title = title, notes = notes, folder = folder, row = row.number)
            } else {
                loginRecord(title.ifEmpty { url }, username, password, url, notes, "", folder, row = row.number).also {
                    if (match.isNotEmpty() && match !in it.urls) it.urls.add(match)
                }
            }
            record.addField(FIELDS_NAME, row.pick("rffieldsv2"), hidden = true)
            records.add(record)
        }
        return ImportRules.result(records, emptyList())
    }
}
