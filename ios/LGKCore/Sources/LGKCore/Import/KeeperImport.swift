import Foundation

/// Keeper exports: the JSON export (`records` list) and the header-less CSV export
/// (`folder,title,login,password,url,notes,shared folder` then custom fields as name/value pairs).
/// Port of Windows `importers/keeper.py`; the one-time password is the `TFC:Keeper` (or `$oneTimeCode`) field.
public enum KeeperImport: Importer {
    static let totpField = "TFC:Keeper"
    static let totpNoteField = "One-time password (otpauth)"
    static let headerWords: Set<String> = ["password", "pass", "pwd", "url", "website", "web site", "username", "user name",
                                           "login", "login name", "title", "name", "notes", "note", "folder", "group"]
    static let hiddenPrefixes = ["$secret", "$pinCode", "$password"]

    public static func candidates(from data: Data, options: ImportOptions) throws -> ImportResult {
        let text = try ImportText.text(data)
        if Py.lstrip(text, ["\u{FEFF}", " ", "\t", "\r", "\n"]).hasPrefix("{") { return try json(text) }
        return try csv(text)
    }

    static func folderPath(_ parts: String...) -> String {
        var out: [String] = []
        for part in parts {
            out += part.replacingOccurrences(of: "\\", with: "/").split(separator: "/", omittingEmptySubsequences: false)
                .map(String.init).filter { !Py.strip($0).isEmpty }
        }
        return out.joined(separator: "/")
    }

    static func readRows(_ text: String) throws -> [[String]] {
        if text.unicodeScalars.contains("\u{0}") { throw ImportError.malformed("CSV contains null characters") }
        var reader = CSVTable.Reader(text: text, delimiter: ",")
        var out: [[String]] = []
        while let row = try reader.next() {
            if row.isEmpty || row.allSatisfy({ Py.strip($0).isEmpty }) { continue }
            out.append(row)
        }
        try ImportRules.checkCount(out.count)
        return out
    }

    /// Windows `looks_like_keeper_csv`: no header row, at least six cells per row, a URL (or nothing) in the fifth.
    static func looksLikeCSV(_ text: String) -> Bool {
        guard let rows = try? readRows(text), let first = rows.first else { return false }
        if !Set(first.map(CSVTable.normalizeHeader)).isDisjoint(with: headerWords) { return false }
        for row in rows.prefix(200) {
            if row.count < 6 { return false }
            let url = Py.strip(row[4])
            if !url.isEmpty, !url.contains("://"), !url.contains(".") { return false }
        }
        return true
    }

    static func record(_ title: String, _ username: String, _ password: String, _ url: String, _ notes: String,
                       _ folder: String, _ number: Int) -> ImportRecord {
        if !url.isEmpty || !username.isEmpty || !password.isEmpty {
            return ImportRecord(kind: "login", title: title.isEmpty ? url : title, username: username, password: password,
                                urls: url.isEmpty ? [] : [url], notes: notes, folder: folder, row: number)
        }
        return ImportRecord(kind: "note", title: title, notes: notes, folder: folder, row: number)
    }

    static func applyTOTP(_ record: inout ImportRecord, _ secret: String) {
        let uri = ImportRules.totpURI(secret, label: record.title)
        if uri.isEmpty { return }
        if record.kind == "login" { record.totp = uri } else { record.addField(totpNoteField, uri, hidden: true) }
    }

    static func csv(_ text: String) throws -> ImportResult {
        var records: [ImportRecord] = []
        for (i, row) in try readRows(text).enumerated() {
            let cells = row.count < 7 ? row + Array(repeating: "", count: 7 - row.count) : row
            let own = folderPath(cells[0])
            var r = record(cells[1], cells[2], cells[3], Py.strip(cells[4]), cells[5], own.isEmpty ? folderPath(cells[6]) : own, i + 1)
            var totp = ""
            var index = 7
            while index < cells.count {
                let name = cells[index], value = index + 1 < cells.count ? cells[index + 1] : ""
                index += 2
                if name == totpField, totp.isEmpty { totp = value; continue }
                r.addField(name.isEmpty ? "Field" : name, value)
            }
            applyTOTP(&r, totp)
            records.append(r)
        }
        return try ImportRules.result(records, [])
    }

    /// A custom field value: text and numbers as they are, a list joined with ", ", objects skipped.
    static func fieldText(_ value: PyJSON) -> String {
        if case .array(let items) = value {
            return items.map { PyJSON.scalarText($0) }.filter { !$0.isEmpty }.joined(separator: ", ")
        }
        return PyJSON.scalarText(value)
    }

    /// `$text:Security question:1` -> `Security question`; `$email::1` -> `email`.
    static func fieldName(_ key: String) -> String {
        guard key.hasPrefix("$") else { return key }
        let parts = String(key.dropFirst()).split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        return parts.count > 1 && !parts[1].isEmpty ? parts[1] : parts[0]
    }

    static func jsonFolder(_ value: PyJSON?) -> String {
        for entry in value?.list ?? [] where entry.isObject {
            let path = folderPath(PyJSON.scalarText(entry["shared_folder"]), PyJSON.scalarText(entry["folder"]))
            if !path.isEmpty { return path }
        }
        return ""
    }

    static func json(_ text: String) throws -> ImportResult {
        guard let doc = try? PyJSON.parse(text) else {
            throw ImportError.malformed("The file looks like JSON but could not be parsed")
        }
        guard doc.isObject, let list = doc["records"], list.isList else { throw ImportError.unknownFormat }
        let items = list.list
        try ImportRules.checkCount(items.count)
        var records: [ImportRecord] = []
        for (i, item) in items.enumerated() where item.isObject {
            var r = record(PyJSON.scalarText(item["title"]), PyJSON.scalarText(item["login"]), PyJSON.scalarText(item["password"]),
                           Py.strip(PyJSON.scalarText(item["login_url"])), PyJSON.scalarText(item["notes"]),
                           jsonFolder(item["folders"]), i + 1)
            var totp = ""
            if case .object(let pairs)? = item["custom_fields"] {
                var order: [String] = [], values: [String: PyJSON] = [:]
                for (key, value) in pairs {
                    if values[key] == nil { order.append(key) }
                    values[key] = value
                }
                for key in order {
                    let value = fieldText(values[key] ?? .null)
                    if value.isEmpty { continue }
                    if key == totpField || key.hasPrefix("$oneTimeCode"), totp.isEmpty { totp = value; continue }
                    let name = fieldName(key)
                    r.addField(name.isEmpty ? "Field" : name, value, hidden: hiddenPrefixes.contains { key.hasPrefix($0) })
                }
            }
            applyTOTP(&r, totp)
            records.append(r)
        }
        return try ImportRules.result(records, [])
    }
}
