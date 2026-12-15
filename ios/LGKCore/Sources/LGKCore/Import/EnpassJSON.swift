import Foundation

/// Enpass JSON export (`folders` plus `items` with `category` and typed `fields`). Port of Windows `importers/enpass.py`:
/// username, e-mail, password, URL and TOTP fields fill the login, other fields become custom fields, trashed items are left out.
public enum EnpassJSON: Importer {
    static let totpNoteField = "One-time password (otpauth)"
    static let hiddenTypes: Set<String> = ["password", "pin", "totp"]

    /// Windows `is_enpass_document`: an `items` list whose entries carry a text `category`.
    static func isDocument(_ doc: PyJSON) -> Bool {
        guard let items = doc["items"], items.isList else { return false }
        return items.list.prefix(50).contains { item in
            guard item.isObject, case .string? = item["category"] else { return false }
            return true
        }
    }

    /// uuid -> folder path (parents first, at most 10 levels).
    static func folders(_ doc: PyJSON) -> [String: String] {
        var entries: [String: (String, String)] = [:], order: [String] = []
        for folder in doc["folders"]?.list ?? [] where folder.isObject {
            guard case .string(let uuid)? = folder["uuid"] else { continue }
            if entries[uuid] == nil { order.append(uuid) }
            entries[uuid] = (PyJSON.scalarText(folder["title"]), PyJSON.scalarText(folder["parent_uuid"]))
        }
        var paths: [String: String] = [:]
        for uuid in order {
            var parts: [String] = [], current = uuid
            for _ in 0..<10 {
                guard let entry = entries[current] else { break }
                if !entry.0.isEmpty { parts.insert(entry.0, at: 0) }
                current = entry.1
            }
            paths[uuid] = parts.joined(separator: "/")
        }
        return paths
    }

    public static func candidates(from data: Data, options: ImportOptions) throws -> ImportResult {
        let text = try ImportText.text(data)
        guard let doc = try? PyJSON.parse(text) else {
            throw ImportError.malformed("The file looks like JSON but could not be parsed")
        }
        guard doc.isObject, let list = doc["items"], list.isList else { throw ImportError.unknownFormat }
        let items = list.list
        try ImportRules.checkCount(items.count)
        let folderPaths = folders(doc)
        var records: [ImportRecord] = []
        for (i, item) in items.enumerated() {
            guard item.isObject, !(item["trashed"]?.truthy ?? false) else { continue }
            let title = PyJSON.scalarText(item["title"])
            var username = "", password = "", totp = "", email = ""
            var urls: [String] = []
            var extra: [(String, String, Bool)] = []
            for field in item["fields"]?.list ?? [] {
                guard field.isObject, !(field["deleted"]?.truthy ?? false) else { continue }
                let kind = Py.casefold(PyJSON.scalarText(field["type"])), value = PyJSON.scalarText(field["value"])
                if value.isEmpty || kind == "section" { continue }
                if kind == "username", username.isEmpty { username = value }
                else if kind == "email", email.isEmpty { email = value }
                else if kind == "password", password.isEmpty { password = value }
                else if kind == "url" { if !urls.contains(value) { urls.append(value) } }
                else if kind == "totp", totp.isEmpty { totp = value }
                else {
                    let label = PyJSON.scalarText(field["label"])
                    let name = !label.isEmpty ? label : (!kind.isEmpty ? kind : "Field")
                    extra.append((name, value, (field["sensitive"]?.truthy ?? false) || hiddenTypes.contains(kind)))
                }
            }
            if !email.isEmpty {
                if !username.isEmpty { extra.insert(("E-mail", email, false), at: 0) } else { username = email }
            }
            var folder = ""
            for id in item["folders"]?.list ?? [] {
                if case .string(let s) = id, let path = folderPaths[s], !path.isEmpty { folder = path; break }
            }
            let isLogin = Py.casefold(PyJSON.scalarText(item["category"])) != "note"
                && (!username.isEmpty || !password.isEmpty || !urls.isEmpty)
            var record = ImportRecord(kind: isLogin ? "login" : "note", title: title.isEmpty ? (urls.first ?? "") : title,
                                      username: isLogin ? username : "", password: isLogin ? password : "",
                                      urls: isLogin ? urls : [], notes: PyJSON.scalarText(item["note"]), folder: folder,
                                      favourite: item["favorite"]?.truthy ?? false, created: ImportTime.parse(item["createdAt"]),
                                      modified: ImportTime.parse(item["updated_at"]), row: i + 1)
            if !isLogin {
                record.addField("Username", username)
                record.addField("Password", password, hidden: true)
                for url in urls { record.addField("URL", url) }
            }
            for (name, value, hidden) in extra { record.addField(name, value, hidden: hidden) }
            let uri = ImportRules.totpURI(totp, label: title)
            if isLogin { record.totp = uri } else { record.addField(totpNoteField, uri, hidden: true) }
            records.append(record)
        }
        return try ImportRules.result(records, [])
    }
}
