import Foundation

/// NordPass CSV (`name,url,additional_urls,username,password,note,cardholdername,...,folder,...,type,custom_fields`).
/// Port of Windows `importers/nordpass.py`: folder rows are skipped, cards become cards, identities become notes.
public enum NordPassCSV: Importer {
    static let keys: Set<String> = ["name", "url", "additional urls", "username", "password", "note", "folder", "type"]
    private static let identityFields: [(String, String)] = [
        ("full_name", "Full name"), ("email", "Email"), ("phone_number", "Phone"), ("address1", "Address line 1"),
        ("address2", "Address line 2"), ("city", "City"), ("state", "State"), ("zipcode", "ZIP code"), ("country", "Country"),
    ]

    static func jsonList(_ text: String) -> [PyJSON]? {
        guard text.hasPrefix("["), let value = try? PyJSON.parse(text), value.isList else { return nil }
        return value.list
    }

    /// Windows `additional_urls`: a JSON array of strings, else a comma or line separated list.
    static func additionalURLs(_ raw: String) -> [String] {
        let text = Py.strip(raw)
        if text.isEmpty { return [] }
        if let items = jsonList(text) {
            return items.compactMap { item -> String? in
                guard case .string(let s) = item else { return nil }
                let t = Py.strip(s)
                return t.isEmpty ? nil : t
            }
        }
        return text.replacingOccurrences(of: "\n", with: ",").split(separator: ",", omittingEmptySubsequences: false)
            .map { Py.strip(String($0)) }.filter { !$0.isEmpty }
    }

    /// Windows `add_custom_fields`: a JSON array of `{label, type, value}`, anything else kept as one field.
    static func addCustomFields(_ record: inout ImportRecord, _ raw: String) {
        let text = Py.strip(raw)
        if text.isEmpty { return }
        guard let items = jsonList(text) else { record.addField("Custom fields", text); return }
        for item in items where item.isObject {
            let label = PyJSON.scalarText(item["label"]), alt = PyJSON.scalarText(item["name"])
            let name = !label.isEmpty ? label : (!alt.isEmpty ? alt : "Field")
            let hidden = Py.casefold(Py.strip(PyJSON.scalarText(item["type"]))) == "hidden"
            record.addField(name, PyJSON.scalarText(item["value"]), hidden: hidden)
        }
    }

    public static func candidates(from data: Data, options: ImportOptions) throws -> ImportResult {
        let (_, rows) = try CSVTable.read(ImportText.text(data))
        var records: [ImportRecord] = []
        for row in rows {
            let kind = Py.casefold(Py.strip(row.pick("type")))
            if kind == "folder" { continue }
            let title = row.pick("name"), notes = row.pick("note"), folder = row.pick("folder")
            var record: ImportRecord
            if kind == "credit_card" {
                record = ImportRecord(kind: "card", title: title.isEmpty ? "Payment card" : title, notes: notes, folder: folder,
                                      card: ImportRecord.cleanCard([
                                          "cardholder": row.pick("cardholdername"), "number": row.pick("cardnumber"),
                                          "cvv": row.pick("cvc"), "pin": row.pick("pin"),
                                          "expiry": ImportRules.cardExpiry(row.pick("expirydate")),
                                      ]), row: row.number)
                record.addField("ZIP code", row.pick("zipcode"))
            } else if kind == "identity" {
                record = ImportRecord(kind: "note", title: title, notes: notes, folder: folder, row: row.number)
                for (column, name) in identityFields { record.addField(name, row.pick(column)) }
            } else {
                let url = row.pick("url")
                var urls = url.isEmpty ? [String]() : [url]
                for extra in additionalURLs(row.pick("additional_urls")) where !urls.contains(extra) { urls.append(extra) }
                let username = row.pick("username"), password = row.pick("password")
                if kind == "note" || (urls.isEmpty && username.isEmpty && password.isEmpty) {
                    record = ImportRecord(kind: "note", title: title, notes: notes, folder: folder, row: row.number)
                } else {
                    record = ImportRecord(kind: "login", title: title.isEmpty ? (urls.first ?? "") : title, username: username,
                                          password: password, urls: urls, notes: notes,
                                          totp: ImportRules.totpURI(row.pick("totp"), label: title), folder: folder,
                                          row: row.number)
                }
            }
            addCustomFields(&record, row.pick("custom_fields"))
            records.append(record)
        }
        return try ImportRules.result(records, [])
    }
}
