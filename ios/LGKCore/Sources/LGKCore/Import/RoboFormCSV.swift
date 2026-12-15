import Foundation

/// RoboForm CSV (`Name,Url,MatchUrl,Login,Pwd,Note,Folder,RfFieldsV2`). Port of Windows `importers/roboform.py`.
public enum RoboFormCSV: Importer {
    static let fieldsName = "RoboForm fields"

    /// Windows `folder_path`: `/Work/Sub` -> `Work/Sub`.
    static func folderPath(_ folder: String) -> String {
        folder.replacingOccurrences(of: "\\", with: "/").split(separator: "/", omittingEmptySubsequences: false)
            .map(String.init).filter { !Py.strip($0).isEmpty }.joined(separator: "/")
    }

    public static func candidates(from data: Data, options: ImportOptions) throws -> ImportResult {
        let (_, rows) = try CSVTable.read(ImportText.text(data))
        var records: [ImportRecord] = []
        for row in rows {
            let title = row.pick("name"), url = row.pick("url"), match = row.pick("matchurl")
            let username = row.pick("login"), password = row.pick("pwd"), notes = row.pick("note")
            let folder = folderPath(row.pick("folder"))
            var record: ImportRecord
            if url.isEmpty, username.isEmpty, password.isEmpty {
                record = ImportRecord(kind: "note", title: title, notes: notes, folder: folder, row: row.number)
            } else {
                var urls = url.isEmpty ? [String]() : [url]
                if !match.isEmpty, !urls.contains(match) { urls.append(match) }
                record = ImportRecord(kind: "login", title: title.isEmpty ? url : title, username: username, password: password,
                                      urls: urls, notes: notes, folder: folder, row: row.number)
            }
            record.addField(fieldsName, row.pick("rffieldsv2"), hidden: true)
            records.append(record)
        }
        return try ImportRules.result(records, [])
    }
}
