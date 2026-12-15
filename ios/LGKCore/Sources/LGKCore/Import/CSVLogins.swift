import Foundation

/// Maps Apple Passwords and Chrome/Edge password CSV exports to login candidates.
public enum CSVLogins {
    public enum Error: Swift.Error, Equatable {
        case unknownFormat
    }

    public static func candidates(from text: String) throws -> [ImportCandidate] {
        let rows = try CSV.parse(text)
        guard let header = rows.first else { throw Error.unknownFormat }
        var index: [String: Int] = [:]
        for (i, cell) in header.enumerated() {
            let name = cell.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if index[name] == nil { index[name] = i }
        }
        func has(_ names: [String]) -> Bool { names.allSatisfy { index[$0] != nil } }

        let titleKey: String, notesKey: String, otpKey: String?
        if has(["title", "url", "username", "password", "notes"]) {
            titleKey = "title"; notesKey = "notes"; otpKey = "otpauth"
        } else if has(["name", "url", "username", "password"]) {
            titleKey = "name"; notesKey = "note"; otpKey = nil
        } else {
            throw Error.unknownFormat
        }
        let iTitle = index[titleKey], iURL = index["url"]
        let iUser = index["username"], iPass = index["password"]
        let iNotes = index[notesKey], iOTP = otpKey.flatMap { index[$0] }
        // The layout this app's own CSV export writes (Apple Passwords: Title, URL, Username, Password, Notes,
        // OTPAuth), whose free-text cells may carry the export's formula guard (as Android `BrowserCsv`).
        let guarded = titleKey == "title" && index["otpauth"] != nil
            && !["favorite", "archived", "tags"].contains { index[$0] != nil }
        func unguard(_ s: String) -> String { guarded ? uninert(s) : s }

        var out: [ImportCandidate] = []
        for row in rows.dropFirst() {
            func cell(_ i: Int?) -> String {
                guard let i, i < row.count else { return "" }
                return row[i]
            }
            let password = cell(iPass)
            let url = unguard(cell(iURL)), username = cell(iUser)
            if password.isEmpty || (url.isEmpty && username.isEmpty) { continue }
            let otp = cell(iOTP).isEmpty ? nil : cell(iOTP)
            out.append(ImportCandidate(
                title: unguard(cell(iTitle)),
                kind: .login(LoginFields(url: url, username: username, password: password,
                                         notes: unguard(cell(iNotes)), otpauth: otp))))
        }
        return out
    }

    /// Undoes exactly the formula guard of `CSVExport.inert`: one leading `'` comes off only when the next character
    /// is one the export guards (`=`, `+`, `-`, `@`, tab, CR). Any other value, a lone `'` included, is kept.
    static func uninert(_ s: String) -> String {
        let scalars = Array(s.unicodeScalars.prefix(2))
        guard scalars.count == 2, scalars[0] == "'", "=+-@\t\r".unicodeScalars.contains(scalars[1]) else { return s }
        return String(String.UnicodeScalarView(s.unicodeScalars.dropFirst()))
    }
}
