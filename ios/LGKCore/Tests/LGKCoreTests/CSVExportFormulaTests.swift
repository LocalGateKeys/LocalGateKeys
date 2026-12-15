import XCTest
@testable import LGKCore

/// Free-text cells that a spreadsheet would run as a formula are exported with a leading `'`; the sign-in fields stay
/// exact.
final class CSVExportFormulaTests: XCTestCase {
    func testFormulaStartsInTitleURLAndNotesAreMadeInert() {
        let csv = CSVExport.appleCSV(
            logins: [LoginFields(url: "@url", username: "+15550100", password: "-pw=1", notes: "=HYPERLINK(\"x\")",
                                 otpauth: "otpauth://totp/A?secret=JBSWY3DPEHPK3PXP")],
            titles: ["=1+1"])
        XCTAssertEqual(csv, "Title,URL,Username,Password,Notes,OTPAuth\r\n"
            + "'=1+1,'@url,+15550100,-pw=1,\"'=HYPERLINK(\"\"x\"\")\",otpauth://totp/A?secret=JBSWY3DPEHPK3PXP\r\n")
    }

    func testEveryFormulaStartIsCovered() {
        for start in ["=", "+", "-", "@", "\t", "\r"] {
            XCTAssertEqual(CSVExport.inert(start + "x"), "'" + start + "x", start.debugDescription)
        }
        XCTAssertEqual(CSVExport.inert(""), "")
        XCTAssertEqual(CSVExport.inert("Bank"), "Bank")
        XCTAssertEqual(CSVExport.inert("https://a.example"), "https://a.example")
        XCTAssertEqual(CSVExport.inert(" =x"), " =x")
    }

    func testInertCellsStillParseWithTheAppsOwnImporter() throws {
        let csv = CSVExport.appleCSV(
            logins: [LoginFields(url: "https://a.example", username: "+15550100", password: "-pw", notes: "-note", otpauth: nil)],
            titles: ["@home"])
        let parsed = try CSVLogins.candidates(from: csv)
        // The app's own layout: the guard comes off again on import, the sign-in fields stay exact.
        XCTAssertEqual(parsed, [ImportCandidate(title: "@home", kind: .login(LoginFields(
            url: "https://a.example", username: "+15550100", password: "-pw", notes: "-note", otpauth: nil)))])
    }

    // Same cases as Android `CsvFormulaGuardTest`.
    func testOneQuoteBeforeAGuardedCharacterComesOff() {
        for s in ["=SUM(A1)", "+1", "-2", "@cmd", "\tx", "\rx", "="] {
            XCTAssertEqual(CSVLogins.uninert("'" + s), s, s.debugDescription)
        }
    }

    func testAnythingElseIsKept() {
        for s in ["", "'", "''", "'a", "' =x", "=x", "a'=b", "\"'=x", "''=x", "'quoted"] {
            XCTAssertEqual(CSVLogins.uninert(s), s, s.debugDescription)
        }
    }

    func testOnlyTheAppsOwnLayoutTitleURLAndNotesAreUnguarded() throws {
        let safari = "Title,URL,Username,Password,Notes,OTPAuth\r\n'=t,'@https://a.test,'=u,'+p,'-n,\r\n"
        let s = try XCTUnwrap(try CSVLogins.candidates(from: safari).first)
        XCTAssertEqual(s.title, "=t")
        guard case .login(let f) = s.kind else { return XCTFail("not a login") }
        XCTAssertEqual(f.url, "@https://a.test")
        XCTAssertEqual(f.notes, "-n")
        XCTAssertEqual(f.username, "'=u")
        XCTAssertEqual(f.password, "'+p")

        let chrome = "name,url,username,password,note\r\n'=t,https://a.test,u,p,'-n\r\n"
        let c = try XCTUnwrap(try CSVLogins.candidates(from: chrome).first)
        XCTAssertEqual(c.title, "'=t")
        guard case .login(let g) = c.kind else { return XCTFail("not a login") }
        XCTAssertEqual(g.notes, "'-n")

        // Without the OTPAuth column it is not this app's layout: kept as written.
        let other = "Title,URL,Username,Password,Notes\r\n'=t,https://a.test,u,p,'-n\r\n"
        let o = try XCTUnwrap(try CSVLogins.candidates(from: other).first)
        XCTAssertEqual(o.title, "'=t")
    }
}
