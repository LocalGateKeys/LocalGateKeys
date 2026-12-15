import XCTest
@testable import LGKCore

/// 1PUX section "date" values: in Python's year range they become YYYY-MM-DD; outside it (Int64.min included) the
/// number is kept as text instead of crashing the import.
final class OnePassword1PUXDateTests: XCTestCase {
    private func value(_ json: String) throws -> (String, String) {
        OnePassword1PUX.fieldValue(try PyJSON.parse(json))
    }

    func testDatesInRange() throws {
        XCTAssertEqual(try value(#"{"date": 0}"#).1, "1970-01-01")
        XCTAssertEqual(try value(#"{"date": -1}"#).1, "1969-12-31")
        XCTAssertEqual(try value(#"{"date": -62135596800}"#).1, "0001-01-01")
        XCTAssertEqual(try value(#"{"date": 253402300799}"#).1, "9999-12-31")
    }

    func testDatesOutOfRangeStayText() throws {
        XCTAssertEqual(try value(#"{"date": -9223372036854775808}"#).1, "-9223372036854775808")
        XCTAssertEqual(try value(#"{"date": 9223372036854775807}"#).1, "9223372036854775807")
        XCTAssertEqual(try value(#"{"date": -62135596801}"#).1, "-62135596801")
        XCTAssertEqual(try value(#"{"date": 253402300800}"#).1, "253402300800")
    }
}
