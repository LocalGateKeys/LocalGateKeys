import XCTest
import LGKCore
@testable import AppShared

/// The app side of the Safari extension's origin rule (`canonicalOrigin` in `browser-extension/background-safari.js`,
/// tested in `tests/extension/safari-extension.test.cjs`): the same origins accepted, in the same canonical form.
final class SafariOriginTests: XCTestCase {
    func canonical(_ raw: String) -> String? {
        let out = SafariOrigin.canonical(raw)
        XCTAssertEqual(SafariSaveService.canonicalOrigin(raw), out, raw)
        return out
    }

    func test_plain_http_is_accepted_only_on_the_same_local_development_hosts_as_the_other_browsers() {
        // Accepted: localhost, any *.localhost name, 127.0.0.1 and [::1], with or without a port.
        for origin in ["http://localhost", "http://localhost:8080", "http://app.localhost", "http://a.b.localhost:3000",
                       "http://127.0.0.1", "http://127.0.0.1:5173", "http://[::1]", "http://[::1]:8443"] {
            XCTAssertEqual(canonical(origin), origin, origin)
        }
        // The origin is compared in URL-canonical form: host lower-cased, default port dropped.
        XCTAssertEqual(canonical("http://APP.LocalHost:80"), "http://app.localhost")
        XCTAssertEqual(canonical("http://[0:0:0:0:0:0:0:1]:8080"), "http://[::1]:8080")
        // Refused over http: anything else, including look-alikes of the local names.
        for origin in ["http://localhost.example", "http://notlocalhost", "http://app.localhost.", "http://localhost.",
                       "http://127.0.0.2", "http://[::2]", "http://[::ffff:127.0.0.1]", "http://0.0.0.0", "http://example.test"] {
            XCTAssertNil(canonical(origin), origin)
        }
        // https is unchanged: any host, and a trailing dot is still refused.
        XCTAssertEqual(canonical("https://app.localhost"), "https://app.localhost")
        XCTAssertNil(canonical("https://example.test."))
    }

    func test_https_origins_take_the_browser_canonical_form() {
        XCTAssertEqual(canonical("HTTPS://EXAMPLE.com:443"), "https://example.com")
        XCTAssertEqual(canonical("https://example.com/"), "https://example.com")
        XCTAssertEqual(canonical("https://example.com:8443"), "https://example.com:8443")
        XCTAssertEqual(canonical("https://example.com:0443"), "https://example.com")
        XCTAssertEqual(canonical("https://example.com:"), "https://example.com")
        XCTAssertEqual(canonical("http://localhost:0080"), "http://localhost")
        XCTAssertEqual(canonical("https://1.2.3.4"), "https://1.2.3.4")
        XCTAssertEqual(canonical("https://[::1]"), "https://[::1]")
        XCTAssertEqual(canonical("https://xn--bcher-kva.example"), "https://xn--bcher-kva.example")
        XCTAssertEqual(canonical("https://login.example.co.uk"), "https://login.example.co.uk")
    }

    func test_what_the_browser_refuses_is_refused() {
        for origin in ["", "https://", "example.com", "ftp://example.com", "javascript:alert(1)", "https://user@example.com",
                       "https://user:pw@example.com", "https://example.com/login", "https://example.com?q=1",
                       "https://example.com#top", "https://example.com:65536", "https://example.com:8a",
                       "https://[::1", "https://evil.com[::1]", "https://[::1]x", "https://.example.com"] {
            XCTAssertNil(canonical(origin), origin)
        }
    }

    /// Forms a browser would accept but reads differently from a plain parse (or that only rewrite to another form):
    /// refused here rather than risk naming another origin.
    func test_forms_a_browser_reads_differently_are_refused() {
        for origin in [
            "https://[2001:db8::1]", "https://[::0.0.0.1]", "http://[::0.0.0.1]",   // bracketed: only ::1 in hex groups
            "https://2130706433", "https://127.1", "https://0x7f.0.0.1", "https://0177.0.0.1", "http://0x7f.0.0.1",
            "https://ex_ample.com", "https://a..b.com", "https://exa%6Dple.com", "https://münchen.de",
            "https://example.com/?", "https://example.com#", "https://example.com/.", "https://@example.com",
            " https://example.com", "https://example.com ", "https:example.com", "https:/example.com",
            "https:\\\\example.com", "https://exa\tmple.com", "https://example.com\\",
            "https://" + String(repeating: "a", count: 64) + ".com",
        ] {
            XCTAssertNil(canonical(origin), origin)
        }
    }

    func test_page_urls_give_their_origin_as_location_origin_does() {
        XCTAssertEqual(SafariOrigin.ofPage("https://user:pw@Example.com:8443/a/b?c#d"), "https://example.com:8443")
        XCTAssertEqual(SafariOrigin.ofPage("https://a@b@example.com/login"), "https://example.com")
        XCTAssertEqual(SafariOrigin.ofPage("http://app.localhost:3000/login?next=/"), "http://app.localhost:3000")
        XCTAssertEqual(SafariOrigin.ofPage("http://[::1]:8443/"), "http://[::1]:8443")
        XCTAssertEqual(SafariOrigin.ofPage("https://example.com"), "https://example.com")
        XCTAssertEqual(SafariFillMarker.pageOrigin("https://example.com/a b"), "https://example.com")
        for page in ["http://example.com/login", "https://example.com./login", "https://example.com\\@evil.com/",
                     "https://evil.com\\.example.com/", "http://127.0.0.2/", "https://[2001:db8::1]/", "https:example.com/",
                     "ftp://example.com/", "https://", "https://user@/login"] {
            XCTAssertNil(SafariOrigin.ofPage(page), page)
            XCTAssertNil(SafariFillMarker.pageOrigin(page), page)
        }
    }

    func test_every_accepted_origin_is_already_in_the_vaults_canonical_form() throws {
        for origin in ["https://example.com", "https://example.com:8443", "http://app.localhost", "http://[::1]:8443",
                       "http://127.0.0.1", "https://1.2.3.4"] {
            let out = try XCTUnwrap(canonical(origin))
            XCTAssertEqual(try Origin.canonicalize(out), out)
            XCTAssertEqual(canonical(out), out, "canonical twice is the same")
        }
    }

    func test_ipv6_loopback_spellings() {
        for text in ["::1", "0:0:0:0:0:0:0:1", "0000:0000:0000:0000:0000:0000:0000:0001", "::0:1", "0::1", "0:0::0:1"] {
            XCTAssertTrue(SafariOrigin.isIPv6Loopback(text), text)
        }
        for text in ["", "::", "::2", "1::", ":1::", "::1::", "0:0:0:0:0:0:0:0:1", "0:0:0:0:0:0:0:1::", "00001::1",
                     "::ffff:7f00:1", "::1%lo0", "::0.0.0.1", "g::1"] {
            XCTAssertFalse(SafariOrigin.isIPv6Loopback(text), text)
        }
    }
}
