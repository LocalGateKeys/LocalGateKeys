import XCTest
import AppShared
@testable import LocalGateKeys

@MainActor
final class SettingsTests: XCTestCase {
    func test_acknowledgements_ship_both_licences() throws {
        let list = Acknowledgement.all
        XCTAssertEqual(list.map(\.name), ["swift-crypto", "phc-winner-argon2", "yubikit-ios 4.7.0",
                                         "2FA Directory (site data)"])
        let crypto = try XCTUnwrap(list.first)
        XCTAssertEqual(crypto.licence, "Apache-2.0")
        XCTAssertTrue(crypto.text.contains("Apache License"))
        XCTAssertTrue(crypto.text.contains("The SwiftCrypto Project"), "NOTICE included")
        XCTAssertEqual(list[1].licence, "CC0-1.0")
        XCTAssertTrue(list[1].text.contains("CC0 1.0"))
        XCTAssertEqual(list[2].licence, "Apache-2.0")
        XCTAssertTrue(list[2].text.contains("Apache License"))
        XCTAssertTrue(list[3].text.contains("CC BY 4.0") && list[3].text.contains("2factorauth"))
    }

    func test_import_card_text() {
        XCTAssertEqual(ImportCard.title, "Import your passwords")
        XCTAssertTrue(ImportCard.text.hasPrefix("Bring your logins over from another password manager or browser."))
        XCTAssertTrue(ImportCard.text.contains("Export Data to Another App"))
        XCTAssertTrue(ImportCard.text.contains("Bitwarden, 1Password, KeePass and others"))
    }

    func test_about_text() {
        XCTAssertEqual(SettingsView.dataNotCollected, "Your vault stays on your devices. When you buy Pro, the app sends the App Store receipt to our license server so your other devices can be unlocked. The receipt has no name or email.")
        XCTAssertEqual(SettingsView.safariHelp, "To be offered saving in Safari, turn on LocalGateKeys in Settings › Apps › Safari › Extensions and allow it on all websites.")
    }

    func test_language_row_names_the_language_and_says_where_it_is_chosen() {
        XCTAssertEqual(SettingsView.languageTitle, "Language")
        XCTAssertTrue(SettingsView.languageFooter.contains("Settings app"))
        XCTAssertEqual(SettingsView.languageName("en"), "English")
        XCTAssertEqual(SettingsView.languageName("de"), "Deutsch")
        XCTAssertEqual(SettingsView.languageName("fr"), "Français")
        XCTAssertFalse(SettingsView.languageName(SettingsView.currentLanguage).isEmpty)
    }

    func test_receive_a_shared_item_page_matches_android() {
        XCTAssertEqual(ReceiveSharePage.title, "Receive a shared item")
        XCTAssertEqual(ReceiveSharePage.footer, "Open a .lgkshare file or scan its QR code, then type the six-word code the sender gives you.")
        XCTAssertEqual(ReceiveSharePage.openFile, "Open a .lgkshare file\u{2026}")
        XCTAssertFalse(ReceiveSharePage.fileTypes.isEmpty)
        XCTAssertEqual(ImportExportModel.cxfReason, "Export for another password manager")
    }

    func test_sync_status_text() {
        XCTAssertEqual(SettingsView.syncStatus(joined: false, lastSyncedAt: nil), "Not set up")
        XCTAssertEqual(SettingsView.syncStatus(joined: true, lastSyncedAt: nil), "On")
        XCTAssertTrue(SettingsView.syncStatus(joined: true, lastSyncedAt: 1_790_000_000).hasPrefix("Last synced "))
    }

    func test_extension_interface_style_follows_appearance() {
        // The extension's mapping lives in AutoFill; the app's in Appearance.colorScheme.
        XCTAssertNil(Appearance.system.colorScheme)
        XCTAssertEqual(Appearance.light.colorScheme, .light)
        XCTAssertEqual(Appearance.dark.colorScheme, .dark)
    }
}
