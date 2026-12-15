import AppKit
import SwiftUI
import XCTest
@testable import AppSharedMac

/// UX audit 2026-11-18 (Mac): narrow window, Item › Move to Recently deleted, accessible theme, create-vault hint.
@MainActor
final class MacUXSmoothTests: XCTestCase {
    func testNarrowWindowSharesOnePanelBelowThreshold() {
        XCTAssertEqual(MainWindow.minWidth, 760)
        XCTAssertEqual(MainWindow.minHeight, 520)
        XCTAssertTrue(MainWindow.isCompact(width: MainWindow.minWidth))
        XCTAssertTrue(MainWindow.isCompact(width: MainWindow.compactBelow - 1))
        XCTAssertFalse(MainWindow.isCompact(width: MainWindow.compactBelow))
        XCTAssertFalse(MainWindow.isCompact(width: 1180))
        // Not measured yet: the full three-column layout.
        XCTAssertFalse(MainWindow.isCompact(width: 0))
    }

    func testMenuDeleteOnlyFromFocusedListWithAnItem() {
        XCTAssertTrue(MainWindow.menuDeleteAllowed(listShown: true, listFocused: true, hasTrash: true, editing: false, hasItem: true))
        XCTAssertFalse(MainWindow.menuDeleteAllowed(listShown: true, listFocused: false, hasTrash: true, editing: false, hasItem: true))
        XCTAssertFalse(MainWindow.menuDeleteAllowed(listShown: false, listFocused: true, hasTrash: true, editing: false, hasItem: true))
        // No Recently deleted (no local data): never offered, so nothing can be deleted outright.
        XCTAssertFalse(MainWindow.menuDeleteAllowed(listShown: true, listFocused: true, hasTrash: false, editing: false, hasItem: true))
        XCTAssertFalse(MainWindow.menuDeleteAllowed(listShown: true, listFocused: true, hasTrash: true, editing: true, hasItem: true))
        XCTAssertFalse(MainWindow.menuDeleteAllowed(listShown: true, listFocused: true, hasTrash: true, editing: false, hasItem: false))
    }

    func testAccessibleThemeIsSolidOnlyWhenAsked() {
        for theme in [MacTheme.dark, MacTheme.light] {
            XCTAssertFalse(theme.accessible(reduceTransparency: false, increaseContrast: false).solid)
            let reduced = theme.accessible(reduceTransparency: true, increaseContrast: false)
            XCTAssertTrue(reduced.solid)
            XCTAssertEqual(reduced.glass, theme.surface)
            XCTAssertEqual(reduced.panel, theme.surface)
            XCTAssertEqual(reduced.textFaint, theme.textMuted)
            XCTAssertTrue(theme.accessible(reduceTransparency: false, increaseContrast: true).solid)
        }
        XCTAssertTrue(MacTheme.dark.isDark)
        XCTAssertFalse(MacTheme.light.isDark)
    }

    func testFaintTextIsAsReadableAsMuted() {
        XCTAssertEqual(MacTheme.dark.textFaint, MacTheme.dark.textMuted)
        XCTAssertEqual(MacTheme.light.textFaint, MacTheme.light.textMuted)
    }

    func testCreateVaultHintNamesTheRealMinimum() {
        XCTAssertTrue(CreateVaultView.hintText.contains("at least \(MacVault.minPasswordLength) characters"))
        XCTAssertFalse(CreateVaultView.hintText.contains("no way to reset"))
    }
}
