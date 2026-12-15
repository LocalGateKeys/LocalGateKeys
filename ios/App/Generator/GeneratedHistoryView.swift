import SwiftUI
import AppShared

/// "Recently generated" under the generator (contract 2026-12-01, G9): the passwords taken from the generator in the
/// last 30 days on this device, masked until revealed, with Copy and Delete, and Clear all. Hidden when the list is
/// empty or the vault is locked. Revealed values are dropped when the view goes away.
struct GeneratedHistorySection: View {
    private var box: GeneratedHistoryBox { GeneratedHistoryBox.shared }
    @State private var revealed: Set<String> = []
    @State private var confirmClear = false

    var body: some View {
        Group {
            if !box.entries.isEmpty {
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Text(GeneratedHistoryBox.title)
                            .font(.headline).foregroundStyle(Palette.text)
                            .accessibilityAddTraits(.isHeader)
                        Spacer()
                        Button(GeneratedHistoryBox.clearAllText, role: .destructive) { confirmClear = true }
                            .font(.subheadline)
                    }
                    VStack(spacing: 0) {
                        ForEach(box.entries) { entry in
                            row(entry)
                            if entry.id != box.entries.last?.id {
                                Rectangle().fill(Palette.separator).frame(height: 1).padding(.leading, 14)
                            }
                        }
                    }
                    .padding(.vertical, 4)
                    .lgkGroupSurface()
                    Text(GeneratedHistoryBox.note)
                        .font(.footnote).foregroundStyle(Palette.secondaryText)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .confirmationDialog(GeneratedHistoryBox.clearConfirmText, isPresented: $confirmClear, titleVisibility: .visible) {
                    Button(GeneratedHistoryBox.clearAllText, role: .destructive) {
                        revealed = []
                        box.clear()
                    }
                    Button("Cancel", role: .cancel) {}
                }
            }
        }
        .onAppear { box.reload() }
        .onDisappear { revealed = [] }
        // Never in clear text while the screen is recorded, mirrored or shared; a recording that starts after a
        // reveal hides the values again (as the detail screen does).
        .onChange(of: ScreenCaptureMonitor.shared.isCaptured, initial: true) { _, captured in if captured { revealed = [] } }
    }

    private func row(_ entry: GeneratedHistory.Entry) -> some View {
        let captured = ScreenCaptureMonitor.shared.isCaptured
        let shown = revealed.contains(entry.id) && !captured
        return VStack(alignment: .leading, spacing: 8) {
            valueText(entry, shown: shown)
            Text(GeneratedHistoryBox.madeFor(entry) + " · " + GeneratedHistoryBox.time(entry))
                .font(.footnote).foregroundStyle(Palette.secondaryText)
                .accessibilityHidden(true)
            HStack(spacing: 16) {
                Button(shown ? GeneratedHistoryBox.hideText : GeneratedHistoryBox.revealText) { toggle(entry) }
                    .disabled(captured)
                    .accessibilityLabel(shown ? GeneratedHistoryBox.hideLabel(entry) : GeneratedHistoryBox.revealLabel(entry))
                Button(GeneratedHistoryBox.copyText) { copy(entry) }
                    .accessibilityLabel(GeneratedHistoryBox.copyLabel(entry))
                Spacer()
                Button(GeneratedHistoryBox.deleteText, role: .destructive) {
                    revealed.remove(entry.id)
                    box.delete(entry.id)
                }
                .accessibilityLabel(GeneratedHistoryBox.deleteLabel(entry))
            }
            .font(.subheadline)
            .buttonStyle(.borderless)
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    @ViewBuilder
    private func valueText(_ entry: GeneratedHistory.Entry, shown: Bool) -> some View {
        if shown {
            Text(entry.value)
                .font(.system(.body, design: .monospaced))
                .foregroundStyle(Palette.text)
                // Copy goes through SecretClipboard (local only, cleared after a while), never a text selection.
                .textSelection(.disabled)
                .fixedSize(horizontal: false, vertical: true)
                .privacySensitive()
        } else {
            Text(GeneratedHistoryBox.mask)
                .font(.system(.body, design: .monospaced))
                .foregroundStyle(Palette.text)
                .privacySensitive()
                .accessibilityLabel(GeneratedHistoryBox.rowLabel(entry))
        }
    }

    private func toggle(_ entry: GeneratedHistory.Entry) {
        if revealed.contains(entry.id) {
            revealed.remove(entry.id)
        } else {
            revealed.insert(entry.id)
            AccessibilityNotification.Announcement(GeneratedHistoryBox.revealedAnnouncement).post()
        }
    }

    private func copy(_ entry: GeneratedHistory.Entry) {
        guard let value = box.value(of: entry.id) else { return }
        SecretClipboard.shared.copy(value)
    }
}
