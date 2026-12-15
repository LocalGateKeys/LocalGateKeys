import SwiftUI
import AppSharedMac

/// "Recently generated" under the sidebar's generator (contract 2026-12-01, G9), the Mac counterpart of the iPhone's
/// `GeneratedHistorySection`: masked rows with Show, Copy and Delete, and Clear all. Hidden when empty or locked;
/// revealed values are dropped when the page goes away.
struct GeneratedHistoryMacSection: View {
    @Environment(\.macTheme) private var theme
    @State private var revealed: Set<String> = []
    @State private var confirmClear = false
    private var box: GeneratedHistoryBox { GeneratedHistoryBox.shared }

    var body: some View {
        Group {
            if !box.entries.isEmpty {
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Text(GeneratedHistoryBox.title).font(.system(size: 15, weight: .semibold))
                            .accessibilityAddTraits(.isHeader)
                        Spacer()
                        Button(GeneratedHistoryBox.clearAllText) { confirmClear = true }
                            .buttonStyle(PillButtonStyle(primary: false))
                    }
                    VStack(spacing: 0) {
                        ForEach(box.entries) { entry in
                            row(entry)
                            if entry.id != box.entries.last?.id {
                                Rectangle().fill(theme.line).frame(height: 1)
                            }
                        }
                    }
                    .padding(.horizontal, 12)
                    .background(theme.card, in: RoundedRectangle(cornerRadius: MacTheme.radiusGroup, style: .continuous))
                    Text(GeneratedHistoryBox.note)
                        .font(.system(size: 12)).foregroundStyle(theme.textMuted)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(16)
                .frame(width: 360, alignment: .leading)
                .confirmationDialog(GeneratedHistoryBox.clearConfirmText, isPresented: $confirmClear) {
                    Button(GeneratedHistoryBox.clearAllText, role: .destructive) {
                        revealed = []
                        box.clear()
                    }
                    Button("Cancel", role: .cancel) {}
                }
            }
        }
        .foregroundStyle(theme.text)
        .font(.system(size: 13))
        .onAppear { box.reload() }
        .onDisappear { revealed = [] }
    }

    private func row(_ entry: GeneratedHistory.Entry) -> some View {
        let shown = revealed.contains(entry.id)
        return VStack(alignment: .leading, spacing: 6) {
            valueText(entry, shown: shown)
            Text(GeneratedHistoryBox.madeFor(entry) + " · " + GeneratedHistoryBox.time(entry))
                .font(.system(size: 12)).foregroundStyle(theme.textMuted)
                .accessibilityHidden(true)
            HStack(spacing: 12) {
                Button(shown ? GeneratedHistoryBox.hideText : GeneratedHistoryBox.revealText) { toggle(entry) }
                    .accessibilityLabel(shown ? GeneratedHistoryBox.hideLabel(entry) : GeneratedHistoryBox.revealLabel(entry))
                Button(GeneratedHistoryBox.copyText) { copy(entry) }
                    .accessibilityLabel(GeneratedHistoryBox.copyLabel(entry))
                Spacer()
                Button(GeneratedHistoryBox.deleteText) {
                    revealed.remove(entry.id)
                    box.delete(entry.id)
                }
                .foregroundStyle(theme.danger)
                .accessibilityLabel(GeneratedHistoryBox.deleteLabel(entry))
            }
            .buttonStyle(.plain)
            .foregroundStyle(theme.link)
        }
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    @ViewBuilder
    private func valueText(_ entry: GeneratedHistory.Entry, shown: Bool) -> some View {
        if shown {
            Text(entry.value)
                .font(.system(size: 14, design: .monospaced))
                .textSelection(.enabled)
                .lineLimit(3).fixedSize(horizontal: false, vertical: true)
        } else {
            Text(GeneratedHistoryBox.mask)
                .font(.system(size: 14, design: .monospaced))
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
        MacClipboard.shared.copy(value, concealed: true)
    }
}
