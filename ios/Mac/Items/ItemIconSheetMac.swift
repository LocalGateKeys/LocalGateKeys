import SwiftUI
import AppKit
import UniformTypeIdentifiers
import AppSharedMac

/// The Mac's icon picker of one item (contract 2026-11-30 "custom item icons" I6), opened from the detail panel (click
/// the logo, or "Change icon" in its menu): a preview, "Choose picture…" (an open panel limited to images), "Use
/// automatic icon", the 14 symbols, and a search field over the bundled logos. Each choice is saved at once
/// (`ItemIconSave`, one store change) and the sheet closes; a picture that cannot be used, or the 300-picture cap,
/// shows its text here instead.
struct ItemIconSheetMac: View {
    let item: VaultItem
    let store: any ItemStore
    /// After a saved change (the window reloads the list).
    let onSaved: () -> Void
    let onClose: () -> Void
    @State private var query = ""
    @State private var problem: String?
    @State private var working = false
    @Environment(\.macTheme) private var theme

    private let columns = [GridItem(.adaptive(minimum: 44, maximum: 52), spacing: 10)]
    private let tileShape = RoundedRectangle(cornerRadius: 11, style: .continuous)

    init(item: VaultItem, store: any ItemStore, onSaved: @escaping () -> Void, onClose: @escaping () -> Void) {
        self.item = item; self.store = store; self.onSaved = onSaved; self.onClose = onClose
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                ItemLogo(item: item, size: 48).accessibilityHidden(true)
                Text(ItemIconText.title).font(.title3.weight(.semibold))
            }
            HStack(spacing: 10) {
                Button(ItemIconText.choosePicture) { choosePicture() }
                    .buttonStyle(PillButtonStyle(primary: false))
                    .accessibilityAddTraits(hasPicture ? .isSelected : [])
                Button(ItemIconText.automatic) { choose(nil) }
                    .buttonStyle(PillButtonStyle(primary: false))
                    .accessibilityAddTraits(item.icon == nil ? .isSelected : [])
            }
            Text(ItemIconText.pictureNote)
                .font(.system(size: 12)).foregroundStyle(theme.textMuted).fixedSize(horizontal: false, vertical: true)
            if let problem {
                Text(problem).font(.system(size: 12.5)).foregroundStyle(theme.warning)
                    .fixedSize(horizontal: false, vertical: true)
            }
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    Text(ItemIconText.symbols).font(.headline).accessibilityAddTraits(.isHeader)
                    LazyVGrid(columns: columns, alignment: .leading, spacing: 10) {
                        ForEach(IconStates.glyphs, id: \.self) { name in symbolButton(name) }
                    }
                    Text(ItemIconText.logos).font(.headline).accessibilityAddTraits(.isHeader)
                    TextField(ItemIconText.search, text: $query).glassField()
                    if filteredLogos.isEmpty {
                        Text(ItemIconText.noLogos).font(.system(size: 12.5)).foregroundStyle(theme.textMuted)
                    } else {
                        LazyVGrid(columns: columns, alignment: .leading, spacing: 10) {
                            ForEach(filteredLogos, id: \.slug) { logo in logoButton(logo) }
                        }
                    }
                }
            }
            .frame(minHeight: 260, maxHeight: 420)
            HStack {
                Spacer()
                Button("Cancel", action: onClose).buttonStyle(GlassButtonStyle()).keyboardShortcut(.cancelAction)
            }
        }
        .disabled(working)
        .padding(24).frame(width: 480).background(WashBackground()).foregroundStyle(theme.text)
    }

    private var filteredLogos: [SiteLogo] { ItemIconPicture.logos(matching: query) }

    private var hasPicture: Bool {
        if case .png? = item.icon?.choice { return true }
        return false
    }

    private func symbolButton(_ name: String) -> some View {
        let chosen = item.icon?.choice == IconStates.Choice.glyph(name)
        let tint = ItemLogo.kindTint(item.kind)
        return Button { choose(.glyph(name)) } label: {
            Image(systemName: ItemIconPicture.symbolName(name) ?? "questionmark")
                .font(.system(size: 18, weight: .medium))
                .foregroundStyle(tint)
                .frame(width: 44, height: 44)
                .background(tint.opacity(0.14), in: tileShape)
                .overlay(tileShape.stroke(chosen ? theme.accent : Color.clear, lineWidth: 2.5))
                .contentShape(tileShape)
        }
        .buttonStyle(.plain)
        .help(ItemIconText.glyph(name))
        .accessibilityLabel(ItemIconText.glyph(name))
        .accessibilityAddTraits(chosen ? .isSelected : [])
    }

    private func logoButton(_ logo: SiteLogo) -> some View {
        let chosen = item.icon?.choice == IconStates.Choice.logo(logo.slug)
        return Button { choose(.logo(logo.slug)) } label: {
            Image(logo.imageName).renderingMode(.template).resizable().scaledToFit()
                .foregroundStyle(logo.isLight ? Color.black : Color.white)
                .padding(10)
                .frame(width: 44, height: 44)
                .background(logo.color, in: tileShape)
                .overlay(tileShape.stroke(chosen ? theme.accent : Color.clear, lineWidth: 2.5))
                .contentShape(tileShape)
        }
        .buttonStyle(.plain)
        .help(logo.title)
        .accessibilityLabel(logo.title)
        .accessibilityAddTraits(chosen ? .isSelected : [])
    }

    private func choose(_ choice: IconStates.Choice?) {
        finish(ItemIconSave.apply(choice, itemID: item.id, store: store, clock: SystemClock()))
    }

    /// An open panel limited to images; a file over 5 MB is refused before it is read.
    private func choosePicture() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [.image]
        panel.prompt = ItemIconText.choosePicture
        guard panel.runModal() == .OK, let url = panel.url else { return }
        problem = nil
        let size = (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize ?? 0
        guard size > 0, size <= ItemIconPicture.maxInputBytes, let data = try? Data(contentsOf: url) else {
            problem = ItemIconText.badPicture
            return
        }
        working = true
        Task {
            let outcome = await ItemIconSave.applyPicture(data, itemID: item.id, store: store, clock: SystemClock())
            working = false
            finish(outcome)
        }
    }

    private func finish(_ outcome: ItemIconSave.Outcome) {
        switch outcome {
        case .saved:
            AccessibilityNotification.Announcement(ItemIconText.saved).post()
            onSaved()
            onClose()
        case .unchanged: onClose()
        case .failed(let text): problem = text
        }
    }
}
