import SwiftUI
import PhotosUI
import AppShared

/// The icon picker of one item (contract 2026-11-30 "custom item icons" I6), opened from the detail screen's avatar:
/// a preview, "Choose picture…" (PhotosPicker, images only: no photo-library permission), "Use automatic icon", the 14
/// symbols, and a search field over the bundled logos. Each choice is saved at once (`ItemIconSave`, one store change)
/// and the sheet closes; a picture that cannot be used, or the 300-picture cap, shows its text here instead.
struct ItemIconSheet: View {
    let item: VaultItem
    let store: any ItemStore
    /// After a saved change: the detail screen reloads its item and shows "Icon changed".
    let onSaved: () -> Void
    @State private var photo: PhotosPickerItem?
    @State private var query = ""
    @State private var problem: String?
    @State private var working = false
    @Environment(\.dismiss) private var dismiss

    private let columns = [GridItem(.adaptive(minimum: 56, maximum: 72), spacing: 12)]
    private let tileShape = RoundedRectangle(cornerRadius: 16, style: .continuous)

    init(item: VaultItem, store: any ItemStore, onSaved: @escaping () -> Void) {
        self.item = item; self.store = store; self.onSaved = onSaved
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    ItemAvatar(item: item, size: 72)
                        .frame(maxWidth: .infinity)
                        .accessibilityHidden(true)
                    pictureAndAutomatic
                    if let problem {
                        Text(problem).font(.footnote).foregroundStyle(Color.red)
                            .accessibilityAddTraits(.isStaticText)
                    }
                    Text(ItemIconText.symbols).font(.headline).foregroundStyle(Palette.text)
                        .accessibilityAddTraits(.isHeader)
                    LazyVGrid(columns: columns, spacing: 12) {
                        ForEach(IconStates.glyphs, id: \.self) { name in symbolButton(name) }
                    }
                    Text(ItemIconText.logos).font(.headline).foregroundStyle(Palette.text)
                        .accessibilityAddTraits(.isHeader)
                    TextField(ItemIconText.search, text: $query)
                        .textFieldStyle(.roundedBorder)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    if filteredLogos.isEmpty {
                        Text(ItemIconText.noLogos).font(.footnote).foregroundStyle(Palette.secondaryText)
                    } else {
                        LazyVGrid(columns: columns, spacing: 12) {
                            ForEach(filteredLogos, id: \.slug) { logo in logoButton(logo) }
                        }
                    }
                }
                .padding(16)
            }
            .disabled(working)
            .lgkAuroraBackground()
            .navigationTitle(ItemIconText.title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
        }
        .presentationBackground { AuroraBackground() }
        .onChange(of: photo) { _, picked in loadPhoto(picked) }
    }

    private var pictureAndAutomatic: some View {
        VStack(alignment: .leading, spacing: 10) {
            PhotosPicker(selection: $photo, matching: .images, photoLibrary: .shared()) {
                Label(ItemIconText.choosePicture, systemImage: "photo")
            }
            .buttonStyle(.bordered).tint(Palette.accent)
            .accessibilityAddTraits(hasPicture ? .isSelected : [])
            Text(ItemIconText.pictureNote).font(.footnote).foregroundStyle(Palette.secondaryText)
            Button { choose(nil) } label: { Label(ItemIconText.automatic, systemImage: "wand.and.stars") }
                .buttonStyle(.bordered).tint(Palette.accent)
                .accessibilityAddTraits(item.icon == nil ? .isSelected : [])
        }
    }

    private var filteredLogos: [SiteLogo] { ItemIconPicture.logos(matching: query) }

    private var hasPicture: Bool {
        if case .png? = item.icon?.choice { return true }
        return false
    }

    private func symbolButton(_ name: String) -> some View {
        let chosen = item.icon?.choice == IconStates.Choice.glyph(name)
        let tint = VaultRow.tint(item.kind)
        return Button { choose(.glyph(name)) } label: {
            Image(systemName: ItemIconPicture.symbolName(name) ?? "questionmark")
                .font(.system(size: 22, weight: .medium))
                .foregroundStyle(tint)
                .frame(width: 56, height: 56)
                .background(tint.opacity(0.14), in: tileShape)
                .overlay(tileShape.stroke(chosen ? Palette.accent : Color.clear, lineWidth: 3))
        }
        .buttonStyle(.plain)
        .accessibilityLabel(ItemIconText.glyph(name))
        .accessibilityAddTraits(chosen ? .isSelected : [])
    }

    private func logoButton(_ logo: SiteLogo) -> some View {
        let chosen = item.icon?.choice == IconStates.Choice.logo(logo.slug)
        return Button { choose(.logo(logo.slug)) } label: {
            Image(logo.imageName).renderingMode(.template).resizable().scaledToFit()
                .foregroundStyle(logo.isLight ? Color.black : Color.white)
                .padding(13)
                .frame(width: 56, height: 56)
                .background(logo.color, in: tileShape)
                .overlay(tileShape.stroke(chosen ? Palette.accent : Color.clear, lineWidth: 3))
        }
        .buttonStyle(.plain)
        .accessibilityLabel(logo.title)
        .accessibilityAddTraits(chosen ? .isSelected : [])
    }

    private func choose(_ choice: IconStates.Choice?) {
        finish(ItemIconSave.apply(choice, itemID: item.id, store: store, clock: SystemClock()))
    }

    private func loadPhoto(_ picked: PhotosPickerItem?) {
        guard let picked else { return }
        photo = nil
        working = true
        problem = nil
        Task {
            let data = try? await picked.loadTransferable(type: Data.self)
            let outcome = await ItemIconSave.applyPicture(data, itemID: item.id, store: store, clock: SystemClock())
            working = false
            finish(outcome)
        }
    }

    private func finish(_ outcome: ItemIconSave.Outcome) {
        switch outcome {
        case .saved: onSaved(); dismiss()
        case .unchanged: dismiss()
        case .failed(let text): problem = text
        }
    }
}
