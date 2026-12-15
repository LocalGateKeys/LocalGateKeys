import SwiftUI
import AppSharedMac

/// What the middle panel lists: the sidebar row's items, then the search within them (desktop ranking).
enum ItemListFilter {
    static func apply(_ items: [VaultItem], selection: SidebarSelection, query: String,
                      memberships: [String: [String]] = [:]) -> [VaultItem] {
        VaultSearch.rank(SidebarModel.filter(items, by: selection, memberships: memberships), query: query)
    }
}

/// Small record edits made outside the editor.
enum ItemActions {
    /// `readOnly`: the item is in a collection shared with this vault as view only (sub-plan 07; Windows
    /// `check_writable` runs after a favourite change too).
    enum Failure: Error { case notFound, readOnly }

    /// Stars or un-stars an item: the record's `favorite` field, as the iPhone and Windows store it, saved
    /// through the store like the editor's saves (normal form, wrapper, `updated_at` stamped).
    static func setFavourite(id: String, _ on: Bool, store: any ItemStore, clock: any UnixClock) throws {
        var snap = try store.load()
        guard case .object(let w)? = snap.records[id], case .string(let nsRaw)? = w["ns"],
              let ns = Namespace(rawValue: nsRaw), ns != .heir, case .object(var record)? = w["record"] else { throw Failure.notFound }
        guard record["favorite"] != .bool(on) else { return }
        if EditorModel.itemIsReadOnly(id, in: snap) { throw Failure.readOnly }
        record["favorite"] = .bool(on)
        record["updated_at"] = .int(clock.now)
        let normal = try Normalise.normalForm(ns: ns, record: .object(record))
        snap.records[id] = Wrapper.make(ns: ns, record: normal)
        try store.commit(StoreChange(baseRevision: snap.revision, records: snap.records, meta: snap.meta, sync: snap.sync))
    }

    /// The item's first web address: a login's page address (`VaultItem.pageAddress`: its origin, or an imported
    /// full address on it), a bookmark's URL, else a `url` field. http(s) only.
    static func website(_ item: VaultItem) -> URL? {
        let candidates = [VaultItem.pageAddress(item.record["scope"]?.objectValue),
                          item.record["payload"]?.objectValue?["url"]?.stringValue,
                          item.record["url"]?.stringValue]
        for case let s? in candidates {
            if let url = URL(string: s.trimmingCharacters(in: .whitespaces)),
               let scheme = url.scheme?.lowercased(), scheme == "https" || scheme == "http", url.host != nil { return url }
        }
        return nil
    }
}

/// What a list row offers (selected row's buttons, right-click menu). Each returns nil when the item has nothing to
/// do there, so the entry is left out.
struct ItemRowActions {
    var copyUsername: @MainActor (VaultItem) -> (() -> Void)? = { _ in nil }
    var copyPassword: @MainActor (VaultItem) -> (() -> Void)? = { _ in nil }
    var copyCode: @MainActor (VaultItem) -> (() -> Void)? = { _ in nil }
    var edit: @MainActor (VaultItem) -> (() -> Void)? = { _ in nil }
    var moveToTrash: @MainActor (VaultItem) -> (() -> Void)? = { _ in nil }
}

/// The item list of the middle panel. ↑/↓ move the selection (the detail panel follows), Return or Space
/// (or a double-click) opens the item in the detail panel.
struct ItemListView: View {
    let items: [VaultItem]
    @Binding var selection: String?
    var focused: FocusState<Bool>.Binding
    var onOpen: (String) -> Void = { _ in }
    /// The row's health tag (Breached / Weak / Reused).
    var tag: (String) -> String? = { _ in nil }
    /// Scrolls with the list, above it: the overview, title and chips.
    var header: AnyView = AnyView(EmptyView())
    /// Copy buttons on the selected row and the right-click menu (nil: neither).
    var rowActions: ItemRowActions? = nil
    /// Shown instead of the rows when there are none.
    var emptyText: String = ""
    /// Multi-selection (⌘-click, ⇧-click, ⌘A, Select mode); nil: single selection only.
    var marked: Binding<Set<String>>? = nil
    /// Select mode: checkboxes on the rows and a plain click toggles.
    var selecting: Bool = false
    /// The bulk actions for the right-click menu of a marked row while two or more are marked.
    var bulk: BulkItemActions? = nil
    @Environment(\.macTheme) private var theme

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                header
                if items.isEmpty {
                    Text(emptyText).foregroundStyle(theme.textMuted)
                        .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 2)
                } else {
                    LazyVStack(spacing: 0) {
                        ForEach(Array(items.enumerated()), id: \.element.id) { index, item in
                            if index > 0 { Rectangle().fill(theme.line).frame(height: 1) }
                            let multi = markedIDs.count > 1
                            let isMarked = markedIDs.contains(item.id)
                            let selected = multi ? isMarked : item.id == selection
                            // The checkbox sits outside the row's tap, double-click and context-menu gestures so it
                            // stays its own hittable button.
                            HStack(spacing: 0) {
                                if selecting { checkbox(item, isMarked || (!multi && item.id == selection)) { toggle(item.id) } }
                                ItemRow(item: item, selected: selected, tag: tag(item.id),
                                        onCopyUsername: selected && !multi ? rowActions?.copyUsername(item) : nil,
                                        onCopyPassword: selected && !multi ? rowActions?.copyPassword(item) : nil)
                                    .contentShape(Rectangle())
                                    .onTapGesture { click(item.id) }
                                    .simultaneousGesture(TapGesture(count: 2).onEnded {
                                        guard !selecting else { return }
                                        marked?.wrappedValue = []; selection = item.id; onOpen(item.id)
                                    })
                                    .contextMenu {
                                        if multi, isMarked, let bulk { BulkActionMenuItems(count: markedIDs.count, actions: bulk) }
                                        else if let rowActions { contextMenu(item, rowActions) }
                                    }
                                    .accessibilityActions { if let rowActions { accessibilityActions(item, rowActions) } }
                            }
                                .background(selected && selecting ? theme.selection : .clear)
                                .id(item.id)
                        }
                    }
                    .background(theme.card, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                }
            }
            .scrollIndicators(.automatic)
            .softBottomEdge()
            .focusable()
            .focusEffectDisabled()
            .focused(focused)
            .onKeyPress(.downArrow) { move(1, proxy); return .handled }
            .onKeyPress(.upArrow) { move(-1, proxy); return .handled }
            .onKeyPress(.return) { open(); return .handled }
            .onKeyPress(.space) { open(); return .handled }
            .onKeyPress(characters: .init(charactersIn: "aA"), phases: .down) { press in
                guard press.modifiers.contains(.command), marked != nil else { return .ignored }
                selectAll()
                return .handled
            }
            .onChange(of: selection) { _, id in if let id { withAnimation(.easeOut(duration: 0.12)) { proxy.scrollTo(id) } } }
        }
    }

    /// VoiceOver actions on every row (VO-⌘-Space), so copying needs no trip into the detail panel.
    @ViewBuilder private func accessibilityActions(_ item: VaultItem, _ actions: ItemRowActions) -> some View {
        if let user = actions.copyUsername(item) { Button(String(localized: "Copy username"), action: user) }
        if let password = actions.copyPassword(item) { Button(String(localized: "Copy password"), action: password) }
        if let code = actions.copyCode(item) { Button(String(localized: "Copy 2FA code"), action: code) }
    }

    /// Right-click on a row: copy username, password, 2FA code; Edit; Move to trash (entries the item lacks are left out).
    @ViewBuilder private func contextMenu(_ item: VaultItem, _ actions: ItemRowActions) -> some View {
        let user = actions.copyUsername(item)
        let password = actions.copyPassword(item)
        let code = actions.copyCode(item)
        let edit = actions.edit(item)
        let trash = actions.moveToTrash(item)
        if let user { Button(String(localized: "Copy username"), action: user) }
        if let password { Button(String(localized: "Copy password"), action: password) }
        if let code { Button(String(localized: "Copy 2FA code"), action: code) }
        if user != nil || password != nil || code != nil, edit != nil || trash != nil { Divider() }
        if let edit { Button(String(localized: "Edit"), action: edit) }
        if let trash { Button(String(localized: "Move to Recently deleted"), action: trash) }
    }

    private var markedIDs: Set<String> { marked?.wrappedValue ?? [] }

    /// A click on a row: plain selects it alone, ⌘ (or Select mode) toggles it, ⇧ extends from the selection.
    private func click(_ id: String) {
        focused.wrappedValue = true
        guard let marked else { selection = id; return }
        let mods = NSApp.currentEvent?.modifierFlags ?? []
        let kind = ItemMultiSelection.click(mods, selecting: selecting)
        if kind == .plain { marked.wrappedValue = []; selection = id; lastAnchor = id; return }
        let next = ItemMultiSelection.apply(kind, id: id, marked: marked.wrappedValue, anchor: lastAnchor ?? selection,
                                            order: items.map(\.id))
        if next.count <= 1 {
            marked.wrappedValue = []
            selection = next.first
        } else {
            marked.wrappedValue = next
        }
        if kind == .toggle { lastAnchor = id }
    }

    /// The checkbox: toggles the row whatever modifier keys are held.
    private func toggle(_ id: String) {
        focused.wrappedValue = true
        guard let marked else { selection = id; return }
        let next = ItemMultiSelection.apply(.toggle, id: id, marked: marked.wrappedValue, anchor: lastAnchor ?? selection,
                                            order: items.map(\.id))
        if next.count <= 1 { marked.wrappedValue = []; selection = next.first } else { marked.wrappedValue = next }
        lastAnchor = id
    }

    /// The row a later ⇧-click extends from (the last plain or ⌘-clicked row).
    @State private var lastAnchor: String?

    private func selectAll() {
        guard let marked, items.count > 0 else { return }
        if items.count == 1 { marked.wrappedValue = []; selection = items[0].id } else { marked.wrappedValue = Set(items.map(\.id)) }
    }

    /// Select mode's checkbox: a real button (28x28 hit area) that toggles the row's mark.
    private func checkbox(_ item: VaultItem, _ on: Bool, _ action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: on ? "checkmark.circle.fill" : "circle")
                .font(.system(size: 16)).foregroundStyle(on ? theme.link : theme.textFaint)
                .frame(width: 28, height: 28).contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .padding(.leading, 6)
        .accessibilityAddTraits(on ? .isSelected : [])
        .accessibilityLabel(on ? String(localized: "Selected") : String(localized: "Not selected"))
            .accessibilityIdentifier("row.checkbox")
    }

    private func move(_ step: Int, _ proxy: ScrollViewProxy) {
        guard !items.isEmpty else { return }
        marked?.wrappedValue = []
        let current = items.firstIndex { $0.id == selection }
        let next = current.map { min(max($0 + step, 0), items.count - 1) } ?? 0
        selection = items[next].id
    }

    private func open() {
        if selection == nil { selection = items.first?.id }
        if let selection { onOpen(selection) }
    }
}
