import SwiftUI
import AppKit
import AppSharedMac

/// Multi-selection on the item list: ⌘-click toggles a row, ⇧-click selects the range from the anchor, ⌘A selects
/// every listed item, and the "Select" toggle shows checkboxes so a plain click toggles too.
enum ItemMultiSelection {
    enum Click: Equatable { case plain, toggle, range }

    /// The kind of click from the modifier keys held (⌘ toggles, ⇧ extends; select mode makes a plain click toggle).
    static func click(_ modifiers: NSEvent.ModifierFlags, selecting: Bool) -> Click {
        if modifiers.contains(.shift) { return .range }
        if modifiers.contains(.command) || selecting { return .toggle }
        return .plain
    }

    /// The marked ids after a click on `id`. `anchor` is the single selection (or the last clicked row).
    static func apply(_ click: Click, id: String, marked: Set<String>, anchor: String?, order: [String]) -> Set<String> {
        switch click {
        case .plain:
            return [id]
        case .toggle:
            var next = marked
            if next.isEmpty, let anchor, anchor != id { next.insert(anchor) }
            if next.contains(id) { next.remove(id) } else { next.insert(id) }
            return next
        case .range:
            guard let anchor, let a = order.firstIndex(of: anchor), let b = order.firstIndex(of: id) else { return [id] }
            return marked.union(order[min(a, b)...max(a, b)])
        }
    }

    /// "N items selected".
    static func countText(_ n: Int) -> String { String(localized: "\(n) items selected") }
}

/// The bulk actions offered for two or more marked items (nil: not offered here).
struct BulkItemActions {
    var delete: (() -> Void)?
    /// The collections an item can move to, by id and name.
    var collections: [(id: String, name: String)] = []
    var moveToCollection: ((String) -> Void)?
    /// True when every marked item is a favourite already (the action un-stars them).
    var allFavourite = false
    var favourite: (() -> Void)?
    var export: (() -> Void)?
    var clear: () -> Void = {}
}

/// The bar above the list while two or more items are marked: Delete, Move to collection, Favourite, Export.
struct BulkActionBar: View {
    let count: Int
    let actions: BulkItemActions
    /// False while the list header's Select toggle already reads "Done" (one Done on screen).
    var showDone = true
    @Environment(\.macTheme) private var theme

    var body: some View {
        HStack(spacing: 8) {
            Text(ItemMultiSelection.countText(count)).font(.system(size: 13, weight: .semibold)).foregroundStyle(theme.text)
                .accessibilityIdentifier("bulk.count")
            Spacer(minLength: 4)
            BulkActionButtons(count: count, actions: actions)
            if showDone {
                Button(String(localized: "Done")) { actions.clear() }
                    .buttonStyle(GlassButtonStyle())
                    .accessibilityLabel(String(localized: "Clear selection"))
            }
        }
        .padding(.horizontal, 10).padding(.vertical, 7)
        .background(theme.card, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .accessibilityElement(children: .contain)
        .accessibilityLabel(String(localized: "Bulk actions"))
        .accessibilityIdentifier("bulk.bar")
    }
}

/// The bulk action buttons, shared by the bar and the detail panel.
struct BulkActionButtons: View {
    let count: Int
    let actions: BulkItemActions
    var iconOnly = true

    var body: some View {
        if iconOnly {
            HStack(spacing: 6) { buttons }.labelStyle(.iconOnly).buttonStyle(GlassButtonStyle())
        } else {
            // The detail panel: two rows of two so long titles (Export…) never clip at the pane's edge.
            Grid(horizontalSpacing: 8, verticalSpacing: 8) { buttons }
                .labelStyle(.titleAndIcon).buttonStyle(GlassButtonStyle()).fixedSize()
        }
    }

    @ViewBuilder private var buttons: some View {
        let v = buttonViews
        if iconOnly { v.0; v.1; v.2; v.3 } else {
            GridRow { v.0; v.1 }
            GridRow { v.2; v.3 }
        }
    }

    private var buttonViews: (some View, some View, some View, some View) {
        (
            Button(role: .destructive) { actions.delete?() } label: { Label(String(localized: "Delete"), systemImage: "trash") }
                .disabled(actions.delete == nil)
                .help(String(localized: "Move \(count) items to Recently deleted"))
                .accessibilityLabel(String(localized: "Delete \(count) items"))
                .accessibilityIdentifier("bulk.delete"),
            Menu {
                ForEach(actions.collections, id: \.id) { c in
                    Button(c.name) { actions.moveToCollection?(c.id) }
                }
            } label: { Label(String(localized: "Move to"), systemImage: "folder") }
                .menuStyle(.borderlessButton).fixedSize()
                .disabled(actions.moveToCollection == nil || actions.collections.isEmpty)
                .accessibilityLabel(String(localized: "Move \(count) items to a collection"))
                .accessibilityIdentifier("bulk.move"),
            Button { actions.favourite?() } label: {
                Label(actions.allFavourite ? String(localized: "Unfavourite") : String(localized: "Favourite"),
                      systemImage: actions.allFavourite ? "star.slash" : "star")
            }
            .disabled(actions.favourite == nil)
            .accessibilityIdentifier("bulk.favourite"),
            Button { actions.export?() } label: { Label(String(localized: "Export…"), systemImage: "square.and.arrow.up") }
                .disabled(actions.export == nil)
                .accessibilityLabel(String(localized: "Export \(count) selected items"))
                .accessibilityIdentifier("bulk.export")
        )
    }
}

/// The same actions as menu entries (right-click on a marked row).
struct BulkActionMenuItems: View {
    let count: Int
    let actions: BulkItemActions

    var body: some View {
        Text(ItemMultiSelection.countText(count))
        if let delete = actions.delete { Button(String(localized: "Move \(count) items to Recently deleted"), action: delete) }
        if let move = actions.moveToCollection, !actions.collections.isEmpty {
            Menu(String(localized: "Move to collection")) {
                ForEach(actions.collections, id: \.id) { c in Button(c.name) { move(c.id) } }
            }
        }
        if let fav = actions.favourite {
            Button(actions.allFavourite ? String(localized: "Unfavourite") : String(localized: "Favourite"), action: fav)
        }
        if let export = actions.export { Button(String(localized: "Export selected…"), action: export) }
        Divider()
        Button(String(localized: "Clear selection"), action: actions.clear)
    }
}

/// The detail panel while several items are marked.
struct MultiSelectedPanel: View {
    let count: Int
    let actions: BulkItemActions
    @Environment(\.macTheme) private var theme

    var body: some View {
        VStack(spacing: 14) {
            Image(systemName: "square.stack.3d.up").font(.system(size: 34)).foregroundStyle(theme.textMuted)
                .accessibilityHidden(true)
            Text(ItemMultiSelection.countText(count)).font(.system(size: 17, weight: .semibold)).foregroundStyle(theme.text)
                .accessibilityIdentifier("detail.multiCount")
            BulkActionButtons(count: count, actions: actions, iconOnly: false)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
