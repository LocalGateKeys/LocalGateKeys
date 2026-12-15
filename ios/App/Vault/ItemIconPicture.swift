import SwiftUI
import ImageIO
import UniformTypeIdentifiers
import CryptoKit
#if os(macOS)
import AppKit
import AppSharedMac
#else
import UIKit
import AppShared
#endif

/// Custom item icons on screen, shared by the iPhone and the Mac (contract 2026-11-30 "custom item icons" I5/I6).
/// The choice itself is LGKCore `ItemIcons` (one `ic:<item id>` record, synced like a collection membership).
///
/// Drawing order everywhere (`ItemAvatar`, `ItemLogo`): the custom picture, the chosen logo, the chosen symbol in the
/// item kind's tint, then the automatic icon. A logo or symbol this build does not know falls through to automatic.
enum ItemIconPicture {
    /// A chosen file over this is refused before any decoder sees it.
    static let maxInputBytes = 5 * 1024 * 1024
    /// Fit inside 96 x 96; a PNG still over 32 KB is redone at 64 x 64 (contract I5).
    static let sides = [96, 64]

    /// The PNG to store for a picture the person chose (PNG, JPEG, HEIC, …): scaled to fit inside 96 x 96 keeping its
    /// aspect ratio (never enlarged), drawn on a transparent RGBA canvas and PNG-encoded; 64 x 64 when the 96 one is
    /// over 32 KB. nil when it cannot be used (too big, not an image, still over 32 KB).
    static func scaled(_ data: Data) -> [UInt8]? {
        guard !data.isEmpty, data.count <= maxInputBytes,
              let source = CGImageSourceCreateWithData(data as CFData, [kCGImageSourceShouldCache: false] as CFDictionary),
              CGImageSourceGetCount(source) >= 1 else { return nil }
        for side in sides {
            guard let png = render(source, side: side) else { return nil }
            if IconStates.pngBytesOK(png) { return png }
        }
        return nil
    }

    /// The first frame of `source` fitted inside `side` x `side` as RGBA PNG bytes.
    static func render(_ source: CGImageSource, side: Int) -> [UInt8]? {
        guard let thumb = CGImageSourceCreateThumbnailAtIndex(source, 0, [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceThumbnailMaxPixelSize: side,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceShouldCacheImmediately: true,
        ] as CFDictionary), thumb.width >= 1, thumb.height >= 1 else { return nil }
        let size = fitted(width: thumb.width, height: thumb.height, side: side)
        guard let space = CGColorSpace(name: CGColorSpace.sRGB),
              let context = CGContext(data: nil, width: size.width, height: size.height, bitsPerComponent: 8, bytesPerRow: 0,
                                      space: space, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else { return nil }
        let rect = CGRect(x: 0, y: 0, width: size.width, height: size.height)
        context.clear(rect)   // transparent background
        context.interpolationQuality = .high
        context.draw(thumb, in: rect)
        guard let image = context.makeImage() else { return nil }
        let out = NSMutableData()
        guard let dest = CGImageDestinationCreateWithData(out, UTType.png.identifier as CFString, 1, nil) else { return nil }
        CGImageDestinationAddImage(dest, image, nil)
        guard CGImageDestinationFinalize(dest) else { return nil }
        return [UInt8](out as Data)
    }

    /// `width` x `height` scaled down (never up) to fit inside `side` x `side`, each at least 1.
    static func fitted(width: Int, height: Int, side: Int) -> (width: Int, height: Int) {
        let longest = max(width, height)
        guard longest > side else { return (max(1, width), max(1, height)) }
        let scale = Double(side) / Double(longest)
        return (max(1, min(side, Int((Double(width) * scale).rounded()))),
                max(1, min(side, Int((Double(height) * scale).rounded()))))
    }

    /// The SF Symbol of a built-in symbol name (contract I6 table); nil for a name this build does not know.
    static func symbolName(_ glyph: String) -> String? {
        let table: [String: String] = [
            "globe": "globe", "desktop": "desktopcomputer", "note": "note.text", "card": "creditcard",
            "person": "person.text.rectangle", "bookmark": "bookmark", "wifi": "wifi", "key": "key.horizontal",
            "bank": "building.columns", "passkey": "person.badge.key", "receipt": "bag", "shield": "checkmark.shield",
            "repeat": "repeat.circle", "doc": "doc",
        ]
        return table[glyph]
    }

    /// The bundled logo of a slug; nil for one this build does not have.
    static func logo(_ slug: String) -> SiteLogo? { SiteLogos.shared.logos[slug] }

    /// Every bundled logo, by title (the picker's grid).
    static let allLogos: [SiteLogo] = SiteLogos.shared.logos.values.sorted {
        let a = $0.title.lowercased(), b = $1.title.lowercased()
        return a != b ? a < b : $0.slug < $1.slug
    }

    /// The logos whose title or slug contains `query` (all for an empty query).
    static func logos(matching query: String) -> [SiteLogo] {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if q.isEmpty { return allLogos }
        return allLogos.filter { $0.title.lowercased().contains(q) || $0.slug.contains(q) }
    }
}

/// The texts of the icon picker (keys shared with Windows `itemIcon.*` where the wording matches).
enum ItemIconText {
    static var title: String { String(localized: "itemIcon.title", defaultValue: "Icon") }
    static var change: String { String(localized: "itemIcon.change", defaultValue: "Change icon") }
    static func changeFor(_ name: String) -> String {
        String(localized: "itemIcon.changeFor", defaultValue: "Change icon for \(name)")
    }
    static var choosePicture: String { String(localized: "itemIcon.choosePicture", defaultValue: "Choose picture…") }
    static var pictureNote: String {
        String(localized: "itemIcon.pictureNote",
               defaultValue: "The picture is saved in your vault and syncs to your other devices once they have this version. It is not sent anywhere else.")
    }
    static var logos: String { String(localized: "itemIcon.logos", defaultValue: "Logos") }
    static var search: String { String(localized: "itemIcon.search", defaultValue: "Search logos") }
    static var noLogos: String { String(localized: "itemIcon.noLogos", defaultValue: "No logo matches.") }
    static var symbols: String { String(localized: "itemIcon.symbols", defaultValue: "Symbols") }
    static var automatic: String { String(localized: "itemIcon.automatic", defaultValue: "Use automatic icon") }
    static var saved: String { String(localized: "itemIcon.saved", defaultValue: "Icon changed") }
    static var badPicture: String {
        String(localized: "itemIcon.err.image", defaultValue: "That picture could not be used. Choose a PNG or JPEG picture under 5 MB.")
    }
    static var tooMany: String {
        String(localized: "itemIcon.err.limit",
               defaultValue: "You can have up to 300 picture icons. Remove one, or choose a logo or symbol.")
    }
    static var failed: String { String(localized: "itemIcon.err.failed", defaultValue: "The icon could not be saved.") }

    /// The spoken and shown name of a built-in symbol.
    static func glyph(_ name: String) -> String {
        switch name {
        case "globe": String(localized: "itemIcon.glyph.globe", defaultValue: "Globe")
        case "desktop": String(localized: "itemIcon.glyph.desktop", defaultValue: "Computer")
        case "note": String(localized: "itemIcon.glyph.note", defaultValue: "Note")
        case "card": String(localized: "itemIcon.glyph.card", defaultValue: "Card")
        case "person": String(localized: "itemIcon.glyph.person", defaultValue: "Person")
        case "bookmark": String(localized: "itemIcon.glyph.bookmark", defaultValue: "Bookmark")
        case "wifi": String(localized: "itemIcon.glyph.wifi", defaultValue: "Wi-Fi")
        case "key": String(localized: "itemIcon.glyph.key", defaultValue: "Key")
        case "bank": String(localized: "itemIcon.glyph.bank", defaultValue: "Bank")
        case "passkey": String(localized: "itemIcon.glyph.passkey", defaultValue: "Passkey")
        case "receipt": String(localized: "itemIcon.glyph.receipt", defaultValue: "Receipt")
        case "shield": String(localized: "itemIcon.glyph.shield", defaultValue: "Shield")
        case "repeat": String(localized: "itemIcon.glyph.repeat", defaultValue: "Repeat")
        case "doc": String(localized: "itemIcon.glyph.doc", defaultValue: "Document")
        default: name
        }
    }
}

/// Decoded custom pictures, by the SHA-256 of their bytes (a list redraws often; each picture is decoded once).
/// Only bytes that passed the header checks (`IconStates.pngBytesOK`) ever reach the decoder.
@MainActor
final class ItemIconImages {
    static let shared = ItemIconImages()
    static let maxCached = 400

    private var images: [String: PlatformImage] = [:]
    private var refused = Set<String>()

    func image(_ bytes: [UInt8]) -> PlatformImage? {
        guard IconStates.pngBytesOK(bytes) else { return nil }
        let key = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
        if let cached = images[key] { return cached }
        if refused.contains(key) { return nil }
        if images.count + refused.count >= Self.maxCached { images.removeAll(); refused.removeAll() }
        guard let decoded = PlatformImage(data: Data(bytes)) else {
            refused.insert(key)   // passes the header checks but does not decode: the automatic icon
            return nil
        }
        images[key] = decoded
        return decoded
    }
}

/// What an item's avatar shows for its custom icon, after the fall-through rules (nil: the automatic icon).
enum ItemIconShown {
    case picture(PlatformImage)
    case logo(SiteLogo)
    case symbol(String)
}

extension VaultItem {
    /// The custom icon to draw (contract I6 order), nil for the automatic one.
    @MainActor
    var customIcon: ItemIconShown? {
        guard let icon else { return nil }
        switch icon.choice {
        case .png(let bytes): return ItemIconImages.shared.image(bytes).map { .picture($0) }
        case .logo(let slug): return ItemIconPicture.logo(slug).map { .logo($0) }
        case .glyph(let name): return ItemIconPicture.symbolName(name).map { .symbol($0) }
        }
    }
}

/// Saving a choice from the picker: the item's `ic:<item id>` record written (or removed, nil) in one store change,
/// committed like the favorite star; the normal sync follows. A view-only shared item can still get its own icon here:
/// icon states never go into a share (contract I4), so the owner's copy is untouched.
@MainActor
enum ItemIconSave {
    enum Outcome: Equatable {
        case saved
        case unchanged
        /// The text to show.
        case failed(String)
    }

    static func apply(_ choice: IconStates.Choice?, itemID: String, store: any ItemStore, clock: any UnixClock,
                      background: (any BackgroundTasking)? = nil) -> Outcome {
        do {
            let snapshot = try store.load()
            guard let change = try ItemIcons.set(itemID: itemID, to: choice, in: snapshot, now: clock.now) else {
                return .unchanged
            }
            let tasks = background ?? PlatformBackgroundTasks.make()
            try tasks.run("LocalGateKeys save") { try store.commit(change) }
            return .saved
        } catch ItemIcons.Failure.tooManyPictures {
            return .failed(ItemIconText.tooMany)
        } catch ItemIcons.Failure.invalid {
            return .failed(ItemIconText.badPicture)
        } catch {
            return .failed(ItemIconText.failed)
        }
    }

    /// A chosen picture file's bytes scaled (off the main thread) and saved; the bad-picture text when it cannot be used.
    static func applyPicture(_ data: Data?, itemID: String, store: any ItemStore, clock: any UnixClock) async -> Outcome {
        guard let data else { return .failed(ItemIconText.badPicture) }
        let png = await Task.detached(priority: .userInitiated) { () -> [UInt8]? in ItemIconPicture.scaled(data) }.value
        guard let png else { return .failed(ItemIconText.badPicture) }
        return apply(.png(png), itemID: itemID, store: store, clock: clock)
    }
}
