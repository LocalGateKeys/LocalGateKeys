import SwiftUI

/// Glass for controls only (tab bar, + and avatar buttons). Content never sits on glass.
/// iOS 26+: Liquid Glass (`glassEffect`). iOS 17–25: `.ultraThinMaterial` with a 0.5 pt highlight border.
/// Reduce Transparency: the solid glass fill. Increase Contrast: a stronger border.
public struct GlassStyle<S: InsettableShape>: ViewModifier {
    let shape: S
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var contrast

    public init(shape: S) { self.shape = shape }

    private var highContrast: Bool { contrast == .increased }

    public func body(content: Content) -> some View {
        if reduceTransparency {
            content
                .background(Palette.glassFill, in: shape)
                .overlay(shape.strokeBorder(Palette.glassBorder, lineWidth: highContrast ? 1.5 : 0.5))
        } else if #available(iOS 26, macOS 26, *) {
            content
                .glassEffect(.regular.interactive(), in: shape)
                .overlay { if highContrast { shape.strokeBorder(Palette.glassBorder, lineWidth: 1.5) } }
        } else {
            content
                .background(.ultraThinMaterial, in: shape)
                .overlay(shape.strokeBorder(highContrast ? Palette.glassBorder : Color.white.opacity(0.35),
                                            lineWidth: highContrast ? 1.5 : 0.5))
        }
    }
}

public extension View {
    func lgkGlass<S: InsettableShape>(in shape: S) -> some View { modifier(GlassStyle(shape: shape)) }

    /// A material background that turns solid (`groupSurface`) with Reduce Transparency or Increase Contrast (UX audit
    /// 2026-11-18 #17); `tint`, when given, fills the shape instead (a selected chip).
    func lgkMaterial<S: Shape>(_ material: Material, in shape: S, tint: Color? = nil) -> some View {
        modifier(MaterialSurface(material: material, shape: shape, tint: tint))
    }
}

/// See `lgkMaterial(_:in:tint:)`.
public struct MaterialSurface<S: Shape>: ViewModifier {
    let material: Material
    let shape: S
    let tint: Color?
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var contrast

    public func body(content: Content) -> some View {
        if let tint {
            content.background(tint, in: shape)
        } else if reduceTransparency || contrast == .increased {
            content.background(Palette.groupSurface, in: shape)
        } else {
            content.background(material, in: shape)
        }
    }
}

/// Groups glass controls so iOS 26 can blend them; a plain container below.
public struct LGKGlassContainer<Content: View>: View {
    let spacing: CGFloat
    let content: Content
    public init(spacing: CGFloat = 12, @ViewBuilder content: () -> Content) {
        self.spacing = spacing; self.content = content()
    }
    public var body: some View {
        if #available(iOS 26, macOS 26, *) {
            GlassEffectContainer(spacing: spacing) { content }
        } else {
            content
        }
    }
}
