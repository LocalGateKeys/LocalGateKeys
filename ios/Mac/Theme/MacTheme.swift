import SwiftUI

/// The Windows app's colour tokens (`webui/src/styles/tokens.css`), dark and light.
struct MacTheme {
    /// `textFaint` carries meaning (hints, counts, captions), so it is as readable as `textMuted` (about 4.5:1 on
    /// the panels); it was 42–45 % and read at about 2.8:1.
    let text, textMuted: Color
    var textFaint: Color
    let accent, onAccent, danger, success, warning: Color
    let wash1, wash2, wash3, washBase: Color
    var glass: Color
    let glassBorder, glassHighlight: Color
    var group: Color
    let separator: Color
    /// The window shell (mockup): panel fill, inset cards, selected row, chips, row lines, status dot.
    var panel: Color
    let panelBorder, panelHighlight: Color
    let card: Color
    let selection, chip, line, live: Color
    /// Links and copy icons (mockup `--link`).
    let link: Color
    /// Behind the Weak / Reused / Breached row tags (mockup `--dangerbg`).
    let dangerBackground: Color
    /// Reduce Transparency or Increase Contrast is on: glass and materials become solid `surface` fills
    /// (`accessible(reduceTransparency:increaseContrast:)`).
    var solid = false
    var isDark = false

    /// The opaque fill used for glass, panels and materials while `solid` is on.
    var surface: Color { isDark ? .rgb(24, 33, 52) : .rgb(250, 251, 253) }

    /// This theme with solid fills when the person turned on Reduce Transparency or Increase Contrast; otherwise
    /// unchanged.
    func accessible(reduceTransparency: Bool, increaseContrast: Bool) -> MacTheme {
        guard reduceTransparency || increaseContrast else { return self }
        var t = self
        t.solid = true
        t.glass = surface; t.panel = surface; t.group = surface
        t.textFaint = textMuted
        return t
    }

    static let radiusGroup: CGFloat = 12, radiusCard: CGFloat = 18, radiusField: CGFloat = 10, gap: CGFloat = 12,
        radiusPanel: CGFloat = 14, shellGap: CGFloat = 10

    static let dark = MacTheme(
        text: .rgb(244, 246, 251), textMuted: .rgb(244, 246, 251, 0.6), textFaint: .rgb(244, 246, 251, 0.6),
        accent: .rgb(43, 111, 224), onAccent: .white, danger: .rgb(255, 122, 112), success: .rgb(126, 224, 168),
        warning: .rgb(255, 207, 128),
        wash1: .rgb(52, 102, 180, 0.55), wash2: .rgb(138, 78, 42, 0.45), wash3: .rgb(31, 122, 108, 0.45),
        washBase: .rgb(12, 20, 36),
        glass: .rgb(255, 255, 255, 0.09), glassBorder: .rgb(255, 255, 255, 0.2), glassHighlight: .rgb(255, 255, 255, 0.18),
        group: .rgb(18, 26, 44, 0.55), separator: .rgb(255, 255, 255, 0.09),
        panel: .rgb(10, 16, 30, 0.72), panelBorder: .rgb(255, 255, 255, 0.1), panelHighlight: .rgb(255, 255, 255, 0.08),
        card: .rgb(255, 255, 255, 0.035), selection: .rgb(255, 255, 255, 0.1),
        chip: .rgb(255, 255, 255, 0.08), line: .rgb(255, 255, 255, 0.07), live: .rgb(45, 189, 138),
        link: .rgb(143, 186, 255), dangerBackground: .rgb(255, 122, 112, 0.15), isDark: true)

    static let light = MacTheme(
        text: .rgb(19, 32, 58), textMuted: .rgb(19, 32, 58, 0.62), textFaint: .rgb(19, 32, 58, 0.62),
        accent: .rgb(11, 91, 211), onAccent: .white, danger: .rgb(180, 35, 54), success: .rgb(23, 107, 69),
        warning: .rgb(128, 91, 0),
        wash1: .rgb(120, 165, 235, 0.45), wash2: .rgb(240, 190, 150, 0.4), wash3: .rgb(140, 215, 200, 0.4),
        washBase: .rgb(238, 243, 250),
        glass: .rgb(255, 255, 255, 0.55), glassBorder: .rgb(19, 32, 58, 0.12), glassHighlight: .rgb(255, 255, 255, 0.8),
        group: .rgb(255, 255, 255, 0.62), separator: .rgb(19, 32, 58, 0.08),
        panel: .rgb(255, 255, 255, 0.6), panelBorder: .rgb(19, 32, 58, 0.12), panelHighlight: .rgb(255, 255, 255, 0.8),
        card: .rgb(255, 255, 255, 0.7), selection: .rgb(19, 32, 58, 0.07),
        chip: .rgb(19, 32, 58, 0.06), line: .rgb(19, 32, 58, 0.08), live: .rgb(45, 189, 138),
        link: .rgb(11, 91, 211), dangerBackground: .rgb(180, 35, 54, 0.1))

    static func `for`(_ scheme: ColorScheme) -> MacTheme { scheme == .dark ? dark : light }
}

extension Color {
    static func rgb(_ r: Double, _ g: Double, _ b: Double, _ a: Double = 1) -> Color {
        Color(.sRGB, red: r / 255, green: g / 255, blue: b / 255, opacity: a)
    }
}

private struct MacThemeKey: EnvironmentKey { static let defaultValue = MacTheme.dark }
extension EnvironmentValues {
    var macTheme: MacTheme { get { self[MacThemeKey.self] } set { self[MacThemeKey.self] = newValue } }
}

/// Puts the theme matching the current colour scheme into the environment.
/// Reduce Transparency and Increase Contrast make the glass solid (`MacTheme.accessible`).
struct ThemedByScheme: ViewModifier {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var contrast
    func body(content: Content) -> some View {
        content.environment(\.macTheme, MacTheme.for(scheme).accessible(reduceTransparency: reduceTransparency || Self.forced("reduceTransparency"),
                                                                          increaseContrast: contrast == .increased || Self.forced("increaseContrast")))
    }

    /// Debug builds only (UI tests and screenshots): `LGK_MAC_ACCESSIBILITY=reduceTransparency,increaseContrast` acts
    /// as if the system setting were on, without changing the Mac's own accessibility settings.
    static func forced(_ name: String) -> Bool {
        #if DEBUG
        return (ProcessInfo.processInfo.environment["LGK_MAC_ACCESSIBILITY"] ?? "").split(separator: ",").contains { $0 == name }
        #else
        return false
        #endif
    }
}

/// A system material behind `content`, or the theme's solid surface while Reduce Transparency or Increase
/// Contrast is on.
struct MacMaterialBackground<S: Shape>: ViewModifier {
    @Environment(\.macTheme) private var theme
    let material: Material
    let shape: S
    func body(content: Content) -> some View {
        content.background(theme.solid ? AnyShapeStyle(theme.surface) : AnyShapeStyle(material), in: shape)
    }
}
extension View {
    func macMaterial<S: Shape>(_ material: Material, in shape: S) -> some View {
        modifier(MacMaterialBackground(material: material, shape: shape))
    }
}
extension View { func macThemed() -> some View { modifier(ThemedByScheme()) } }

/// The colour wash behind everything: three radial glows on the base colour (as in the mockup).
struct WashBackground: View {
    @Environment(\.macTheme) private var theme
    var body: some View {
        GeometryReader { geo in
            let s = max(geo.size.width, geo.size.height)
            ZStack {
                theme.washBase
                if !theme.solid { glows(s) }
            }
        }
        .ignoresSafeArea()
    }

    @ViewBuilder private func glows(_ s: CGFloat) -> some View {
        ZStack {
            RadialGradient(colors: [theme.wash1, .clear], center: UnitPoint(x: 0.08, y: 0), startRadius: 0, endRadius: s * 0.6)
            RadialGradient(colors: [theme.wash2, .clear], center: UnitPoint(x: 1, y: 0.45), startRadius: 0, endRadius: s * 0.5)
            RadialGradient(colors: [theme.wash3, .clear], center: UnitPoint(x: 0.35, y: 1), startRadius: 0, endRadius: s * 0.55)
        }
    }
}

/// A frosted glass panel with the token border and top highlight.
struct GlassPanel<Content: View>: View {
    @Environment(\.macTheme) private var theme
    var cornerRadius: CGFloat = MacTheme.radiusCard
    @ViewBuilder var content: Content
    var body: some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        content
            .macMaterial(.ultraThinMaterial, in: shape)
            .background(theme.glass, in: shape)
            .overlay(shape.strokeBorder(LinearGradient(colors: [theme.glassHighlight, theme.glassBorder],
                                                       startPoint: .top, endPoint: .bottom), lineWidth: 1))
            .shadow(color: .black.opacity(0.25), radius: 24, y: 10)
    }
}

/// A token-coloured text field container.
struct GlassFieldStyle: ViewModifier {
    @Environment(\.macTheme) private var theme
    func body(content: Content) -> some View {
        content
            .textFieldStyle(.plain)
            .padding(.horizontal, 12).padding(.vertical, 9)
            .background(theme.group, in: RoundedRectangle(cornerRadius: MacTheme.radiusField, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: MacTheme.radiusField, style: .continuous).strokeBorder(theme.glassBorder))
            .foregroundStyle(theme.text)
    }
}
extension View { func glassField() -> some View { modifier(GlassFieldStyle()) } }

/// The accent-filled primary button.
struct AccentButtonStyle: ButtonStyle {
    @Environment(\.macTheme) private var theme
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.body.weight(.semibold))
            .frame(maxWidth: .infinity).padding(.vertical, 9)
            .background(theme.accent.opacity(configuration.isPressed ? 0.8 : 1), in: RoundedRectangle(cornerRadius: MacTheme.radiusField))
            .foregroundStyle(theme.onAccent)
            .opacity(enabled ? 1 : 0.5)
    }
}

/// A quiet glass-coloured secondary button.
struct GlassButtonStyle: ButtonStyle {
    @Environment(\.macTheme) private var theme
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .frame(maxWidth: .infinity).padding(.vertical, 8)
            .background(theme.glass.opacity(configuration.isPressed ? 2 : 1), in: RoundedRectangle(cornerRadius: MacTheme.radiusField))
            .overlay(RoundedRectangle(cornerRadius: MacTheme.radiusField).strokeBorder(theme.glassBorder))
            .foregroundStyle(theme.text)
            .opacity(enabled ? 1 : 0.5)
    }
}
