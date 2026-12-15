import SwiftUI

/// A list row of an item waiting for Pro (iPhone, iPad and Mac): the row's content blurred so it cannot be read,
/// one unblurred "Pro required" capsule centred on it, and one VoiceOver element "<title>, Pro required". The row
/// keeps its size, its tap and its selection; the detail is unchanged.
struct WaitingForProRow: ViewModifier {
    let waiting: Bool
    let title: String

    /// Strong enough that a headline cannot be read, small enough to stay inside the row's padding.
    static let blurRadius: CGFloat = 9
    /// The capsule spans this share of the row, up to `capsuleMaxWidth`.
    static let capsuleFraction: CGFloat = 0.6
    static let capsuleMaxWidth: CGFloat = 320

    static func capsuleWidth(row: CGFloat) -> CGFloat {
        min(max(0, row) * capsuleFraction, capsuleMaxWidth)
    }

    func body(content: Content) -> some View {
        if waiting {
            content
                .blur(radius: Self.blurRadius)
                .accessibilityHidden(true)
                .overlay {
                    GeometryReader { geo in
                        WaitingProCapsule(minWidth: Self.capsuleWidth(row: geo.size.width))
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                    }
                    .accessibilityHidden(true)
                }
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(Text(WaitingItems.rowAccessibilityLabel(title: title)))
        } else {
            content
        }
    }
}

/// "Pro required" over a waiting row: a frosted capsule with the lock on an accent disc and the text beside it,
/// centred together. Material normally; a solid fill under Reduce Transparency and a stronger border under
/// Increase Contrast.
struct WaitingProCapsule: View {
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var contrast
    /// The capsule is at least this wide (its content centred); it grows past it only when the text needs more room.
    var minWidth: CGFloat = 0

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: "lock.fill")
                .font(.system(size: 10, weight: .bold))
                .foregroundStyle(Color.white)
                .frame(width: 20, height: 20)
                .background(Circle().fill(Color.accentColor))
            Text(WaitingItems.badge)
                .font(.footnote.weight(.semibold))
                .foregroundStyle(Color.primary)
                .lineLimit(1)
                .fixedSize()
        }
        .padding(.leading, 6).padding(.trailing, 12).padding(.vertical, 4)
        .frame(minWidth: minWidth)
        .background {
            if reduceTransparency {
                Capsule().fill(Self.solidFill)
            } else {
                Capsule().fill(.regularMaterial)
            }
        }
        .overlay(Capsule().strokeBorder(Color.primary.opacity(contrast == .increased ? 0.6 : 0.15)))
        .shadow(color: Color.black.opacity(0.18), radius: 6, x: 0, y: 2)
    }

    private static var solidFill: Color {
        #if os(macOS)
        Color(nsColor: .windowBackgroundColor)
        #else
        Color(uiColor: .secondarySystemBackground)
        #endif
    }
}

extension View {
    /// See `WaitingForProRow`.
    func waitingForProRow(_ waiting: Bool, title: String) -> some View {
        modifier(WaitingForProRow(waiting: waiting, title: title))
    }
}
