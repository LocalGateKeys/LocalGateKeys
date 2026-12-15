import SwiftUI
import StoreKit

/// On the unlocked window (iPhone `UnlockedRoot`, Mac `MainWindow`): asks StoreKit for the rating prompt once
/// `ReviewPrompt` says it is due, the app is in front and nothing of its own is asking first (`ready`). Waits a moment
/// so the sheet that ended the success (an import report, a join) has gone.
public struct ReviewPromptPresenter: ViewModifier {
    let ready: Bool
    @Environment(\.requestReview) private var requestReview
    @Environment(\.scenePhase) private var scenePhase

    public init(ready: Bool = true) { self.ready = ready }

    public func body(content: Content) -> some View {
        let prompt = ReviewPrompt.shared
        let ask = prompt.due && ready && scenePhase == .active
        content.task(id: ask) {
            guard ask else { return }
            try? await Task.sleep(for: .seconds(1.5))
            guard !Task.isCancelled, prompt.due, !DuressSession.shared.isOpen else { return }
            prompt.consume()
            requestReview()
        }
    }
}
