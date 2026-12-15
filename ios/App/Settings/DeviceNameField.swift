import SwiftUI
import AppShared

/// "Device name" (Settings and the Sync tab): the name other devices show for this iPhone or iPad. iOS hides the
/// phone's own name from apps, so the person types it; other devices pick it up on the next Wi-Fi or cloud-folder sync.
struct DeviceNameField: View {
    @Bindable var settings: AppSettings

    var body: some View {
        LabeledContent {
            TextField(DeviceText.model, text: $settings.deviceName)
                .multilineTextAlignment(.trailing)
                .textInputAutocapitalization(.words)
                .autocorrectionDisabled()
                .submitLabel(.done)
                .accessibilityIdentifier("settings.deviceName")
        } label: {
            InfoLabel(verbatim: SyncWording.deviceNameTitle, info: SyncWording.deviceNameText)
        }
        .foregroundStyle(Palette.text)
    }
}
