import SwiftUI
import AppShared

/// "Remove a device…" on the Sync tab's Cloud folder card (Windows `remove_device`, `remove_orphans`; spec
/// 2026-11-26): choose the devices, answer "Do you still have it?", then confirm. Plain: no password, a signed removal
/// record each. Lost: a NEW sync password twice, one rotation, a signed removal notice each, then the checklist
/// (`DeviceRemoval`).
struct RemoveDevicesChooser: View {
    struct Candidate: Identifiable, Equatable { let id: String; let name: String; let detail: String }

    let candidates: [Candidate]
    let onContinue: ([String]) -> Void
    let onCancel: () -> Void
    @State private var chosen: [String] = []

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    ForEach(candidates) { c in
                        Toggle(isOn: binding(c.id)) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(c.name).foregroundStyle(Palette.text)
                                if !c.detail.isEmpty { Text(c.detail).font(.footnote).foregroundStyle(Palette.secondaryText) }
                            }
                        }
                    }
                } footer: {
                    Text(DeviceRemoval.chooseText)
                }
            }
            .navigationTitle(DeviceRemoval.removeTitle)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { onCancel() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Continue") { onContinue(candidates.map(\.id).filter { chosen.contains($0) }) }.disabled(chosen.isEmpty)
                }
            }
        }
    }

    private func binding(_ id: String) -> Binding<Bool> {
        Binding(get: { chosen.contains(id) }, set: { on in
            if on { chosen.append(id) } else { chosen.removeAll { $0 == id } }
        })
    }
}

/// The confirmation of the chosen removal. Plain ("Yes, I still have it"): what happens and Remove, no password.
/// Lost: the new sync password, entered twice (Windows rotation form), and "Remove and change password".
struct RemoveDevicesPasswordSheet: View {
    let coordinator: SyncCoordinator
    let plan: DeviceRemoval.Plan
    let onDone: (_ removed: Bool) -> Void
    @State private var password = ""
    @State private var again = ""
    @State private var working = false

    var body: some View {
        NavigationStack {
            Form {
                Section { Text(plan.intro).font(.footnote).foregroundStyle(Palette.text).fixedSize(horizontal: false, vertical: true) }
                if plan.needsPassword {
                    Section {
                        SecureField("Sync password", text: $password)
                            .textContentType(VaultInputTraits.secretContentType).textInputAutocapitalization(.never).autocorrectionDisabled()
                        SecureField("Enter it again", text: $again)
                            .textContentType(VaultInputTraits.secretContentType).textInputAutocapitalization(.never).autocorrectionDisabled()
                    } footer: {
                        Text(String(localized: "At least 12 characters, rated Strong or better.") + " " + DeviceRemoval.passwordAdvice)
                    }
                }
                if let e = coordinator.actionError {
                    Section { Text(e).foregroundStyle(Palette.danger).fixedSize(horizontal: false, vertical: true) }
                }
                // In the form, not the toolbar: "Remove and change password" is too long for a toolbar button in
                // German and other languages (iOS moves it into the "…" menu).
                Section {
                    Button(role: .destructive) { confirm() } label: {
                        Text(working ? String(localized: "Working…") : plan.confirmLabel)
                            .frame(maxWidth: .infinity).fixedSize(horizontal: false, vertical: true)
                    }
                    .disabled(working || (plan.needsPassword && (password.isEmpty || again.isEmpty)))
                }
            }
            .navigationTitle(plan.title)
            .navigationBarTitleDisplayMode(.inline)
            .interactiveDismissDisabled(working)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { onDone(false) }.disabled(working) }
            }
        }
    }

    private func confirm() {
        let pw = password, pw2 = again
        working = true
        Task {
            let ok = await coordinator.removeMembers(plan, password: pw, again: pw2)
            working = false
            if ok { password = ""; again = ""; onDone(true) }
        }
    }
}

/// After a lost device was removed: what to do next (Windows `lost_device_checklist(folder:)`; `folder` false for a
/// device paired over Wi-Fi only).
struct LostDeviceChecklist: View {
    var folder = true
    let onDone: () -> Void

    var body: some View {
        NavigationStack {
            List {
                Section {
                    ForEach(Array(DeviceRemoval.lostChecklist(folder: folder).enumerated()), id: \.offset) { _, line in
                        Label(line, systemImage: "checkmark.circle").foregroundStyle(Palette.text)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .listRowBackground(Palette.groupSurface)
            }
            .scrollContentBackground(.hidden)
            .lgkAuroraBackground()
            .navigationTitle(DeviceRemoval.lostTitle)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { onDone() } } }
        }
    }
}
