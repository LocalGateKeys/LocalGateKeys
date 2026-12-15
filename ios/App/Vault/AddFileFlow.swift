import SwiftUI
import UIKit
import PhotosUI
import UniformTypeIdentifiers
import AppShared

/// "Attach a file" (task 12): Files, Photos or the camera, then one new document item. Pro only, 25 MB per file.
/// The chosen bytes are sealed at once (`DocumentFiles.add`); no clear copy is kept.
struct AddFileFlow: ViewModifier {
    @Binding var isPresented: Bool
    let store: any ItemStore
    let pro: ProModel
    let onNeedsPro: () -> Void
    let onAdded: () -> Void
    @State private var importing = false
    @State private var pickingPhoto = false
    @State private var photo: PhotosPickerItem?
    @State private var camera = false
    @State private var problem: String?

    func body(content: Content) -> some View {
        content
            .confirmationDialog("Attach a file", isPresented: $isPresented, titleVisibility: .visible) {
                Button("Choose from Files") { importing = true }
                Button("Photo Library") { pickingPhoto = true }
                if UIImagePickerController.isSourceTypeAvailable(.camera) {
                    Button("Take Photo") { camera = true }
                }
            } message: {
                Text("The file is stored encrypted in your vault and syncs to your other devices. Up to 25 MB.")
            }
            .fileImporter(isPresented: $importing, allowedContentTypes: [.item]) { result in
                guard case .success(let url) = result else { return }
                // Read off the main actor, never more than one byte past the limit (the reported size may be missing).
                Task { @MainActor in
                    let data = await Task.detached(priority: .userInitiated) { Self.readBounded(url) }.value
                    guard let data else { problem = String(localized: "The file could not be read."); return }
                    guard data.count <= DocumentFiles.maxBytes else { problem = DocumentFiles.tooLargeMessage; return }
                    save(data, name: url.lastPathComponent)
                }
            }
            .photosPicker(isPresented: $pickingPhoto, selection: $photo, matching: .images)
            .onChange(of: photo) { _, item in
                guard let item else { return }
                photo = nil
                Task { @MainActor in
                    guard let data = try? await item.loadTransferable(type: Data.self) else { problem = String(localized: "The photo could not be read."); return }
                    let ext = item.supportedContentTypes.first?.preferredFilenameExtension ?? "jpg"
                    save(data, name: "Photo \(Self.stamp()).\(ext)")
                }
            }
            .fullScreenCover(isPresented: $camera) {
                CameraPicker { data in
                    camera = false
                    if let data { save(data, name: "Photo \(Self.stamp()).jpg") }
                }
                .ignoresSafeArea()
            }
            .alert(problem ?? "", isPresented: Binding(get: { problem != nil }, set: { if !$0 { problem = nil } })) {
                Button("OK") {}
            }
    }

    /// At most `DocumentFiles.maxBytes + 1` bytes of the picked file (nil when it cannot be read).
    nonisolated static func readBounded(_ url: URL) -> Data? {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        guard let handle = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? handle.close() }
        do { return try handle.read(upToCount: DocumentFiles.maxBytes + 1) ?? Data() } catch { return nil }   // nil read: empty file
    }

    static func stamp() -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd HH.mm.ss"
        return f.string(from: Date())
    }

    /// The plan and folder checks stay on the main actor; sealing the file and writing the blob and the vault (up to
    /// 25 MB) run off it, then the result is shown here.
    @MainActor
    private func save(_ data: Data, name: String) {
        if let snap = try? store.load(), !ItemLimit.allows(.create, snapshot: snap, isPro: pro.isPro) { onNeedsPro(); return }
        let isPro = pro.isPro, store = store, blobs = AttachmentFiles.localFolder()
        Task { @MainActor in
            let result = await Task.detached(priority: .userInitiated) {
                DocumentFiles.add(data: data, fileName: name, isPro: isPro, store: store, blobs: blobs,
                                  clock: SystemClock(), random: SystemRandomSource())
            }.value
            show(result)
        }
    }

    @MainActor
    private func show(_ result: DocumentFiles.AddResult) {
        switch result {
        case .saved: onAdded()
        case .needsPro: onNeedsPro()
        case .tooLarge: problem = DocumentFiles.tooLargeMessage
        case .unavailable, .failed: problem = DeviceText.isPad ? String(localized: "ipad.addFileFlow.fileCouldNotBe", defaultValue: "The file could not be saved on this iPad.") : String(localized: "The file could not be saved on this iPhone.")
        }
    }
}

/// The camera, returning a JPEG (nil when cancelled).
private struct CameraPicker: UIViewControllerRepresentable {
    let done: (Data?) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(done: done) }

    func makeUIViewController(context: Context) -> UIImagePickerController {
        let picker = UIImagePickerController()
        picker.sourceType = .camera
        picker.delegate = context.coordinator
        return picker
    }

    func updateUIViewController(_ controller: UIImagePickerController, context: Context) {}

    final class Coordinator: NSObject, UIImagePickerControllerDelegate, UINavigationControllerDelegate {
        let done: (Data?) -> Void
        init(done: @escaping (Data?) -> Void) { self.done = done }

        func imagePickerController(_ picker: UIImagePickerController, didFinishPickingMediaWithInfo info: [UIImagePickerController.InfoKey: Any]) {
            let image = info[.originalImage] as? UIImage
            done(image?.jpegData(compressionQuality: 0.85))
        }

        func imagePickerControllerDidCancel(_ picker: UIImagePickerController) { done(nil) }
    }
}
