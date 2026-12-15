#if os(iOS)
import Foundation
import LocalAuthentication

/// The biometry this iPhone or iPad has (`LAContext.biometryType`), for the unlock button's icon and every message
/// that names it (UX audit 2026-11-18 #4): Face ID, Touch ID or Optic ID, never "Face ID" on a Touch ID device.
public enum Biometry: Sendable, Equatable {
    case faceID, touchID, opticID, none

    /// This device's kind. `biometryType` is set by `canEvaluatePolicy` whatever it returns (also with nothing
    /// enrolled), so a Touch ID iPad without a finger set up still reads Touch ID.
    public static var current: Biometry {
        let context = LAContext()
        var error: NSError?
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        return Biometry(context.biometryType)
    }

    public init(_ type: LABiometryType) {
        switch type {
        case .faceID: self = .faceID
        case .touchID: self = .touchID
        case .opticID: self = .opticID
        case .none: self = .none
        @unknown default: self = .none
        }
    }

    /// The product name, the same in every language (Apple does not translate it). A device without biometry never
    /// shows a biometric message; "Face ID" is only the fallback.
    public var name: String {
        switch self {
        case .faceID, .none: "Face ID"
        case .touchID: "Touch ID"
        case .opticID: "Optic ID"
        }
    }

    /// Whether this device's biometry can open the vault (now, or after a lockout ends): false with no biometry, none
    /// enrolled, the app's Face ID permission refused, or no device passcode. The AutoFill extension cannot ask for
    /// the master password (its Argon2id at 64 MiB does not fit the extension's memory reliably), so it needs this.
    public static var isSetUp: Bool {
        var error: NSError?
        let ok = LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        return isSetUp(canEvaluate: ok, error: error)
    }

    /// `isSetUp` from a `canEvaluatePolicy` result (tests pass their own).
    public static func isSetUp(canEvaluate: Bool, error: NSError?) -> Bool {
        if canEvaluate { return true }
        guard let error, error.domain == LAErrorDomain, let code = LAError.Code(rawValue: error.code) else { return false }
        switch code {
        case .biometryNotAvailable, .biometryNotEnrolled, .passcodeNotSet: return false
        default: return true   // a lockout: set up, only blocked for now
        }
    }

    /// The SF Symbol for the unlock button: the biometry's own, a lock without one.
    public var symbol: String {
        switch self {
        case .faceID: "faceid"
        case .touchID: "touchid"
        case .opticID: "opticid"
        case .none: "lock"
        }
    }
}

/// Open point 1 (UX audit 2026-11-18): AutoFill opens the vault only through the biometric shortcut. What the
/// extension says when it cannot (the same whether the shortcut is off or a duress hold blocks it: it depends only on
/// the device), and the note under Settings › Lock & security › Master password while the shortcut is off.
public enum AutoFillBiometryText {
    /// In the AutoFill list, instead of logins.
    public static func extensionMessage(biometry: Biometry, setUp: Bool) -> String {
        let name = biometry.name
        if biometry == .none { return noBiometry }
        if !setUp {
            return String(localized: "autofill.setUpBiometry", defaultValue: "AutoFill can't ask for your master password. Set up \(name) in the Settings app, then turn it on in LocalGateKeys › Settings › Lock & security.")
        }
        return String(localized: "autofill.openAppFirst", defaultValue: "To fill passwords here, open LocalGateKeys and turn on \(name) unlock in Settings › Lock & security.")
    }

    /// Under the "Unlock with Face ID" switch while it is off.
    public static func settingsNote(biometry: Biometry, setUp: Bool) -> String {
        let name = biometry.name
        if biometry == .none { return noBiometry }
        if !setUp {
            return String(localized: "appPassword.autofillSetUpBiometry", defaultValue: "AutoFill can't ask for your master password, so it fills passwords only with \(name). Set it up in the Settings app first.")
        }
        return String(localized: "appPassword.autofillNeedsShortcut", defaultValue: "While \(name) unlock is off, AutoFill can't fill passwords: it can't ask for your master password.")
    }

    static var noBiometry: String {
        DeviceText.isPad
            ? String(localized: "ipad.autofill.noBiometry", defaultValue: "AutoFill can't ask for your master password, and this iPad has no Face ID or Touch ID. Open LocalGateKeys and copy the password from there.")
            : String(localized: "autofill.noBiometry", defaultValue: "AutoFill can't ask for your master password, and this iPhone has no Face ID or Touch ID. Open LocalGateKeys and copy the password from there.")
    }
}
#endif
