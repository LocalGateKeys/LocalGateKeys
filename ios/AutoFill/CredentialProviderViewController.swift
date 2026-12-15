import UIKit
import SwiftUI
import AuthenticationServices
import LocalAuthentication
import StoreKit
import AppShared

/// Face ID / Touch ID with the device passcode as fallback; the authenticated context opens the
/// Keychain local key without a second prompt.
/// The `LAContext` is created, evaluated and handed to the vault on the main actor and never shared
/// across isolation domains (it is not Sendable); `evaluatePolicy` is the completion-handler API, resumed
/// through a checked continuation carrying only Sendable values.
@MainActor
struct SystemAutoFillAuth: AutoFillAuthenticating {
    func authenticate(reason: String) async throws -> any KeychainVault {
        // Task 7: with the app password on there is no passcode route. AutoFill uses the Face ID shortcut only (no
        // password field here); without it the person unlocks the app with the password first. Task 8: with a key
        // file or YubiKey (and no shortcut, or "Always ask") the request says to open the app.
        if let appPassword = AppPasswordStore.shared(), appPassword.isOn {
            try appPassword.autoFillGate(alwaysAsk: AppSettings.shared.factorsAlwaysAsk)
            let bio = LAContext()
            bio.touchIDAuthenticationAllowableReuseDuration = 0
            bio.localizedFallbackTitle = ""   // no "Enter Passcode"
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                bio.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, error in
                    if ok { cont.resume() } else { cont.resume(throwing: error ?? LAError(.authenticationFailed)) }
                }
            }
            let key = try appPassword.biometric.load(context: bio)
            return AppPasswordKeyVault(localKey: key, base: SystemKeychainVault(context: bio))
        }
        let ctx = LAContext()
        ctx.touchIDAuthenticationAllowableReuseDuration = 0
        #if DEBUG
        var canError: NSError?
        let can = ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &canError)
        AutoFillTrace.log("auth.canEvaluate=\(can) biometryType=\(ctx.biometryType.rawValue) error=\(error: canError)")
        let started = Date()
        #endif
        AutoFillTrace.log("auth.evaluatePolicy begin")
        do {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, error in
                    if ok { cont.resume() } else { cont.resume(throwing: error ?? LAError(.authenticationFailed)) }
                }
            }
        } catch {
            #if DEBUG
            AutoFillTrace.log("auth.evaluatePolicy failed after \(Date().timeIntervalSince(started))s error=\(error: error)")
            #endif
            throw error
        }
        #if DEBUG
        AutoFillTrace.log("auth.evaluatePolicy ok after \(Date().timeIntervalSince(started))s")
        #endif
        return SystemKeychainVault(context: ctx)
    }
}

/// The credential provider. It reads the app-group store with the Keychain local key (no Argon2id),
/// never syncs and never opens a network connection. Its only write is a new passkey item (one commit).
final class CredentialProviderViewController: ASCredentialProviderViewController, UITableViewDataSource, UITableViewDelegate,
    UISearchBarDelegate, CredentialRequestSink {
    private lazy var driver: CredentialRequestDriver = {
        let matcher = AutoFillMatcher.bundled()
        let flow = CredentialFlow(auth: SystemAutoFillAuth(), opener: ExtensionStoreOpener(), matcher: matcher,
                                  clipboard: SecretClipboard.shared, clock: SystemClock())
        let d = CredentialRequestDriver(passkeys: PasskeyFlow(credentials: flow, pro: StoreKitEntitlement(),
                                                              identities: IdentityStoreSync(matcher: matcher.matcher,
                                                                                            oneTimeCodes: IdentityStoreSync.platformOneTimeCodes)))
        d.sink = self
        return d
    }()
    private var logins: [AutoFillLogin] = []
    /// A password list (not a 2FA-code list): a search field, the page's matches, then "All logins".
    private var showsAllLogins = false
    /// The search field's text (title, username or website).
    private var query = ""
    private let searchBar = UISearchBar()
    /// The page's matches that fit the search (section 0 of a password list).
    private var matchedRows: [AutoFillLogin] { CredentialFlow.search(logins, query: query) }
    /// Every other fillable login that fits the search (section 1 of a password list): saved for another site.
    private var otherRows: [AutoFillLogin] {
        let matched = Set(logins.map(\.id))
        return CredentialFlow.search(driver.allLogins.filter { !matched.contains($0.id) }, query: query)
    }
    /// Rows of a passkey list (a passkey request shows only passkeys).
    private var passkeyRows: [PasskeyCandidate] = []
    /// Card and identity fields of a text-insertion request (iOS 18+); nothing selected until a tap.
    private var textRows: [TextInsertionField] = []
    /// The registration confirmation, while shown.
    private var createSheet: UIViewController?
    private let table = UITableView(frame: .zero, style: .insetGrouped)
    private let message = UILabel()

    #if DEBUG
    override init(nibName: String?, bundle: Bundle?) {
        super.init(nibName: nibName, bundle: bundle)
        AutoFillTrace.log("vc.init instance=\(instance: self)")
    }
    required init?(coder: NSCoder) {
        super.init(coder: coder)
        AutoFillTrace.log("vc.init(coder) instance=\(instance: self)")
    }
    deinit { AutoFillTrace.log("vc.deinit") }

    private func traceView(_ step: StaticString) {
        AutoFillTrace.log("vc.\(name: step) instance=\(instance: self) inWindow=\(viewIfLoaded?.window != nil) context=\(instance: extensionContext)")
    }
    override func viewWillAppear(_ animated: Bool) { super.viewWillAppear(animated); traceView("viewWillAppear") }
    override func viewWillDisappear(_ animated: Bool) { super.viewWillDisappear(animated); traceView("viewWillDisappear") }
    override func viewDidDisappear(_ animated: Bool) { super.viewDidDisappear(animated); traceView("viewDidDisappear") }
    #endif

    override func viewDidLoad() {
        super.viewDidLoad()
        #if DEBUG
        traceView("viewDidLoad")
        #endif
        navigationItem.title = "LocalGateKeys"
        overrideUserInterfaceStyle = Self.interfaceStyle(AppSettings.shared.appearance)
        table.dataSource = self; table.delegate = self
        table.translatesAutoresizingMaskIntoConstraints = false
        message.numberOfLines = 0; message.textAlignment = .center; message.textColor = Palette.uiColor(.secondaryText)
        message.translatesAutoresizingMaskIntoConstraints = false
        let cancel = UIButton(type: .system)
        cancel.setTitle(String(localized: "Cancel"), for: .normal)
        cancel.addAction(UIAction { [weak self] _ in
            AutoFillTrace.log("vc.cancelButton tapped")
            self?.cancel(.userCanceled)
        }, for: .touchUpInside)
        cancel.translatesAutoresizingMaskIntoConstraints = false
        view.backgroundColor = Palette.uiColor(.background)
        // The app's aurora behind the list; the rows stay on the solid group surface.
        let aurora = UIHostingController(rootView: AuroraBackground())
        aurora.view.backgroundColor = .clear
        aurora.view.translatesAutoresizingMaskIntoConstraints = false
        addChild(aurora); view.addSubview(aurora.view); aurora.didMove(toParent: self)
        NSLayoutConstraint.activate([
            aurora.view.topAnchor.constraint(equalTo: view.topAnchor),
            aurora.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            aurora.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            aurora.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
        ])
        table.backgroundColor = .clear
        table.keyboardDismissMode = .onDrag
        searchBar.placeholder = String(localized: "Search all logins")
        searchBar.searchBarStyle = .minimal
        searchBar.autocapitalizationType = .none
        searchBar.autocorrectionType = .no
        searchBar.delegate = self
        searchBar.sizeToFit()
        table.separatorColor = Palette.uiColor(.separator)
        view.tintColor = Palette.uiColor(.accentText)
        [table, message, cancel].forEach(view.addSubview)
        NSLayoutConstraint.activate([
            cancel.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 8),
            cancel.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -16),
            table.topAnchor.constraint(equalTo: cancel.bottomAnchor, constant: 4),
            table.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            table.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            table.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            message.centerYAnchor.constraint(equalTo: view.centerYAnchor),
            message.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 24),
            message.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -24),
        ])
    }

    /// Face ID can start only now: before it, LocalAuthentication fails at once with -1004 (notInteractive).
    /// Starts the request `prepareInterface…`/`prepareCredentialList` queued (`AppearanceGate`).
    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        #if DEBUG
        traceView("viewDidAppear")
        #endif
        driver.viewDidAppear()
    }

    /// The Appearance setting the app wrote to the app group.
    static func interfaceStyle(_ a: Appearance) -> UIUserInterfaceStyle {
        switch a {
        case .system: .unspecified
        case .light: .light
        case .dark: .dark
        }
    }

    // MARK: AutoFill entry points (lifecycle in CredentialRequestDriver)
    //
    // `nonisolated`: AutoFill may deliver these on a background queue (the no-UI
    // `provideCredentialWithoutUserInteraction` especially). A main-actor override would trap there in its
    // @objc thunk before running, so a QuickType pick filled nothing. Each one reads the request into
    // Sendable values on the delivering thread, then runs on the main actor through `MainThreadEntry`.

    override nonisolated func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        let urls = AutoFillMatcher.candidateURLs(serviceIdentifiers)
        let fillOrigin = CredentialRequestDriver.fillOrigin(serviceIdentifiers)
        AutoFillTrace.log("entry prepareCredentialList(for:) services=\(hosts: urls) instance=\(instance: self)")
        MainThreadEntry.run { [weak self] in
            guard let driver = self?.driver else { return }
            driver.whenAppeared("list") { driver.beginList(urls: urls, fillOrigin: fillOrigin) }
        }
    }

    /// A passkey-capable page (iOS 17): the usable passkeys for its relying party. With "Offer passkeys" off,
    /// the password list as before.
    override nonisolated func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier],
                                                    requestParameters: ASPasskeyCredentialRequestParameters) {
        let urls = AutoFillMatcher.candidateURLs(serviceIdentifiers)
        let fillOrigin = CredentialRequestDriver.fillOrigin(serviceIdentifiers)
        let rpID = requestParameters.relyingPartyIdentifier, allowed = requestParameters.allowedCredentials
        AutoFillTrace.log("entry prepareCredentialList(for:requestParameters:) services=\(hosts: urls) rp=\(host: rpID) allowed=\(allowed.count) instance=\(instance: self)")
        let clientDataHash = requestParameters.clientDataHash
        MainThreadEntry.run { [weak self] in
            guard let driver = self?.driver else { return }
            guard AppSettings.shared.offerPasskeys else {
                return driver.whenAppeared("list") { driver.beginList(urls: urls, fillOrigin: fillOrigin) }
            }
            driver.whenAppeared("passkeyList") {
                driver.beginPasskeyList(rpID: rpID, allowed: allowed, clientDataHash: clientDataHash)
            }
        }
    }

    /// A 2FA field (iOS 18+, `ProvidesOneTimeCodes`): Face ID, then the page's logins that hold a 2FA secret. A pick
    /// fills that login's current code, never its password.
    @available(iOS 18.0, *)
    override nonisolated func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        let urls = AutoFillMatcher.candidateURLs(serviceIdentifiers)
        AutoFillTrace.log("entry prepareOneTimeCodeCredentialList(for:) services=\(hosts: urls) instance=\(instance: self)")
        MainThreadEntry.run { [weak self] in
            guard let driver = self?.driver else { return }
            driver.whenAppeared("codeList") { driver.beginCodeList(urls: urls) }
        }
    }

    /// Filling or signing from QuickType without UI would skip Face ID: always ask for the interface,
    /// for passwords and passkeys (`ASPasskeyCredentialRequest`) alike.
    override nonisolated func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        AutoFillTrace.log("entry provideCredentialWithoutUserInteraction(for: ASCredentialRequest) \(Self.describe(credentialRequest)) instance=\(instance: self)")
        MainThreadEntry.run { [weak self] in
            AutoFillTrace.log("vc.cancelRequest code=\(ASExtensionError.userInteractionRequired.rawValue)(userInteractionRequired) self=\(self != nil) context=\(instance: self?.extensionContext)")
            self?.extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain,
                                                                    code: ASExtensionError.userInteractionRequired.rawValue))
        }
    }

    override nonisolated func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        AutoFillTrace.log("entry prepareInterfaceToProvideCredential(for: ASCredentialRequest) \(Self.describe(credentialRequest)) instance=\(instance: self)")
        let route = CredentialRequestRoute.of(credentialRequest)
        MainThreadEntry.run { [weak self] in
            AutoFillTrace.log("vc.prepareInterface on main self=\(self != nil) viewLoaded=\(self?.isViewLoaded == true) inWindow=\(self?.viewIfLoaded?.window != nil) context=\(instance: self?.extensionContext)")
            guard let driver = self?.driver else { return }
            // No record id: answered at once, nothing to authenticate.
            guard route != .identityNotFound else { return driver.begin(route) }
            driver.whenAppeared("identity") { driver.begin(route) }
        }
    }

    /// "AutoFill > Passwords" on a text field (iOS 18+, `ProvidesTextToInsert`): Face ID, then the card and
    /// identity fields to pick from. iOS 17 never calls it (the app's copy buttons remain).
    @available(iOS 18.0, *)
    override nonisolated func prepareInterfaceForUserChoosingTextToInsert() {
        AutoFillTrace.log("entry prepareInterfaceForUserChoosingTextToInsert instance=\(instance: self)")
        MainThreadEntry.run { [weak self] in
            guard let driver = self?.driver else { return }
            driver.whenAppeared("textToInsert") { driver.beginTextInsertion() }
        }
    }

    /// The request's class, type, record id (last 6) and service host: never the user name.
    nonisolated static func describe(_ r: any ASCredentialRequest) -> TraceMessage {
        let identity = r.credentialIdentity
        let service: String? = (identity as? ASPasswordCredentialIdentity)?.serviceIdentifier.identifier
            ?? (identity as? ASPasskeyCredentialIdentity)?.relyingPartyIdentifier
        let serviceType = (identity as? ASPasswordCredentialIdentity)?.serviceIdentifier.type.rawValue ?? -1
        return "request=\(type: type(of: r)) requestType=\(r.type.rawValue) identity=\(type: type(of: identity)) recordID=\(rid: identity.recordIdentifier) service=\(host: service) serviceType=\(serviceType)"
    }

    #if DEBUG
    // Older entry points, traced only to see whether iOS still calls them; each then does what the system's
    // default would (super), on the main actor.
    @available(iOS, deprecated: 17.0)
    override nonisolated func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
        AutoFillTrace.log("entry DEPRECATED provideCredentialWithoutUserInteraction(for: ASPasswordCredentialIdentity) recordID=\(rid: credentialIdentity.recordIdentifier) service=\(host: credentialIdentity.serviceIdentifier.identifier)")
        let identity = credentialIdentity
        MainThreadEntry.run { [weak self] in self?.superProvideWithoutUI(identity) }
    }
    @available(iOS, deprecated: 17.0)
    override nonisolated func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
        AutoFillTrace.log("entry DEPRECATED prepareInterfaceToProvideCredential(for: ASPasswordCredentialIdentity) recordID=\(rid: credentialIdentity.recordIdentifier) service=\(host: credentialIdentity.serviceIdentifier.identifier)")
        let identity = credentialIdentity
        MainThreadEntry.run { [weak self] in self?.superPrepareInterface(identity) }
    }
    @available(iOS, deprecated: 17.0)
    private func superProvideWithoutUI(_ i: ASPasswordCredentialIdentity) { super.provideCredentialWithoutUserInteraction(for: i) }
    @available(iOS, deprecated: 17.0)
    private func superPrepareInterface(_ i: ASPasswordCredentialIdentity) { super.prepareInterfaceToProvideCredential(for: i) }

    override func beginRequest(with context: NSExtensionContext) {
        AutoFillTrace.log("vc.beginRequest instance=\(instance: self) context=\(instance: context)")
        super.beginRequest(with: context)
    }
    #endif

    /// Passkey creation (iOS 17): confirm site and account, then Face ID, then one commit. With "Offer
    /// passkeys" off, or for a request that is not a passkey request, iOS falls back (`.failed`).
    override nonisolated func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        AutoFillTrace.log("entry prepareInterface(forPasskeyRegistration:) \(Self.describe(registrationRequest))")
        // iOS 17 hands over no relying-party name or display name: the title falls back to the rp id.
        var request: PasskeyRegistrationRequest?
        if let pk = registrationRequest as? ASPasskeyCredentialRequest,
           let identity = pk.credentialIdentity as? ASPasskeyCredentialIdentity {
            request = PasskeyRegistrationRequest(rpID: identity.relyingPartyIdentifier, rpName: "",
                                                 userName: identity.userName, userDisplayName: "",
                                                 userHandle: identity.userHandle, clientDataHash: pk.clientDataHash,
                                                 algorithms: pk.supportedAlgorithms.map { $0.rawValue })
        }
        let parsed = request
        MainThreadEntry.run { [weak self] in
            guard let self else { return }
            guard AppSettings.shared.offerPasskeys, let parsed else { return self.driver.finishImmediately(.failed) }
            // The sheet's Create starts Face ID: show it only once the view is on screen.
            self.driver.whenAppeared("registration") { [weak self] in self?.showCreateSheet(parsed) }
        }
    }

    private func showCreateSheet(_ request: PasskeyRegistrationRequest) {
        let sheet = UIHostingController(rootView: PasskeyCreateSheet(
            rpID: PasskeyRecord.normaliseRPID(request.rpID), userName: request.userName,
            create: { [weak self] in self?.driver.beginRegistration(request) },
            cancel: { [weak self] in self?.cancel(.userCanceled) }))
        sheet.view.backgroundColor = .clear
        sheet.view.translatesAutoresizingMaskIntoConstraints = false
        addChild(sheet); view.addSubview(sheet.view); sheet.didMove(toParent: self)
        NSLayoutConstraint.activate([
            sheet.view.topAnchor.constraint(equalTo: view.topAnchor),
            sheet.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            sheet.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            sheet.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
        ])
        createSheet = sheet
    }

    private func dismissCreateSheet() {
        guard let sheet = createSheet else { return }
        sheet.willMove(toParent: nil); sheet.view.removeFromSuperview(); sheet.removeFromParent()
        createSheet = nil
    }

    private func cancel(_ code: ASExtensionError.Code) { driver.cancel(code) }

    // MARK: CredentialRequestSink

    func showList(_ list: [AutoFillLogin]) {
        AutoFillTrace.log("vc.showList count=\(list.count)")
        passkeyRows = []
        logins = list
        // A password list never dead-ends: its empty state is the first section's footer, above "All logins".
        setShowsAllLogins(!driver.listsCodes)
        message.text = list.isEmpty && driver.listsCodes ? String(localized: "No saved 2FA code for this site.") : nil
        table.reloadData()
    }

    /// Shows or hides the password list's search field and "All logins" section; a new list starts with no search.
    private func setShowsAllLogins(_ on: Bool) {
        showsAllLogins = on
        query = ""; searchBar.text = nil
        if !on { searchBar.resignFirstResponder() }
        table.tableHeaderView = on ? searchBar : nil
    }

    func searchBar(_ searchBar: UISearchBar, textDidChange searchText: String) {
        query = searchText
        table.reloadData()
    }

    func searchBarSearchButtonClicked(_ searchBar: UISearchBar) { searchBar.resignFirstResponder() }

    /// A login saved for another site: fill it only after the person confirms (the page may be a look-alike).
    private func confirmOtherSite(_ login: AutoFillLogin) {
        let site = login.origin.flatMap { URL(string: $0)?.host } ?? login.title
        let alert = UIAlertController(
            title: String(localized: "Fill a login from another site?"),
            message: String(localized: "This login is saved for \(site), not for this site. Fill it only if you are sure this site is the right one."),
            preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: String(localized: "Cancel"), style: .cancel))
        alert.addAction(UIAlertAction(title: String(localized: "Fill anyway"), style: .default) { [weak self] _ in
            self?.driver.select(login)
        })
        present(alert, animated: true)
    }

    func completeOneTimeCode(_ code: String) {
        AutoFillTrace.log("vc.completeOneTimeCodeRequest context=\(instance: extensionContext)")
        logins = []; table.reloadData()
        if #available(iOS 18.0, *) {
            extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: code), completionHandler: nil)
        } else {
            extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.failed.rawValue))
        }
    }

    /// A picked password. The driver then leaves the Safari "just filled" marker for a web page (`recordFill`).
    func completeRequest(user: String, password: String) {
        AutoFillTrace.log("vc.completeRequest(withSelectedCredential:) context=\(instance: extensionContext) inWindow=\(viewIfLoaded?.window != nil)")
        logins = []; setShowsAllLogins(false); table.reloadData()
        extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: user, password: password))
    }

    func showPasskeys(_ rows: [PasskeyCandidate]) {
        logins = []; setShowsAllLogins(false)
        passkeyRows = rows
        message.text = rows.isEmpty ? String(localized: "No saved passkey for this site.") : nil
        table.reloadData()
    }

    func completePasskey(_ a: PasskeyAssertion) {
        AutoFillTrace.log("vc.completeAssertionRequest context=\(instance: extensionContext)")
        logins = []; passkeyRows = []; table.reloadData()
        let credential = ASPasskeyAssertionCredential(userHandle: a.userHandle, relyingParty: a.rpID, signature: a.signature,
                                                      clientDataHash: a.clientDataHash, authenticatorData: a.authenticatorData,
                                                      credentialID: a.credentialID)
        extensionContext.completeAssertionRequest(using: credential)
    }

    func completeRegistration(_ r: PasskeyRegistration) {
        AutoFillTrace.log("vc.completeRegistrationRequest context=\(instance: extensionContext)")
        dismissCreateSheet()
        let credential = ASPasskeyRegistrationCredential(relyingParty: r.rpID, clientDataHash: r.clientDataHash,
                                                         credentialID: r.credentialID, attestationObject: r.attestationObject)
        extensionContext.completeRegistrationRequest(using: credential)
    }

    func showTextFields(_ fields: [TextInsertionField]) {
        AutoFillTrace.log("vc.showTextFields count=\(fields.count)")
        logins = []; passkeyRows = []; setShowsAllLogins(false)
        textRows = fields
        message.text = fields.isEmpty ? String(localized: "No card or identity saved yet.") : nil
        table.reloadData()   // no row is selected: the user picks one
    }

    func completeText(_ text: String) {
        AutoFillTrace.log("vc.completeRequest(withTextToInsert:) context=\(instance: extensionContext)")
        textRows = []; table.reloadData()
        if #available(iOS 18.0, *) {
            extensionContext.completeRequest(withTextToInsert: text, completionHandler: nil)
        } else {
            extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.failed.rawValue))
        }
    }

    /// Task 8: the vault needs the app (a key file or YubiKey): the message stays with the Cancel button.
    func showMessage(_ text: String) {
        AutoFillTrace.log("vc.showMessage")
        dismissCreateSheet()
        logins = []; passkeyRows = []; textRows = []; setShowsAllLogins(false); table.reloadData()
        message.text = text
    }

    func cancelRequest(_ code: ASExtensionError.Code) {
        AutoFillTrace.log("vc.cancelRequest code=\(code.rawValue) context=\(instance: extensionContext) inWindow=\(viewIfLoaded?.window != nil)")
        dismissCreateSheet()
        logins = []; passkeyRows = []; textRows = []; setShowsAllLogins(false); table.reloadData()
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
    }

    // MARK: list

    func numberOfSections(in tableView: UITableView) -> Int { showsAllLogins ? 2 : 1 }

    func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        if showsAllLogins { return section == 0 ? matchedRows.count : otherRows.count }
        return logins.count + passkeyRows.count + textRows.count
    }

    func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        guard showsAllLogins else { return nil }
        return section == 0 ? String(localized: "For this website") : String(localized: "All logins")
    }

    func tableView(_ tableView: UITableView, titleForFooterInSection section: Int) -> String? {
        guard showsAllLogins else { return nil }
        if section == 0 {
            guard matchedRows.isEmpty else { return nil }
            return logins.isEmpty ? String(localized: "No login saved for this site yet. Search, or choose one from All logins.")
                                  : String(localized: "No logins found.")
        }
        return otherRows.isEmpty ? String(localized: "No logins found.") : nil
    }

    /// A password list's row: section 0 the page's matches, section 1 every other login.
    private func listedLogin(_ indexPath: IndexPath) -> AutoFillLogin? {
        let rows = indexPath.section == 0 ? matchedRows : otherRows
        return rows.indices.contains(indexPath.row) ? rows[indexPath.row] : nil
    }

    func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = UITableViewCell(style: .subtitle, reuseIdentifier: nil)
        var c = cell.defaultContentConfiguration()
        if showsAllLogins {
            if let l = listedLogin(indexPath) {
                c.text = l.title
                // A login from another site also names its site, so the person sees where it belongs.
                let site = indexPath.section == 1 ? l.origin.flatMap { URL(string: $0)?.host } : nil
                c.secondaryText = [l.username, site].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")
            }
        } else if !textRows.isEmpty, textRows.indices.contains(indexPath.row) {
            // Masked card number and security code; the item's title says which card or identity.
            let f = textRows[indexPath.row]
            c.text = f.label + " · " + f.display; c.secondaryText = f.itemTitle
            c.image = UIImage(systemName: f.isCard ? "creditcard" : "person.text.rectangle")
            cell.accessibilityLabel = "\(f.label), \(f.itemTitle)"
        } else if logins.indices.contains(indexPath.row) {
            let l = logins[indexPath.row]
            c.text = l.title; c.secondaryText = l.username
        } else {
            let p = passkeyRows[indexPath.row - logins.count]
            c.text = p.title.isEmpty ? p.rpID : p.title; c.secondaryText = p.userName
            c.image = UIImage(systemName: "person.badge.key")
        }
        c.textProperties.color = Palette.uiColor(.text)
        c.secondaryTextProperties.color = Palette.uiColor(.secondaryText)
        cell.contentConfiguration = c
        // Content sits on the solid group surface, never on glass.
        cell.backgroundColor = Palette.uiColor(.groupSurface)
        return cell
    }

    func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        AutoFillTrace.log("vc.didSelectRow section=\(indexPath.section) row=\(indexPath.row)")
        if showsAllLogins {
            tableView.deselectRow(at: indexPath, animated: true)
            guard let login = listedLogin(indexPath) else { return }
            searchBar.resignFirstResponder()
            // Saved for another site: confirm first. The page's own matches fill at once, as before.
            if driver.matchedIDs.contains(login.id) { driver.select(login) } else { confirmOtherSite(login) }
            return
        }
        if !textRows.isEmpty {
            guard textRows.indices.contains(indexPath.row) else { return }
            return driver.selectText(textRows[indexPath.row])
        }
        if logins.indices.contains(indexPath.row) { return driver.select(logins[indexPath.row]) }
        let i = indexPath.row - logins.count
        guard passkeyRows.indices.contains(i) else { return }
        driver.selectPasskey(passkeyRows[i])
    }
}
