import AuthenticationServices
import SwiftUI
import UIKit

final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let model = ExtensionModel()

    /// Was nach der Auswahl in der Liste passiert.
    private struct PasskeyContext {
        let rpId: String
        let clientDataHash: Data
    }
    private var listPasskeyContext: PasskeyContext?
    private var listIsCodes = false
    private var configuring = false

    override func viewDidLoad() {
        super.viewDidLoad()
        let host = UIHostingController(rootView: ExtensionView(model: model))
        addChild(host)
        host.view.frame = view.bounds
        host.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        view.addSubview(host.view)
        host.didMove(toParent: self)

        model.onCancel = { [weak self] in
            guard let self = self else { return }
            if self.configuring {
                self.extensionContext.completeExtensionConfigurationRequest()
            } else {
                self.cancel(.userCanceled)
            }
        }
        model.onSelectItem = { [weak self] item in self?.choose(item) }
        model.onSelectPasskey = { [weak self] choice in self?.choose(choice) }
    }

    // MARK: Liste (Nutzer wählt selbst)

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        showList(services: serviceIdentifiers.map { $0.identifier }, passkey: nil, codes: false)
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier],
                                        requestParameters: ASPasskeyCredentialRequestParameters) {
        showList(
            services: serviceIdentifiers.map { $0.identifier },
            passkey: (requestParameters.relyingPartyIdentifier, requestParameters.clientDataHash, requestParameters.allowedCredentials),
            codes: false
        )
    }

    @available(iOS 18.0, *)
    override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        showList(services: serviceIdentifiers.map { $0.identifier }, passkey: nil, codes: true)
    }

    private func showList(services: [String], passkey: (String, Data, [Data])?, codes: Bool) {
        listIsCodes = codes
        listPasskeyContext = passkey.map { PasskeyContext(rpId: $0.0, clientDataHash: $0.1) }
        unlocked {
            let items = try VaultItem.load(services: services)
            var choices: [PasskeyChoice] = []
            if let p = passkey {
                let allow = p.2.map { $0.base64EncodedString() }
                choices = try Nrz.array("passkeys", ["rpId": p.0, "allow": allow]).compactMap { PasskeyChoice($0) }
            }
            self.model.phase = .list(items: items, passkeys: choices, codes: codes)
        }
    }

    private func choose(_ item: VaultItem) {
        run {
            if self.listIsCodes {
                try self.completeCode(record: item.id)
            } else {
                try self.completePassword(record: item.id)
            }
        }
    }

    private func choose(_ choice: PasskeyChoice) {
        guard let context = listPasskeyContext else { return }
        run { try self.completeAssertion(credentialId: choice.credentialId, rpId: context.rpId, hash: context.clientDataHash) }
    }

    // MARK: Automatisch befüllen (Auswahl aus den Vorschlägen der Tastatur / QuickType)

    /// Nur wenn der Schlüssel ohne Face-ID-Abfrage lesbar ist, sonst Interaktion anfordern.
    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        do {
            try Shared.openSession(interactive: false)
            try fulfil(credentialRequest)
        } catch {
            cancel(.userInteractionRequired)
        }
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        unlocked { try self.fulfil(credentialRequest) }
    }

    private func fulfil(_ request: any ASCredentialRequest) throws {
        if let passkey = request as? ASPasskeyCredentialRequest,
           let identity = passkey.credentialIdentity as? ASPasskeyCredentialIdentity {
            try completeAssertion(
                credentialId: identity.credentialID.base64EncodedString(),
                rpId: identity.relyingPartyIdentifier,
                hash: passkey.clientDataHash
            )
        } else if let identity = request.credentialIdentity as? ASPasswordCredentialIdentity {
            try completePassword(record: identity.recordIdentifier ?? "")
        } else if #available(iOS 18.0, *), let identity = request.credentialIdentity as? ASOneTimeCodeCredentialIdentity {
            try completeCode(record: identity.recordIdentifier ?? "")
        } else {
            throw NrzError(kind: "notFound", message: "Unbekannte Anfrage")
        }
    }

    // MARK: Passkey anlegen

    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        guard let request = registrationRequest as? ASPasskeyCredentialRequest,
              let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity else {
            model.phase = .error("Unbekannte Passkey-Anfrage")
            return
        }
        model.phase = .working("Passkey wird angelegt …")
        unlocked {
            var input: [String: Any] = [
                "rpId": identity.relyingPartyIdentifier,
                "userHandle": identity.userHandle.base64EncodedString(),
                "userName": identity.userName,
                "clientDataHash": request.clientDataHash.base64EncodedString(),
                "userVerified": true,
            ]
            let algorithms = request.supportedAlgorithms.map { $0.rawValue }
            if !algorithms.isEmpty { input["algorithms"] = algorithms }
            let r = try Nrz.dict("passkeyRegister", input)
            guard let credentialId = (r["credentialId"] as? String).flatMap({ Data(base64Any: $0) }),
                  let attestation = (r["attestationObject"] as? String).flatMap({ Data(base64Any: $0) }),
                  let upload = r["upload"] as? [String: Any] else {
                throw NrzError(kind: "internal", message: "Unvollständige Antwort von nrzPass")
            }
            // Hochladen macht die App beim nächsten Abgleich; der Tresor ist lokal schon aktualisiert
            try Shared.savePending(upload)
            if let ident = r["identity"] as? [String: Any] { IdentitySync.add(passkey: ident) }
            let credential = ASPasskeyRegistrationCredential(
                relyingParty: identity.relyingPartyIdentifier,
                clientDataHash: request.clientDataHash,
                credentialID: credentialId,
                attestationObject: attestation
            )
            _ = try? Nrz.call("close")
            self.extensionContext.completeRegistrationRequest(using: credential, completionHandler: nil)
        }
    }

    // MARK: Konfiguration

    override func prepareInterfaceForExtensionConfiguration() {
        configuring = true
        model.phase = .configuration
    }

    // MARK: Abschluss

    private func completePassword(record: String) throws {
        let c = try Nrz.dict("credential", ["record": record])
        let credential = ASPasswordCredential(user: c["user"] as? String ?? "", password: c["password"] as? String ?? "")
        _ = try? Nrz.call("close")
        extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
    }

    private func completeCode(record: String) throws {
        guard #available(iOS 18.0, *) else {
            throw NrzError(kind: "notSupported", message: "Einmalcodes brauchen iOS 18")
        }
        let t = try Nrz.dict("totp", ["record": record])
        guard let code = t["code"] as? String else { throw NrzError(kind: "notFound", message: "Kein Einmalcode") }
        _ = try? Nrz.call("close")
        extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: code), completionHandler: nil)
    }

    private func completeAssertion(credentialId: String, rpId: String, hash: Data) throws {
        let a = try Nrz.dict("passkeyAssert", [
            "credentialId": credentialId,
            "rpId": rpId,
            "clientDataHash": hash.base64EncodedString(),
            "userVerified": true,
        ])
        guard let handle = (a["userHandle"] as? String).flatMap({ Data(base64Any: $0) }),
              let signature = (a["signature"] as? String).flatMap({ Data(base64Any: $0) }),
              let authData = (a["authenticatorData"] as? String).flatMap({ Data(base64Any: $0) }),
              let cid = (a["credentialId"] as? String).flatMap({ Data(base64Any: $0) }) else {
            throw NrzError(kind: "internal", message: "Unvollständige Antwort von nrzPass")
        }
        let credential = ASPasskeyAssertionCredential(
            userHandle: handle,
            relyingParty: rpId,
            signature: signature,
            clientDataHash: hash,
            authenticatorData: authData,
            credentialID: cid
        )
        _ = try? Nrz.call("close")
        extensionContext.completeAssertionRequest(using: credential, completionHandler: nil)
    }

    // MARK: Hilfen

    private func cancel(_ code: ASExtensionError.Code) {
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
    }

    /// Entsperrt (Face ID, im Hintergrund-Thread) und führt dann `work` im Hauptthread aus.
    private func unlocked(_ work: @escaping () throws -> Void) {
        Task { @MainActor in
            do {
                _ = try await Task.detached { () throws -> String in try Shared.openSession() }.value
                try work()
            } catch let e as NrzError where e.kind == "cancelled" {
                self.cancel(.userCanceled)
            } catch {
                self.fail(error)
            }
        }
    }

    /// Aktion nach einer Auswahl (Tresor ist bereits offen).
    private func run(_ work: @escaping () throws -> Void) {
        do { try work() } catch { fail(error) }
    }

    private func fail(_ error: Error) {
        model.phase = .error((error as? LocalizedError)?.errorDescription ?? error.localizedDescription)
    }
}
