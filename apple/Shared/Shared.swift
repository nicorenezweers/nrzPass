import Foundation
import AuthenticationServices

/// Gemeinsame Ablage in der App Group (Pfade wie in crates/apple-ffi/src/shared.rs).
enum Shared {
    static let appGroup = "group.ch.zweers.nrzpass"

    static var defaults: UserDefaults {
        UserDefaults(suiteName: appGroup) ?? .standard
    }

    static var directory: URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)?
            .appendingPathComponent("nrzPass", isDirectory: true)
    }

    static var vaultURL: URL? { directory?.appendingPathComponent("vault.json") }
    static var pendingURL: URL? { directory?.appendingPathComponent("pending", isDirectory: true) }

    static var hasVault: Bool {
        guard let url = vaultURL else { return false }
        return FileManager.default.fileExists(atPath: url.path)
    }

    /// Entsperrt den Tresor (Face ID über den Schlüsselbund) und öffnet die Rust-Sitzung.
    /// Blockiert, bis der Nutzer die Abfrage beantwortet hat – nicht auf dem Hauptthread aufrufen.
    /// Gibt den Wrap-Key zurück.
    @discardableResult
    static func openSession(interactive: Bool = true) throws -> String {
        guard let url = vaultURL, hasVault else {
            throw NrzError(kind: "locked", message: "Kein Tresor vorhanden – bitte in der nrzPass-App anmelden.")
        }
        let key: String
        do {
            key = try Keychain.loadWrapKey(interactive: interactive)
        } catch let e as KeychainError {
            throw NrzError(kind: e.cancelled ? "cancelled" : (e.interactionRequired ? "interaction" : "locked"),
                           message: e.errorDescription ?? "Schlüsselbund-Fehler")
        }
        try Nrz.call("open", ["vaultPath": url.path, "wrapKey": key])
        return key
    }

    // MARK: Vorgemerkte Uploads (Passkeys aus der Erweiterung)

    static func savePending(_ upload: [String: Any]) throws {
        guard let dir = pendingURL else {
            throw NrzError(kind: "io", message: "App Group nicht verfügbar (Berechtigung fehlt)")
        }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let id = (upload["id"] as? String) ?? UUID().uuidString
        let data = try JSONSerialization.data(withJSONObject: upload)
        try data.write(to: dir.appendingPathComponent("\(id).json"), options: .atomic)
    }

    static func pendingFiles() -> [URL] {
        guard let dir = pendingURL,
              let files = try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) else { return [] }
        return files.filter { $0.pathExtension == "json" }.sorted { $0.lastPathComponent < $1.lastPathComponent }
    }

    static func removeAll() {
        if let dir = directory { try? FileManager.default.removeItem(at: dir) }
    }
}

/// Kennungen für den systemweiten Autofill (`ASCredentialIdentityStore`).
enum IdentitySync {
    /// `identities`: Antwort von `identities`/`buildVault` (`passwords`, `oneTimeCodes`, `passkeys`).
    static func replace(with identities: [String: Any]) {
        ASCredentialIdentityStore.shared.replaceCredentialIdentityEntries(make(identities)) { _, _ in }
    }

    static func add(passkey: [String: Any]) {
        guard let identity = passkeyIdentity(passkey) else { return }
        ASCredentialIdentityStore.shared.saveCredentialIdentityEntries([identity]) { _, _ in }
    }

    static func removeAll() {
        ASCredentialIdentityStore.shared.removeAllCredentialIdentities { _, _ in }
    }

    private static func service(_ url: String) -> ASCredentialServiceIdentifier {
        ASCredentialServiceIdentifier(identifier: url, type: .URL)
    }

    private static func passkeyIdentity(_ k: [String: Any]) -> ASPasskeyCredentialIdentity? {
        guard let rp = k["rpId"] as? String,
              let cid = (k["credentialId"] as? String).flatMap({ Data(base64Any: $0) }),
              let handle = (k["userHandle"] as? String).flatMap({ Data(base64Any: $0) }) else { return nil }
        return ASPasskeyCredentialIdentity(
            relyingPartyIdentifier: rp,
            userName: k["userName"] as? String ?? "",
            credentialID: cid,
            userHandle: handle,
            recordIdentifier: k["record"] as? String
        )
    }

    private static func make(_ ids: [String: Any]) -> [ASCredentialIdentity] {
        var list: [ASCredentialIdentity] = []
        for p in (ids["passwords"] as? [[String: Any]]) ?? [] {
            guard let url = p["service"] as? String else { continue }
            list.append(ASPasswordCredentialIdentity(
                serviceIdentifier: service(url),
                user: p["user"] as? String ?? "",
                recordIdentifier: p["record"] as? String
            ))
        }
        if #available(iOS 18.0, *) {
            for p in (ids["oneTimeCodes"] as? [[String: Any]]) ?? [] {
                guard let url = p["service"] as? String else { continue }
                list.append(ASOneTimeCodeCredentialIdentity(
                    serviceIdentifier: service(url),
                    label: p["user"] as? String ?? "",
                    recordIdentifier: p["record"] as? String
                ))
            }
        }
        for k in (ids["passkeys"] as? [[String: Any]]) ?? [] {
            if let identity = passkeyIdentity(k) { list.append(identity) }
        }
        return list
    }
}
