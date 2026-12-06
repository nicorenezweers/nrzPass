import Foundation
import SwiftUI

@MainActor
final class AppModel: ObservableObject {
    enum Phase { case signedOut, locked, unlocked }

    @Published var phase: Phase = .signedOut
    @Published var items: [VaultItem] = []
    @Published var busy = false
    @Published var message: String?
    @Published var lastSync: Date?

    /// Nur im Speicher, solange entsperrt (für den Abgleich ohne erneutes Face ID).
    private var wrapKey: String?

    var server: String { Shared.defaults.string(forKey: "server") ?? "" }
    var email: String { Shared.defaults.string(forKey: "email") ?? "" }

    init() {
        phase = (!server.isEmpty && Shared.hasVault) ? .locked : .signedOut
    }

    private var client: ServerClient {
        ServerClient(base: server, deviceId: Shared.defaults.string(forKey: "deviceId") ?? "")
    }

    private func describe(_ error: Error) -> String {
        (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
    }

    // MARK: Anmelden

    /// Wirft `TwoFactorRequired`, wenn der Server einen Code verlangt.
    func signIn(server rawServer: String, email rawEmail: String, password: String, twoFactor: String) async throws {
        busy = true
        defer { busy = false }
        let base = ServerClient.normalize(rawServer)
        let email = rawEmail.trimmingCharacters(in: .whitespacesAndNewlines)
        let deviceId = Shared.defaults.string(forKey: "deviceId") ?? UUID().uuidString.lowercased()
        let api = ServerClient(base: base, deviceId: deviceId)
        guard let vaultPath = Shared.vaultURL?.path else {
            throw NrzError(kind: "io", message: "App Group nicht verfügbar (Signierung mit Entwicklerkonto nötig)")
        }

        // 1. KDF-Angaben (vom Server, von Rust gegen Downgrade geprüft)
        let kdf = try Nrz.dict("prelogin", try await api.prelogin(email: email))

        // 2. Master-Passwort-Hash (Argon2id/PBKDF2 – rechenintensiv, nicht auf dem Hauptthread)
        var hashInput: [String: Any] = ["password": password, "email": email]
        hashInput.merge(kdf) { _, new in new }
        let input = hashInput
        let hash: String = try await Task.detached { () throws -> String in
            let r = try Nrz.dict("loginHash", input)
            guard let h = r["hash"] as? String else { throw NrzError(kind: "internal", message: "Kein Hash") }
            return h
        }.value

        // 3. Token holen, 4. abgleichen
        let tokens = try await api.login(email: email, passwordHash: hash, twoFactor: twoFactor)
        let sync = try await api.sync(token: tokens.access)

        // 5. Tresor in Rust aufbauen (leitet den Schlüssel erneut ab) und in die App Group schreiben
        var build: [String: Any] = [
            "server": base, "email": email, "deviceId": deviceId, "password": password,
            "sync": sync, "path": vaultPath,
        ]
        build.merge(kdf) { _, new in new }
        if let key = tokens.key { build["protectedKey"] = key }
        let buildInput = build
        let result: [String: Any] = try await Task.detached { () throws -> [String: Any] in
            try Nrz.dict("buildVault", buildInput)
        }.value
        guard let wrap = result["wrapKey"] as? String else {
            throw NrzError(kind: "internal", message: "Kein Schlüssel erzeugt")
        }

        // 6. Schlüssel (Face ID) und Tokens im Schlüsselbund, Einstellungen merken
        try Keychain.saveWrapKey(wrap)
        try saveTokens(server: base, access: tokens.access, refresh: tokens.refresh ?? "", expiresIn: tokens.expiresIn)
        Shared.defaults.set(base, forKey: "server")
        Shared.defaults.set(email, forKey: "email")
        Shared.defaults.set(deviceId, forKey: "deviceId")

        // 7. Sitzung öffnen, Kennungen für Autofill eintragen
        try Nrz.call("open", ["vaultPath": vaultPath, "wrapKey": wrap])
        wrapKey = wrap
        if let ids = result["identities"] as? [String: Any] { IdentitySync.replace(with: ids) }
        items = try VaultItem.load()
        lastSync = Date()
        phase = .unlocked
    }

    // MARK: Tokens

    private func saveTokens(server: String, access: String, refresh: String, expiresIn: Int) throws {
        let now = Date().timeIntervalSince1970 * 1000
        try Keychain.saveTokens([
            "server": server, "access": access, "refresh": refresh,
            "expiresAt": now + Double(max(expiresIn, 60) - 30) * 1000,
            "supersedes": [String](),
        ])
    }

    private func accessToken() async throws -> String {
        guard var tokens = Keychain.loadTokens(), let access = tokens["access"] as? String,
              let refresh = tokens["refresh"] as? String else {
            throw ServerError(status: 401, message: "Sitzung abgelaufen – bitte neu anmelden")
        }
        let expires = (tokens["expiresAt"] as? NSNumber)?.doubleValue ?? 0
        if Date().timeIntervalSince1970 * 1000 < expires { return access }
        let reply = try await client.refresh(refreshToken: refresh)
        tokens["server"] = server
        // Rust trägt das neue Token ein und merkt sich das alte als ersetzt
        let rotated = try Nrz.dict("tokensRotated", [
            "tokens": tokens, "accessToken": reply.access,
            "refreshToken": reply.refresh ?? "", "expiresIn": reply.expiresIn,
        ])
        try Keychain.saveTokens(rotated)
        return reply.access
    }

    // MARK: Entsperren / Sperren

    func unlock() async {
        guard phase == .locked, !busy else { return }
        busy = true
        message = nil
        do {
            let key = try await Task.detached { () throws -> String in try Shared.openSession() }.value
            wrapKey = key
            items = try VaultItem.load()
            phase = .unlocked
            busy = false
            await sync(silent: true)
        } catch let e as NrzError where e.kind == "cancelled" {
            busy = false
        } catch {
            busy = false
            message = describe(error)
        }
    }

    func lock() {
        guard phase == .unlocked else { return }
        _ = try? Nrz.call("close")
        wrapKey = nil
        items = []
        phase = .locked
    }

    // MARK: Abgleich

    func sync(silent: Bool = false) async {
        guard phase == .unlocked, let wrap = wrapKey, let path = Shared.vaultURL?.path else { return }
        if !silent { busy = true }
        defer { if !silent { busy = false } }
        do {
            let token = try await accessToken()
            try await uploadPending(token: token)
            let sync = try await client.sync(token: token)
            let result = try Nrz.dict("updateVault", ["sync": sync, "wrapKey": wrap, "path": path])
            if let ids = result["identities"] as? [String: Any] { IdentitySync.replace(with: ids) }
            items = try VaultItem.load()
            lastSync = Date()
            if !silent { message = nil }
        } catch {
            if !silent { message = describe(error) }
        }
    }

    /// Passkeys, die die Erweiterung offline angelegt hat, hochladen. Scheitert ein Upload, bleibt der
    /// Tresor unverändert (sonst ginge der lokale Passkey bis zum nächsten Erfolg verloren).
    private func uploadPending(token: String) async throws {
        for file in Shared.pendingFiles() {
            guard let data = try? Data(contentsOf: file),
                  let p = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                  let method = p["method"] as? String, let path = p["path"] as? String,
                  let body = p["body"], JSONSerialization.isValidJSONObject(body),
                  method == "POST" || method == "PUT",
                  path == "/api/ciphers" || path.hasPrefix("/api/ciphers/") else {
                try? FileManager.default.removeItem(at: file)
                continue
            }
            try await client.upload(method: method, path: path, body: JSONSerialization.data(withJSONObject: body), token: token)
            try? FileManager.default.removeItem(at: file)
        }
    }

    // MARK: Abmelden

    func signOut() {
        _ = try? Nrz.call("close")
        Keychain.deleteAll()
        Shared.removeAll()
        IdentitySync.removeAll()
        for key in ["server", "email", "deviceId"] { Shared.defaults.removeObject(forKey: key) }
        wrapKey = nil
        items = []
        lastSync = nil
        message = nil
        phase = .signedOut
    }
}
