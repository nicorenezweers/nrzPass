import Foundation

struct ServerError: LocalizedError {
    let status: Int
    let message: String
    var errorDescription: String? { message }
}

/// Der Server verlangt einen Zwei-Faktor-Code (Authenticator-App).
struct TwoFactorRequired: Error {}

struct TokenReply {
    let access: String
    let refresh: String?
    let expiresIn: Int
    /// Verschlüsselter Benutzerschlüssel (Feld `Key`), nur bei der Anmeldung.
    let key: String?
}

/// HTTP zum nrzPass-/Vaultwarden-Server (Bitwarden-API). Schlüsselableitung macht Rust.
struct ServerClient {
    let base: String
    let deviceId: String

    static func normalize(_ s: String) -> String {
        var t = s.trimmingCharacters(in: .whitespacesAndNewlines)
        while t.hasSuffix("/") { t.removeLast() }
        if t.lowercased().hasPrefix("http://") || t.lowercased().hasPrefix("https://") { return t }
        return "https://" + t
    }

    private static let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 30
        config.waitsForConnectivity = false
        return URLSession(configuration: config)
    }()

    private static let formAllowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")

    private func form(_ pairs: [(String, String)]) -> Data {
        let text = pairs.map { key, value in
            let k = key.addingPercentEncoding(withAllowedCharacters: Self.formAllowed) ?? key
            let v = value.addingPercentEncoding(withAllowedCharacters: Self.formAllowed) ?? value
            return "\(k)=\(v)"
        }.joined(separator: "&")
        return Data(text.utf8)
    }

    private func base64url(_ s: String) -> String {
        Data(s.utf8).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private func send(_ method: String, _ path: String, token: String? = nil, json: Data? = nil,
                      form formBody: [(String, String)]? = nil, authEmail: String? = nil) async throws -> (status: Int, data: Data) {
        guard let url = URL(string: base + path) else {
            throw ServerError(status: 0, message: "Ungültige Server-Adresse")
        }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("1", forHTTPHeaderField: "Device-Type")
        request.setValue("desktop", forHTTPHeaderField: "Bitwarden-Client-Name")
        request.setValue("2025.1.0", forHTTPHeaderField: "Bitwarden-Client-Version")
        if let token = token {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        if let json = json {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = json
        }
        if let pairs = formBody {
            request.setValue("application/x-www-form-urlencoded; charset=utf-8", forHTTPHeaderField: "Content-Type")
            request.httpBody = form(pairs)
        }
        if let email = authEmail {
            request.setValue(base64url(email), forHTTPHeaderField: "Auth-Email")
        }
        do {
            let (data, response) = try await Self.session.data(for: request)
            return ((response as? HTTPURLResponse)?.statusCode ?? 0, data)
        } catch {
            throw ServerError(status: 0, message: "Server nicht erreichbar (Adresse, Netzwerk oder Zertifikat prüfen)")
        }
    }

    private func jsonObject(_ data: Data) -> [String: Any] {
        (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
    }

    private func value(_ d: [String: Any], _ key: String) -> Any? {
        // Der Server antwortet teils in PascalCase
        d[key] ?? d.first { $0.key.lowercased() == key.lowercased() }?.value
    }

    private func errorMessage(_ status: Int, _ data: Data) -> String {
        let d = jsonObject(data)
        if let model = value(d, "ErrorModel") as? [String: Any], let m = value(model, "Message") as? String, !m.isEmpty { return m }
        if let m = value(d, "error_description") as? String, !m.isEmpty, m != "invalid_username_or_password" { return m }
        if let m = value(d, "Message") as? String, !m.isEmpty { return m }
        switch status {
        case 400: return "Anmeldung abgelehnt (E-Mail, Master-Passwort oder Code falsch)"
        case 401: return "Sitzung abgelaufen – bitte neu anmelden"
        case 404: return "Nicht gefunden (ist das ein nrzPass- oder Vaultwarden-Server?)"
        case 429: return "Zu viele Versuche – bitte kurz warten"
        default: return "Serverfehler (\(status))"
        }
    }

    /// `POST /identity/accounts/prelogin` -> rohe Antwort (an `nrz prelogin` weitergeben).
    func prelogin(email: String) async throws -> [String: Any] {
        let body = try JSONSerialization.data(withJSONObject: ["email": email])
        var r = try await send("POST", "/identity/accounts/prelogin", json: body)
        if r.status == 404 {
            r = try await send("POST", "/api/accounts/prelogin", json: body)
        }
        guard (200..<300).contains(r.status) else { throw ServerError(status: r.status, message: errorMessage(r.status, r.data)) }
        return jsonObject(r.data)
    }

    private func tokenReply(_ r: (status: Int, data: Data)) throws -> TokenReply {
        let d = jsonObject(r.data)
        guard (200..<300).contains(r.status) else {
            if value(d, "TwoFactorProviders") != nil || value(d, "TwoFactorProviders2") != nil {
                throw TwoFactorRequired()
            }
            throw ServerError(status: r.status, message: errorMessage(r.status, r.data))
        }
        guard let access = value(d, "access_token") as? String else {
            throw ServerError(status: r.status, message: "Unerwartete Antwort des Servers")
        }
        return TokenReply(
            access: access,
            refresh: value(d, "refresh_token") as? String,
            expiresIn: (value(d, "expires_in") as? NSNumber)?.intValue ?? 3600,
            key: value(d, "Key") as? String
        )
    }

    /// `POST /identity/connect/token` (Passwort). `twoFactor`: Code der Authenticator-App.
    func login(email: String, passwordHash: String, twoFactor: String?) async throws -> TokenReply {
        var pairs: [(String, String)] = [
            ("grant_type", "password"),
            ("username", email),
            ("password", passwordHash),
            ("scope", "api offline_access"),
            ("client_id", "desktop"),
            ("deviceType", "1"),
            ("deviceIdentifier", deviceId),
            ("deviceName", "nrzPass iOS"),
        ]
        if let code = twoFactor, !code.isEmpty {
            pairs.append(("twoFactorToken", code))
            pairs.append(("twoFactorProvider", "0"))
            pairs.append(("twoFactorRemember", "0"))
        }
        return try tokenReply(try await send("POST", "/identity/connect/token", form: pairs, authEmail: email))
    }

    func refresh(refreshToken: String) async throws -> TokenReply {
        let pairs: [(String, String)] = [
            ("grant_type", "refresh_token"),
            ("client_id", "desktop"),
            ("refresh_token", refreshToken),
        ]
        do {
            return try tokenReply(try await send("POST", "/identity/connect/token", form: pairs))
        } catch let e as ServerError where e.status == 400 || e.status == 401 {
            throw ServerError(status: e.status, message: "Sitzung abgelaufen – bitte neu anmelden")
        }
    }

    /// `GET /api/sync` -> Antwort als JSON-Objekt.
    func sync(token: String) async throws -> [String: Any] {
        let r = try await send("GET", "/api/sync?excludeDomains=true", token: token)
        guard (200..<300).contains(r.status) else { throw ServerError(status: r.status, message: errorMessage(r.status, r.data)) }
        return jsonObject(r.data)
    }

    /// `POST /api/ciphers` oder `PUT /api/ciphers/{id}` (vorgemerkter Upload der Erweiterung).
    func upload(method: String, path: String, body: Data, token: String) async throws {
        let r = try await send(method, path, token: token, json: body)
        guard (200..<300).contains(r.status) else { throw ServerError(status: r.status, message: errorMessage(r.status, r.data)) }
    }
}
