import Foundation
import NrzPassCore

/// Fehler aus der Rust-Bibliothek (`kind`: locked, notFound, invalid, exists, notSupported, security, io, internal).
struct NrzError: LocalizedError {
    let kind: String
    let message: String
    var errorDescription: String? { message }
}

/// Dünne Hülle um die C-Schnittstelle `nrz_call` (JSON rein, JSON raus).
enum Nrz {
    @discardableResult
    static func call(_ method: String, _ input: [String: Any] = [:]) throws -> Any {
        let data = try JSONSerialization.data(withJSONObject: input)
        let text = String(decoding: data, as: UTF8.self)
        guard let raw = nrz_call(method, text) else {
            throw NrzError(kind: "internal", message: "Keine Antwort von nrzPass")
        }
        let reply = String(cString: raw)
        nrz_free(raw)
        guard let object = try? JSONSerialization.jsonObject(with: Data(reply.utf8), options: [.fragmentsAllowed]),
              let envelope = object as? [String: Any] else {
            throw NrzError(kind: "internal", message: "Antwort von nrzPass unlesbar")
        }
        if let ok = envelope["ok"] as? Bool, ok {
            return envelope["data"] ?? NSNull()
        }
        throw NrzError(kind: envelope["kind"] as? String ?? "internal",
                       message: envelope["error"] as? String ?? "Unbekannter Fehler")
    }

    static func dict(_ method: String, _ input: [String: Any] = [:]) throws -> [String: Any] {
        let value = try call(method, input)
        guard let result = value as? [String: Any] else {
            throw NrzError(kind: "internal", message: "Unerwartete Antwort von nrzPass")
        }
        return result
    }

    static func array(_ method: String, _ input: [String: Any] = [:]) throws -> [[String: Any]] {
        let value = try call(method, input)
        guard let result = value as? [[String: Any]] else {
            throw NrzError(kind: "internal", message: "Unerwartete Antwort von nrzPass")
        }
        return result
    }
}

extension Data {
    /// Base64 oder Base64url (mit oder ohne Auffüllung).
    init?(base64Any text: String) {
        var t = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while t.count % 4 != 0 { t += "=" }
        self.init(base64Encoded: t)
    }
}

/// Eintrag der Tresor-Liste (ohne Geheimnisse).
struct VaultItem: Identifiable, Hashable {
    let id: String
    let name: String
    let username: String
    let uri: String
    let hasPassword: Bool
    let hasTotp: Bool
    let passkeys: Int
    let matches: Bool

    init?(_ d: [String: Any]) {
        guard let id = d["record"] as? String else { return nil }
        self.id = id
        self.name = d["name"] as? String ?? ""
        self.username = d["username"] as? String ?? ""
        self.uri = d["uri"] as? String ?? ""
        self.hasPassword = d["hasPassword"] as? Bool ?? false
        self.hasTotp = d["hasTotp"] as? Bool ?? false
        self.passkeys = d["passkeys"] as? Int ?? 0
        self.matches = d["matches"] as? Bool ?? false
    }

    var title: String { name.isEmpty ? (uri.isEmpty ? "(ohne Namen)" : uri) : name }

    static func load(services: [String] = []) throws -> [VaultItem] {
        try Nrz.array("list", ["services": services])
            .compactMap { VaultItem($0) }
            .sorted { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
    }
}
