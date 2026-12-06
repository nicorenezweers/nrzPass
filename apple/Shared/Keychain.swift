import Foundation
import Security
import LocalAuthentication

struct KeychainError: LocalizedError {
    let status: OSStatus

    /// Nutzer hat Face ID / Code abgebrochen oder nicht bestanden.
    var cancelled: Bool {
        status == errSecUserCanceled || status == errSecAuthFailed
    }
    /// Zugriff bräuchte eine Abfrage (Face ID), sie war aber nicht erlaubt.
    var interactionRequired: Bool {
        status == errSecInteractionNotAllowed
    }
    var errorDescription: String? {
        if cancelled { return "Abgebrochen" }
        if status == errSecMissingEntitlement {
            return "Schlüsselbund: Berechtigung fehlt (Signierung mit Entwicklerkonto nötig)"
        }
        return "Schlüsselbund-Fehler (\(status))"
    }
}

/// Gemeinsamer Schlüsselbund von App und Erweiterung. Beide Ziele haben dieselbe
/// `keychain-access-groups`-Berechtigung; ohne ausdrückliche Gruppe landen Einträge in der ersten.
enum Keychain {
    static let service = "ch.zweers.nrzpass.autofill"
    static let wrapKeyAccount = "wrap-key"
    static let tokensAccount = "tokens"

    private static func query(_ account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
    }

    static func delete(_ account: String) {
        SecItemDelete(query(account) as CFDictionary)
    }

    /// Speichert einen Eintrag. `userPresence`: Auslesen nur nach Face ID / Touch ID / Gerätecode.
    static func set(_ account: String, data: Data, userPresence: Bool) throws {
        delete(account)
        var attrs = query(account)
        attrs[kSecValueData as String] = data
        if userPresence {
            var error: Unmanaged<CFError>?
            guard let access = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .userPresence, &error
            ) else {
                throw KeychainError(status: errSecParam)
            }
            attrs[kSecAttrAccessControl as String] = access
        } else {
            attrs[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        }
        let status = SecItemAdd(attrs as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainError(status: status) }
    }

    static func get(_ account: String, context: LAContext? = nil) throws -> Data? {
        var q = query(account)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        if let context = context {
            q[kSecUseAuthenticationContext as String] = context
        }
        var result: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else {
            throw KeychainError(status: status)
        }
        return data
    }

    // MARK: Wrap-Key (Face ID)

    static func saveWrapKey(_ key: String) throws {
        try set(wrapKeyAccount, data: Data(key.utf8), userPresence: true)
    }

    /// Liest den Schlüssel. `interactive == false`: keine Face-ID-Abfrage, sonst Fehler `interactionRequired`.
    static func loadWrapKey(interactive: Bool = true) throws -> String {
        let context = LAContext()
        context.localizedReason = "nrzPass entsperren"
        if !interactive { context.interactionNotAllowed = true }
        guard let data = try get(wrapKeyAccount, context: context),
              let key = String(data: data, encoding: .utf8) else {
            throw NrzError(kind: "locked", message: "Kein Schlüssel vorhanden – bitte in der nrzPass-App anmelden.")
        }
        return key
    }

    // MARK: Tokens (ohne Face ID, nur diese App)

    static func saveTokens(_ dict: [String: Any]) throws {
        let data = try JSONSerialization.data(withJSONObject: dict)
        try set(tokensAccount, data: data, userPresence: false)
    }

    static func loadTokens() -> [String: Any]? {
        guard let data = (try? get(tokensAccount)) ?? nil,
              let object = try? JSONSerialization.jsonObject(with: data) else { return nil }
        return object as? [String: Any]
    }

    static func deleteAll() {
        delete(wrapKeyAccount)
        delete(tokensAccount)
    }
}
