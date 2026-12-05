import SwiftUI
import UIKit

/// Legt Text in die Zwischenablage – nur auf diesem Gerät, nach 60 Sekunden wieder gelöscht.
func copyToClipboard(_ text: String) {
    UIPasteboard.general.setItems(
        [["public.utf8-plain-text": text]],
        options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(60)]
    )
}

struct ItemDetailView: View {
    let item: VaultItem
    @State private var code: String?
    @State private var remaining = 0
    @State private var notice: String?
    private let timer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    var body: some View {
        List {
            Section {
                if !item.username.isEmpty {
                    LabeledContent("Benutzername", value: item.username)
                    Button("Benutzernamen kopieren") { copy(item.username, "Benutzername kopiert") }
                }
                if !item.uri.isEmpty {
                    LabeledContent("Adresse", value: item.uri)
                }
                if item.passkeys > 0 {
                    LabeledContent("Passkeys", value: "\(item.passkeys)")
                }
            }
            if item.hasPassword {
                Section {
                    Button("Passwort kopieren") { copyPassword() }
                }
            }
            if item.hasTotp {
                Section("Einmalcode") {
                    if let code = code {
                        HStack {
                            Text(grouped(code)).font(.system(.title2, design: .monospaced))
                            Spacer()
                            Text("\(remaining) s").foregroundStyle(.secondary)
                        }
                        Button("Code kopieren") { copy(code, "Code kopiert") }
                    }
                }
            }
            if let notice = notice {
                Section { Text(notice).foregroundStyle(.secondary) }
            }
        }
        .navigationTitle(item.title)
        .navigationBarTitleDisplayMode(.inline)
        .onAppear(perform: refreshCode)
        .onReceive(timer) { _ in if item.hasTotp { refreshCode() } }
    }

    private func grouped(_ code: String) -> String {
        guard code.count == 6 else { return code }
        return String(code.prefix(3)) + " " + String(code.suffix(3))
    }

    private func copy(_ text: String, _ message: String) {
        copyToClipboard(text)
        notice = message + " (60 s in der Zwischenablage)"
    }

    private func copyPassword() {
        do {
            let c = try Nrz.dict("credential", ["record": item.id])
            copy(c["password"] as? String ?? "", "Passwort kopiert")
        } catch {
            notice = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
        }
    }

    private func refreshCode() {
        guard item.hasTotp else { return }
        if let t = try? Nrz.dict("totp", ["record": item.id]) {
            code = t["code"] as? String
            remaining = (t["remaining"] as? NSNumber)?.intValue ?? 0
        }
    }
}
