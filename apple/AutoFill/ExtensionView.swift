import SwiftUI

/// Ein passender Passkey (aus `nrz_passkeys`).
struct PasskeyChoice: Identifiable {
    let id: String
    let rpId: String
    let userName: String
    let credentialId: String

    init?(_ d: [String: Any]) {
        guard let cid = d["credentialId"] as? String else { return nil }
        self.id = (d["cipherId"] as? String ?? "") + cid
        self.rpId = d["rpId"] as? String ?? ""
        self.userName = d["userName"] as? String ?? ""
        self.credentialId = cid
    }
}

@MainActor
final class ExtensionModel: ObservableObject {
    enum Phase {
        case working(String)
        /// `codes`: nur Einträge mit Einmalcode anzeigen.
        case list(items: [VaultItem], passkeys: [PasskeyChoice], codes: Bool)
        case configuration
        case error(String)
    }

    @Published var phase: Phase = .working("Entsperren …")
    var onCancel: () -> Void = {}
    var onSelectItem: (VaultItem) -> Void = { _ in }
    var onSelectPasskey: (PasskeyChoice) -> Void = { _ in }
}

struct ExtensionView: View {
    @ObservedObject var model: ExtensionModel
    @State private var query = ""

    var body: some View {
        NavigationStack {
            content
                .navigationTitle("nrzPass")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Abbrechen") { model.onCancel() }
                    }
                }
        }
    }

    @ViewBuilder
    private var content: some View {
        switch model.phase {
        case .working(let text):
            VStack(spacing: 16) {
                ProgressView()
                Text(text).foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        case .error(let text):
            VStack(spacing: 16) {
                Image(systemName: "exclamationmark.triangle").font(.largeTitle).foregroundStyle(.orange)
                Text(text).multilineTextAlignment(.center)
                Button("Schließen") { model.onCancel() }.buttonStyle(.borderedProminent)
            }
            .padding()
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        case .configuration:
            VStack(spacing: 16) {
                Image(systemName: "checkmark.seal.fill").font(.largeTitle).foregroundStyle(.green)
                Text("nrzPass ist als Passwort-Manager aktiv. Melde dich in der nrzPass-App an, damit Passwörter, Passkeys und Einmalcodes hier erscheinen.")
                    .multilineTextAlignment(.center)
                Button("Fertig") { model.onCancel() }.buttonStyle(.borderedProminent)
            }
            .padding()
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        case .list(let items, let passkeys, let codes):
            let shown = items.filter { codes ? $0.hasTotp : $0.hasPassword }.filtered(by: query)
            let suggested = shown.filter { $0.matches }
            let others = shown.filter { !$0.matches }
            List {
                if !passkeys.isEmpty {
                    Section("Passkeys") {
                        ForEach(passkeys) { p in
                            Button {
                                model.onSelectPasskey(p)
                            } label: {
                                Label {
                                    VStack(alignment: .leading) {
                                        Text(p.rpId)
                                        Text(p.userName).font(.subheadline).foregroundStyle(.secondary)
                                    }
                                } icon: {
                                    Image(systemName: "person.badge.key.fill")
                                }
                            }
                        }
                    }
                }
                if !suggested.isEmpty {
                    Section(codes ? "Einmalcodes für diese Seite" : "Vorschläge") {
                        ForEach(suggested) { row($0) }
                    }
                }
                Section(suggested.isEmpty ? (codes ? "Einmalcodes" : "Alle Einträge") : "Weitere") {
                    ForEach(others) { row($0) }
                }
            }
            .searchable(text: $query, prompt: "Suchen")
            .overlay {
                if shown.isEmpty && passkeys.isEmpty {
                    Text("Keine Einträge").foregroundStyle(.secondary)
                }
            }
        }
    }

    private func row(_ item: VaultItem) -> some View {
        Button {
            model.onSelectItem(item)
        } label: {
            ItemRow(item: item)
        }
        .foregroundStyle(.primary)
    }
}
