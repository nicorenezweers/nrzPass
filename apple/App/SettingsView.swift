import SwiftUI
import AuthenticationServices

struct SettingsView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var confirmSignOut = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text("Damit iOS Passwörter, Passkeys und Einmalcodes aus nrzPass anbietet, muss nrzPass als Anbieter aktiviert sein:")
                    Text("Einstellungen → Allgemein → AutoFill & Passwörter → nrzPass einschalten\n(oder: Einstellungen → Passwörter → Passwortoptionen)")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    Button("Einstellungen öffnen") { openAutoFillSettings() }
                } header: {
                    Text("Als Passwort-Manager aktivieren")
                } footer: {
                    Text("Einmalcodes und der Button funktionieren ab iOS 18. Unter iOS 17 die Einstellungen selbst öffnen.")
                }

                Section("Konto") {
                    LabeledContent("Server", value: model.server)
                    LabeledContent("E-Mail", value: model.email)
                    if let last = model.lastSync {
                        LabeledContent("Letzter Abgleich", value: last.formatted(date: .abbreviated, time: .shortened))
                    }
                    Button {
                        Task { await model.sync() }
                    } label: {
                        HStack {
                            Text("Jetzt abgleichen")
                            if model.busy { Spacer(); ProgressView() }
                        }
                    }
                    .disabled(model.busy)
                    if let message = model.message {
                        Text(message).foregroundStyle(.red)
                    }
                }

                Section {
                    Button("Abmelden", role: .destructive) { confirmSignOut = true }
                } footer: {
                    Text("Entfernt Tresor, Schlüssel und Autofill-Kennungen von diesem iPhone.")
                }
            }
            .navigationTitle("Einstellungen")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("Fertig") { dismiss() } }
            }
            .confirmationDialog("Wirklich abmelden?", isPresented: $confirmSignOut, titleVisibility: .visible) {
                Button("Abmelden", role: .destructive) {
                    dismiss()
                    model.signOut()
                }
            }
        }
    }

    private func openAutoFillSettings() {
        if #available(iOS 18.0, *) {
            ASSettingsHelper.openCredentialProviderAppSettings { _ in }
        }
    }
}
