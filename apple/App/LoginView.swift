import SwiftUI

struct LoginView: View {
    @EnvironmentObject var model: AppModel
    @State private var server = ""
    @State private var email = ""
    @State private var password = ""
    @State private var code = ""
    @State private var needsCode = false
    @State private var error: String?

    var body: some View {
        NavigationStack {
            Form {
                Section("Server") {
                    TextField("pass.example.ch", text: $server)
                        .keyboardType(.URL)
                        .textContentType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
                Section("Konto") {
                    TextField("E-Mail", text: $email)
                        .keyboardType(.emailAddress)
                        .textContentType(.username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    SecureField("Master-Passwort", text: $password)
                        .textContentType(.password)
                    if needsCode {
                        TextField("Code der Authenticator-App", text: $code)
                            .keyboardType(.numberPad)
                            .textContentType(.oneTimeCode)
                    }
                }
                if let error = error {
                    Section { Text(error).foregroundStyle(.red) }
                }
                Section {
                    Button {
                        Task { await signIn() }
                    } label: {
                        HStack {
                            Text(needsCode ? "Mit Code anmelden" : "Anmelden")
                            if model.busy { Spacer(); ProgressView() }
                        }
                    }
                    .disabled(model.busy || server.isEmpty || email.isEmpty || password.isEmpty)
                } footer: {
                    Text("Das Master-Passwort verlässt das Gerät nie; der Schlüssel wird lokal abgeleitet.")
                }
            }
            .navigationTitle("nrzPass")
        }
        .onAppear {
            if server.isEmpty { server = model.server }
            if email.isEmpty { email = model.email }
        }
    }

    private func signIn() async {
        error = nil
        do {
            try await model.signIn(server: server, email: email, password: password, twoFactor: code)
            password = ""
            code = ""
        } catch is TwoFactorRequired {
            needsCode = true
            error = "Bitte den Code deiner Authenticator-App eingeben."
        } catch {
            self.error = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
        }
    }
}
