import SwiftUI

struct RootView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        switch model.phase {
        case .signedOut: LoginView()
        case .locked: LockedView()
        case .unlocked: VaultListView()
        }
    }
}

struct LockedView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        VStack(spacing: 20) {
            Image(systemName: "lock.fill").font(.system(size: 56)).foregroundStyle(.tint)
            Text("nrzPass ist gesperrt").font(.title2)
            if let message = model.message {
                Text(message).foregroundStyle(.red).multilineTextAlignment(.center)
            }
            Button {
                Task { await model.unlock() }
            } label: {
                Label("Mit Face ID entsperren", systemImage: "faceid")
            }
            .buttonStyle(.borderedProminent)
            .disabled(model.busy)
            Button("Abmelden", role: .destructive) { model.signOut() }
        }
        .padding()
        .task { await model.unlock() }
    }
}
