import SwiftUI

struct VaultListView: View {
    @EnvironmentObject var model: AppModel
    @State private var query = ""
    @State private var showSettings = false

    var body: some View {
        NavigationStack {
            List(model.items.filtered(by: query)) { item in
                NavigationLink(value: item) { ItemRow(item: item) }
            }
            .overlay {
                if model.items.isEmpty {
                    Text("Keine Einträge").foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Tresor")
            .navigationDestination(for: VaultItem.self) { ItemDetailView(item: $0) }
            .searchable(text: $query, prompt: "Suchen")
            .refreshable { await model.sync() }
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button { model.lock() } label: { Image(systemName: "lock") }
                        .accessibilityLabel("Sperren")
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button { showSettings = true } label: { Image(systemName: "gearshape") }
                        .accessibilityLabel("Einstellungen")
                }
            }
            .safeAreaInset(edge: .bottom) {
                if let message = model.message {
                    Text(message)
                        .font(.footnote)
                        .foregroundStyle(.red)
                        .padding(8)
                        .frame(maxWidth: .infinity)
                        .background(.bar)
                }
            }
        }
        .sheet(isPresented: $showSettings) {
            SettingsView()
        }
    }
}
