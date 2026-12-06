import SwiftUI

/// Zeile der Tresor-Liste (App und Erweiterung).
struct ItemRow: View {
    let item: VaultItem

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: item.passkeys > 0 ? "person.badge.key.fill" : "key.fill")
                .foregroundStyle(.tint)
                .frame(width: 28)
            VStack(alignment: .leading, spacing: 2) {
                Text(item.title).font(.body)
                if !item.username.isEmpty {
                    Text(item.username).font(.subheadline).foregroundStyle(.secondary)
                }
            }
            Spacer()
            if item.hasTotp {
                Image(systemName: "clock.badge.checkmark").foregroundStyle(.secondary)
            }
        }
    }
}

extension Array where Element == VaultItem {
    func filtered(by query: String) -> [VaultItem] {
        let q = query.trimmingCharacters(in: .whitespaces)
        if q.isEmpty { return self }
        return filter {
            $0.name.localizedCaseInsensitiveContains(q)
                || $0.username.localizedCaseInsensitiveContains(q)
                || $0.uri.localizedCaseInsensitiveContains(q)
        }
    }
}
