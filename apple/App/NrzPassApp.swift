import SwiftUI

@main
struct NrzPassApp: App {
    @StateObject private var model = AppModel()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(model)
                .onChange(of: scenePhase) { _, newPhase in
                    // Im Hintergrund sperren: Schlüssel und Einträge aus dem Speicher
                    if newPhase == .background { model.lock() }
                }
        }
    }
}
