import SwiftUI
import LocalAuthentication
import EgronCore

/// The ⌘, Settings window: one tab per area, each a grouped `Form`.
struct SettingsScreen: View {
    @Environment(AppModel.self) private var model
    @AppStorage("settings.tab") private var tab: SettingsTab = .general
    @State private var notice: SettingsNotice?

    private var locked: Bool { model.isSettingsLocked }

    var body: some View {
        TabView(selection: $tab) {
            Tab(SettingsTab.general.title, systemImage: SettingsTab.general.symbolName, value: .general) { GeneralSettings() }
            Tab(SettingsTab.protection.title, systemImage: SettingsTab.protection.symbolName, value: .protection) { ProtectionSettings() }
            Tab(SettingsTab.alerts.title, systemImage: SettingsTab.alerts.symbolName, value: .alerts) { AlertsSettings() }
            Tab(SettingsTab.intelligence.title, systemImage: SettingsTab.intelligence.symbolName, value: .intelligence) { IntelligenceSettings() }
            Tab(SettingsTab.locations.title, systemImage: SettingsTab.locations.symbolName, value: .locations) { LocationsSettings() }
            Tab(SettingsTab.data.title, systemImage: SettingsTab.data.symbolName, value: .data) { DataSettings() }
            Tab(SettingsTab.diagnostics.title, systemImage: SettingsTab.diagnostics.symbolName, value: .diagnostics) { DiagnosticsSettings() }
            if model.licensingEnabled {
                Tab(SettingsTab.pro.title, systemImage: SettingsTab.pro.symbolName, value: .pro) { ProSettings() }
            }
        }
        // Hit testing alone leaves keyboard focus working (Tab and Space still toggle); disabling does not.
        .allowsHitTesting(!locked)
        .disabled(locked)
        .overlay { lockOverlay }
        .onAppear {
            if tab == .pro && !model.licensingEnabled { tab = .general }
            model.lockSettings()
        }
        .onDisappear { model.lockSettings() }
        .settingsNotice($notice)
    }

    // MARK: - Settings lock ("Click the lock to make changes")

    private var lockOverlay: some View {
        ZStack {
            if locked {
                Rectangle().fill(.ultraThinMaterial)
                VStack(spacing: Theme.Spacing.m) {
                    Image(systemName: "lock.fill").font(.system(size: 34))
                    Text("Settings are locked").font(.title3.weight(.semibold))
                    Text("Verify with Touch ID or your password to make changes.")
                        .font(.callout).foregroundStyle(.secondary)
                    Button("Unlock…") { unlock() }
                        .buttonStyle(.borderedProminent)
                }
                .padding(Theme.Spacing.xl)
            }
        }
        .animation(.easeInOut(duration: 0.15), value: locked)
    }

    private func unlock() {
        SettingsUnlock.request(model) { notice = $0 }
    }
}

enum SettingsTab: String, CaseIterable, Hashable {
    case general, protection, alerts, intelligence, locations, data, diagnostics, pro

    var title: String {
        switch self {
        case .general: "General"
        case .protection: "Protection"
        case .alerts: "Alerts"
        case .intelligence: "Intelligence"
        case .locations: "Locations"
        case .data: "Privacy & Data"
        case .diagnostics: "Diagnostics"
        case .pro: "Egron Pro"
        }
    }

    var symbolName: String {
        switch self {
        case .general: "gearshape"
        case .protection: "shield.lefthalf.filled"
        case .alerts: "bell.badge"
        case .intelligence: "brain"
        case .locations: "globe.americas"
        case .data: "hand.raised"
        case .diagnostics: "stethoscope"
        case .pro: "checkmark.seal"
        }
    }
}

/// Asks for Touch ID or the password and lifts the settings lock; failures are reported to the caller.
enum SettingsUnlock {
    @MainActor static func request(_ model: AppModel, report: @escaping @MainActor (SettingsNotice) -> Void) {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            report(SettingsNotice(title: "Authentication unavailable",
                                  message: error?.localizedDescription ?? "This Mac cannot verify your identity right now."))
            return
        }
        Task {
            do {
                try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "Unlock Egron settings")
                model.unlockSettings()
            } catch {
                report(SettingsNotice(title: "Unlock failed", message: error.localizedDescription))
            }
        }
    }
}

struct SettingsNotice: Identifiable, Hashable {
    var id = UUID()
    var title: String
    var message: String
}

extension AppModel {
    /// A binding to one stored setting; writes go through `updateSettings`.
    func setting<V>(_ keyPath: WritableKeyPath<AppSettings, V>) -> Binding<V> {
        Binding(get: { self.settings[keyPath: keyPath] }, set: { v in self.updateSettings(by: .user) { $0[keyPath: keyPath] = v } })
    }
}

extension View {
    /// The `OK` alert every Settings tab uses to report a failed action.
    func settingsNotice(_ notice: Binding<SettingsNotice?>) -> some View {
        alert(notice.wrappedValue?.title ?? "", isPresented: Binding(get: { notice.wrappedValue != nil }, set: { if !$0 { notice.wrappedValue = nil } }),
              presenting: notice.wrappedValue) { _ in
            Button("OK", role: .cancel) {}
        } message: { Text($0.message) }
    }
}

#Preview("Settings") { SettingsScreen().environment(AppModel.preview).frame(width: 640, height: 560) }
