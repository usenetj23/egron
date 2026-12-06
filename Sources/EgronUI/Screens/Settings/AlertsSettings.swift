import SwiftUI
import EgronCore

struct AlertsSettings: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Form {
            Section {
                Toggle("Show an alert for new connections", isOn: model.setting(\.showAlerts))
                Toggle("Play a sound when an alert appears", isOn: model.setting(\.playAlertSound)).disabled(!model.settings.showAlerts)
            }
            Section("Quick Decisions") {
                Picker("Allow and Deny apply to", selection: model.setting(\.defaultAlertScope)) {
                    ForEach(AlertDecision.ServerScope.allCases, id: \.self) { Text(Self.title($0)).tag($0) }
                }
                Picker("Allow and Deny are remembered", selection: rememberBinding) {
                    ForEach(AlertDecision.Remember.allCases.filter { $0 != .once }, id: \.self) { Text($0.title).tag($0) }
                }
            }
            notificationSection
            webhookSection
            AlertFeedbackSection()
        }
        .formStyle(.grouped)
    }

    private var notificationSection: some View {
        Section {
            Toggle("Notify through Notification Center", isOn: model.setting(\.notificationsEnabled))
            Toggle("Waiting connection prompts", isOn: model.setting(\.notifyOnPrompts))
                .disabled(!model.settings.notificationsEnabled)
            Toggle("Critical security findings", isOn: model.setting(\.notifyOnThreats))
                .disabled(!model.settings.notificationsEnabled)
            Toggle("New devices on the local network", isOn: model.setting(\.notifyOnDevices))
                .disabled(!model.settings.notificationsEnabled)
        } header: {
            Text("Notifications")
        }
    }

    /// Outbound alert forwarding: Discord, Slack or Telegram.
    private var webhookSection: some View {
        Section {
            TextField("Webhook URL", text: model.setting(\.webhookURL), prompt: Text("https://discord.com/api/webhooks/…"))
            if model.settings.webhookURL.contains("api.telegram.org") {
                TextField("Telegram chat id", text: model.setting(\.webhookTelegramChatID), prompt: Text("-1001234567890"))
            }
        } header: {
            Text("Alert Webhook")
        }
    }

    private static func title(_ scope: AlertDecision.ServerScope) -> String {
        switch scope { case .host: "This server"; case .domain: "The whole domain"; case .any: "Any server" }
    }

    /// Alerts never remember “Once” through the quick buttons, so it is not offered; a stored `.once` reads as Forever.
    private var rememberBinding: Binding<AlertDecision.Remember> {
        Binding(get: { model.settings.defaultAlertRemember == .once ? .forever : model.settings.defaultAlertRemember },
                set: { value in model.updateSettings(by: .user) { $0.defaultAlertRemember = value } })
    }
}
