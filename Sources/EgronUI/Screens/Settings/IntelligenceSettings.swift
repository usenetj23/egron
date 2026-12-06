import SwiftUI
import EgronCore

/// Opt-in reputation checks and model explanations.
struct IntelligenceSettings: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Form {
            threatIntelSection
            aiSection
        }
        .formStyle(.grouped)
    }

    private var threatIntelSection: some View {
        Section {
            Picker("Reputation provider", selection: model.setting(\.threatIntelProvider)) {
                ForEach(ThreatIntelProvider.allCases) { provider in Text(provider.title).tag(provider) }
            }
            if model.settings.threatIntelProvider.needsBaseURL {
                TextField("Platform address", text: model.setting(\.threatIntelBaseURL), prompt: Text("http://opencti.local:8080"))
            }
            if model.settings.threatIntelProvider.needsAPIKey {
                SecureField(model.settings.threatIntelProvider == .opencti ? "API token" : "API key", text: model.setting(\.threatIntelAPIKey))
            }
        } header: {
            Text("Threat Intelligence")
        }
    }

    private var aiSection: some View {
        Section {
            Toggle("Explain connections with a local model", isOn: model.setting(\.aiExplanationsEnabled))
            if model.settings.aiExplanationsEnabled {
                TextField("Model server address", text: model.setting(\.aiEndpointURL), prompt: Text("http://127.0.0.1:8000/v1"))
                if model.aiConfigured && !model.aiIsLoopback {
                    Label("This address is not on this Mac: connection details will leave it", systemImage: "exclamationmark.triangle")
                        .foregroundStyle(Theme.attention)
                }
                TextField("Model name", text: model.setting(\.aiModel), prompt: Text("leave empty for the server default"))
            }
        } header: {
            Text("AI Explanations")
        }
    }
}
