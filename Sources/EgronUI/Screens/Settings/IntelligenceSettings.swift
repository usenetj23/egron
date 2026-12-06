import SwiftUI
import AppKit
import EgronCore

/// Opt-in reputation checks and model explanations.
struct IntelligenceSettings: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Form {
            threatIntelSection
            aiSection
            analyzerSection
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

    /// The program the Capture button of a finding hands its flows to.
    private var analyzerSection: some View {
        Section("Analyzer") {
            LabeledContent("Program for captures") {
                HStack(spacing: Theme.Spacing.s) {
                    Text(model.settings.detonationAnalyzerPath.isEmpty ? "None" : model.settings.detonationAnalyzerPath)
                        .lineLimit(1).truncationMode(.middle).foregroundStyle(.secondary)
                    Button("Choose…", action: chooseAnalyzer)
                    if !model.settings.detonationAnalyzerPath.isEmpty {
                        Button("Remove") { model.updateSettings(by: .user) { $0.detonationAnalyzerPath = "" } }
                    }
                }
            }
        }
    }

    private func chooseAnalyzer() {
        let panel = NSOpenPanel()
        panel.title = "Choose an Analyzer"
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        model.updateSettings(by: .user) { $0.detonationAnalyzerPath = url.path }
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
