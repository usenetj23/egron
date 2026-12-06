import SwiftUI
import AppKit
import EgronCore

/// Opt-in reputation checks and model explanations.
struct IntelligenceSettings: View {
    @Environment(AppModel.self) private var model

    @State private var keyDraft = ""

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
            Toggle("Explain connections with AI", isOn: model.setting(\.aiExplanationsEnabled))
            if model.settings.aiExplanationsEnabled {
                aiFields
            }
        } header: {
            Text("AI Explanations")
        }
    }

    @ViewBuilder private var aiFields: some View {
        let provider = model.settings.aiProvider
        Picker("Provider", selection: model.setting(\.aiProvider)) {
            ForEach(AIProvider.allCases, id: \.self) { Text($0.title).tag($0) }
        }
        if provider == .custom {
            TextField("Model server address", text: model.setting(\.aiEndpointURL), prompt: Text("http://127.0.0.1:8000/v1"))
        }
        if provider == .apple {
            LabeledContent("Status", value: AppleOnDeviceModel.unavailableReason ?? "Ready")
        }
        if provider.needsKey {
            LabeledContent("API key") {
                HStack {
                    SecureField("API key", text: $keyDraft, prompt: Text(model.aiKeyed.contains(provider) ? "Saved in Keychain" : "Paste a key"))
                        .labelsHidden()
                        .onSubmit(saveKey)
                    Button("Save", action: saveKey).disabled(keyDraft.isEmpty)
                        .help("Keep the key in the Keychain")
                    if model.aiKeyed.contains(provider) {
                        Button("Remove") { model.setAIKey("", for: provider) }
                            .help("Delete the key from the Keychain")
                    }
                }
            }
        }
        if model.aiLeavesMac {
            Label("What you ask about is sent to \(provider == .custom ? "an address off this Mac" : provider.title)",
                  systemImage: "exclamationmark.triangle")
                .foregroundStyle(Theme.attention)
        }
        if provider != .apple {
            LabeledContent("Model") {
                HStack {
                    TextField("Model", text: Binding(get: { model.aiModelName }, set: { model.setAIModelName($0) }),
                              prompt: Text(provider == .custom ? "leave empty for the server default" : "model name"))
                        .labelsHidden()
                    if let names = model.aiModelChoices[provider], !names.isEmpty {
                        Menu("Choose") {
                            ForEach(names, id: \.self) { name in Button(name) { model.setAIModelName(name) } }
                        }
                        .fixedSize()
                    }
                    Button("List Models") { Task { await model.loadAIModels() } }
                        .disabled(provider.needsKey && !model.aiKeyed.contains(provider))
                        .help("Ask the provider which models it offers")
                }
            }
            if let problem = model.aiModelProblem { Text(problem).foregroundStyle(.red) }
        }
    }

    private func saveKey() {
        model.setAIKey(keyDraft, for: model.settings.aiProvider)
        keyDraft = ""
    }
}
