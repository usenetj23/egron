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

    @ViewBuilder private var threatIntelSection: some View {
        mainProviderSection
        if model.settings.threatIntelProvider != .none {
            ForEach(Array(model.settings.threatIntelBackups.enumerated()), id: \.element.id) { index, account in
                backupSection(index: index, account: account)
            }
            Section("Shodan") {
                SecureField("API key", text: model.setting(\.shodanAPIKey), prompt: Text("Optional, for looking up an address by hand"))
            }
            Section("Censys") {
                SecureField("Access token", text: model.setting(\.censysToken), prompt: Text("Optional, for looking up an address by hand"))
                TextField("Organization ID", text: model.setting(\.censysOrganizationID), prompt: Text("Optional"))
            }
            Section {
                Menu("Add Backup Provider", systemImage: "plus") {
                    ForEach(unusedProviders, id: \.self) { provider in
                        Button(provider.title) { addBackup(provider) }
                    }
                }
                .disabled(unusedProviders.isEmpty)
            }
        }
    }

    private var mainProviderSection: some View {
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
            if model.settings.threatIntelProvider == .abuseipdb {
                Picker("Account plan", selection: model.setting(\.abuseIPDBDailyLimit)) {
                    ForEach(AppSettings.abuseIPDBPlans, id: \.limit) { plan in
                        Text("\(plan.name) (\(plan.limit.formatted()) per day)").tag(plan.limit)
                    }
                }
                LabeledContent("Checks used today") {
                    Text("\(model.abuseIPDBChecksToday.formatted()) of \(model.settings.abuseIPDBDailyLimit.formatted())")
                }
            }
            if model.settings.threatIntelProvider != .none, !model.settings.threatIntelBackups.isEmpty {
                LabeledContent("In use now", value: model.activeThreatAccount()?.provider.title ?? "None can take a check")
            }
        } header: {
            Text("Threat Intelligence")
        }
    }

    /// Providers not yet used, as the main one or a backup.
    private var unusedProviders: [ThreatIntelProvider] {
        let used = Set([model.settings.threatIntelProvider] + model.settings.threatIntelBackups.map(\.provider))
        return ThreatIntelProvider.allCases.filter { $0 != .none && !used.contains($0) }
    }

    private func addBackup(_ provider: ThreatIntelProvider) {
        model.updateSettings(by: .user) {
            $0.threatIntelBackups.append(ThreatIntelAccount(provider: provider, dailyLimit: provider == .abuseipdb ? AppSettings.abuseIPDBPlans[0].limit : nil))
        }
    }

    private func change(_ id: UUID, _ transform: @escaping (inout ThreatIntelAccount) -> Void) {
        model.updateSettings(by: .user) { settings in
            guard let i = settings.threatIntelBackups.firstIndex(where: { $0.id == id }) else { return }
            transform(&settings.threatIntelBackups[i])
        }
    }

    /// A provider tried after the ones above it when they cannot take a check.
    private func backupSection(index: Int, account: ThreatIntelAccount) -> some View {
        let id = account.id
        return Section {
            if account.provider.needsBaseURL {
                TextField("Platform address", text: Binding(get: { account.baseURL }, set: { v in change(id) { $0.baseURL = v } }),
                          prompt: Text("http://opencti.local:8080"))
            }
            SecureField(account.provider == .opencti ? "API token" : "API key",
                        text: Binding(get: { account.apiKey }, set: { v in change(id) { $0.apiKey = v } }))
            if account.provider == .abuseipdb {
                Picker("Account plan", selection: Binding(get: { account.dailyLimit ?? AppSettings.abuseIPDBPlans[0].limit },
                                                          set: { v in change(id) { $0.dailyLimit = v } })) {
                    ForEach(AppSettings.abuseIPDBPlans, id: \.limit) { plan in
                        Text("\(plan.name) (\(plan.limit.formatted()) per day)").tag(plan.limit)
                    }
                }
            }
            if account.isConfigured {
                LabeledContent("Checks used today") {
                    let used = model.threatChecksToday(account).formatted()
                    Text(account.dailyLimit.map { "\(used) of \($0.formatted())" } ?? used)
                }
            }
            Button("Remove", role: .destructive) {
                model.updateSettings(by: .user) { $0.threatIntelBackups.removeAll { $0.id == id } }
            }
        } header: {
            Text("Backup \(index + 1): \(account.provider.title)")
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
