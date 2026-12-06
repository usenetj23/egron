import SwiftUI
import AppKit
import UniformTypeIdentifiers
import EgronCore

struct DataSettings: View {
    @Environment(AppModel.self) private var model

    @State private var notice: SettingsNotice?
    @State private var confirmClearHistory = false
    @State private var pendingImport: Data?
    @State private var upgrade: ProFeature?

    var body: some View {
        Form {
            Section("History") {
                Picker("Keep connection history for", selection: model.setting(\.historyRetentionDays)) {
                    ForEach(retentionOptions, id: \.self) { Text(Self.retentionTitle($0)).tag($0) }
                }
                LabeledContent("Clear recorded connections and traffic") {
                    Button("Clear History…", role: .destructive) { confirmClearHistory = true }
                }
                LabeledContent("Data folder") {
                    Button("Reveal in Finder") { revealDataFolder() }
                }
            }
            ForwardingSection()
            ManagementSection()
            Section("Monitoring") {
                Toggle("Look up host names for addresses", isOn: model.setting(\.resolveHostNames))
                Toggle("Look up ports at SANS ISC", isOn: model.setting(\.lookUpPorts))
                Toggle("Update subscribed blocklists automatically", isOn: model.setting(\.autoUpdateBlocklists))
            }
            Section {
                LabeledContent("\(model.rules.count) \(model.rules.count == 1 ? "rule" : "rules") in \(model.groups.count) \(model.groups.count == 1 ? "group" : "groups")") {
                    HStack {
                        ProBadge()
                        Button("Export…") { if allowed(.rulesTransfer) { exportRules() } }
                        Button("Import…") { if allowed(.rulesTransfer) { chooseImportFile() } }
                    }
                }
                Toggle("Mark rules created from alerts as unapproved", isOn: model.setting(\.markAutoRulesUnapproved))
            } header: {
                Text("Rules")
            }
        }
        .formStyle(.grouped)
        .settingsNotice($notice)
        .sheet(item: $upgrade) { ProUpgradeSheet(feature: $0) }
        .confirmationDialog("Clear all history?", isPresented: $confirmClearHistory, titleVisibility: .visible) {
            Button("Clear History", role: .destructive) { model.clearHistory() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This deletes the recorded connections and traffic statistics, and resets the match counts of your rules. Rules, profiles and blocklists are kept. This can’t be undone.")
        }
        .confirmationDialog("Import rules", isPresented: Binding(get: { pendingImport != nil }, set: { if !$0 { pendingImport = nil } }), titleVisibility: .visible) {
            Button("Merge with My Rules") { runImport(.merge) }
            Button("Replace All Rules", role: .destructive) { runImport(.replace) }
            Button("Cancel", role: .cancel) { pendingImport = nil }
        } message: {
            Text("Merge adds the rules and groups that are not there yet and keeps everything else. Replace deletes your current rules and groups first. This can’t be undone.")
        }
    }

    private func allowed(_ feature: ProFeature) -> Bool {
        if model.isPro { return true }
        upgrade = feature
        return false
    }

    // MARK: - History

    private var retentionOptions: [Int] {
        let base = [7, 30, 90, 180, 365]
        let current = model.settings.historyRetentionDays
        return base.contains(current) ? base : (base + [current]).sorted()
    }

    private static func retentionTitle(_ days: Int) -> String {
        switch days {
        case 365: "1 year"
        case 180: "6 months"
        default: "\(days) \(days == 1 ? "day" : "days")"
        }
    }

    private func revealDataFolder() {
        let file = Store.defaultURL()
        let folder = file.deletingLastPathComponent()
        if FileManager.default.fileExists(atPath: file.path) {
            NSWorkspace.shared.activateFileViewerSelecting([file])
        } else if FileManager.default.fileExists(atPath: folder.path) {
            NSWorkspace.shared.open(folder)
        } else {
            notice = SettingsNotice(title: "Nothing to reveal yet", message: "Egron has not saved any data on this Mac yet.")
        }
    }

    // MARK: - Rules import / export

    private func exportRules() {
        let panel = NSSavePanel()
        panel.title = "Export Rules"
        panel.nameFieldStringValue = "Egron Rules.json"
        panel.allowedContentTypes = [.json]
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try model.exportRulesJSON().write(to: url, options: .atomic)
        } catch {
            notice = SettingsNotice(title: "Couldn’t export the rules", message: error.localizedDescription)
        }
    }

    private func chooseImportFile() {
        let panel = NSOpenPanel()
        panel.title = "Import Rules"
        panel.allowedContentTypes = [.json]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do { pendingImport = try Data(contentsOf: url) }
        catch { notice = SettingsNotice(title: "Couldn’t read the file", message: error.localizedDescription) }
    }

    private func runImport(_ mode: RulesImportMode) {
        guard let data = pendingImport else { return }
        pendingImport = nil
        do {
            let s = try model.importRules(from: data, mode: mode)
            var text = "Added \(s.addedRules) \(s.addedRules == 1 ? "rule" : "rules")"
            if s.addedGroups > 0 { text += " and \(s.addedGroups) \(s.addedGroups == 1 ? "group" : "groups")" }
            text += "."
            if s.skippedRules > 0 { text += " Skipped \(s.skippedRules) that you already have." }
            if let note = s.evaluationNote { text += " " + note }
            notice = SettingsNotice(title: "Import finished", message: text)
        } catch {
            notice = SettingsNotice(title: "Couldn’t import the rules", message: "Nothing was changed. \(error.localizedDescription)")
        }
    }
}

/// Where findings are sent, and the state of the audit log.
private struct ForwardingSection: View {
    @Environment(AppModel.self) private var model
    @State private var serverDraft: String?
    @State private var check: AuditLog.Check?
    @FocusState private var isEditing: Bool

    var body: some View {
        Section("Forwarding and Audit") {
            TextField("Syslog server", text: Binding(get: { serverDraft ?? model.settings.syslogTarget }, set: { serverDraft = $0 }),
                      prompt: Text("host:514"))
                .focused($isEditing)
                .onSubmit(commit)
                .onChange(of: isEditing) { if !isEditing { commit() } }
                .onDisappear(perform: commit)
            Picker("Syslog format", selection: model.setting(\.syslogFormat)) {
                ForEach(SyslogFormat.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            LabeledContent("Audit log") {
                HStack(spacing: Theme.Spacing.s) {
                    switch check {
                    case .intact(let entries): Text("\(entries) entries, chain intact").foregroundStyle(Theme.allowed)
                    case .broken(let entry): Text("Changed at entry \(entry)").foregroundStyle(Theme.attention)
                    case nil: Text("Not verified").foregroundStyle(.secondary)
                    }
                    Button("Verify") { check = model.auditLog?.verify() }.disabled(model.auditLog == nil)
                }
            }
        }
    }

    private func commit() {
        guard let draft = serverDraft else { return }
        serverDraft = nil
        model.updateSettings(by: .user) { $0.syslogTarget = draft.trimmingCharacters(in: .whitespaces) }
    }
}

/// `egronctl` access and configuration profile files.
private struct ManagementSection: View {
    @Environment(AppModel.self) private var model
    @State private var report: String?

    var body: some View {
        Section("Command Line and Profiles") {
            Toggle("Allow egronctl to read and block", isOn: model.setting(\.commandLineEnabled))
            LabeledContent("Configuration profile") {
                HStack(spacing: Theme.Spacing.s) {
                    Button("Export…", action: exportProfile)
                    Button("Install from File…", action: installProfile)
                }
            }
        }
        .alert("Configuration Profile", isPresented: Binding(get: { report != nil }, set: { if !$0 { report = nil } })) {
            Button("OK") { report = nil }
        } message: {
            Text(report ?? "")
        }
    }

    private func exportProfile() {
        let panel = NSSavePanel()
        panel.title = "Export Configuration Profile"
        panel.nameFieldStringValue = "Egron Policy.mobileconfig"
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try model.managementPolicy.profile().write(to: url, options: .atomic)
        } catch {
            report = error.localizedDescription
        }
    }

    private func installProfile() {
        let panel = NSOpenPanel()
        panel.title = "Install a Configuration Profile"
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let read = try ManagementPolicy.read(Data(contentsOf: url))
            Task {
                let done = await model.applyPolicy(read.policy)
                let skipped = read.ignored.isEmpty ? [] : ["Ignored: " + read.ignored.joined(separator: ", ")]
                let lines = done + skipped
                report = lines.isEmpty ? "Nothing to change" : lines.joined(separator: "\n")
            }
        } catch {
            report = "This file is not an Egron configuration profile."
        }
    }
}
