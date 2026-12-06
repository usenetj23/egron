import SwiftUI
import AppKit
import EgronCore
import UniformTypeIdentifiers

/// User-defined alert rules (Wiretap's customrules): field/operator/value conditions over the
/// recorded flows, plus bounded Sigma imports. First rule that matches a connection wins, and
/// hit counters persist with the rules.
struct CustomRulesCard: View {
    @Environment(AppModel.self) private var model
    @State private var editing: CustomAlertRule?
    @State private var isNew = false
    @State private var report: ImportReport?

    struct ImportReport: Identifiable {
        let id = UUID()
        let summary: String
        let details: [String]
    }

    var body: some View {
        SectionCard("Custom rules", accessory: { menu }) {
            if model.customRules.rules.isEmpty {
                Text("No custom rules yet. A rule watches the recorded flows for your own conditions (a process, host, port, size) and raises an alert when traffic fits them. Sigma files import their supported subset.")
                    .font(.callout).foregroundStyle(.secondary)
                    .padding(.vertical, Theme.Spacing.s)
            } else {
                VStack(spacing: 0) {
                    ForEach(model.customRules.rules) { rule in
                        row(rule)
                        if rule.id != model.customRules.rules.last?.id { Divider() }
                    }
                }
            }
            if !model.customRules.rejected.isEmpty {
                Label("\(model.customRules.rejected.count) saved rules could not be read: \(model.customRules.rejected.prefix(3).joined(separator: "; "))",
                      systemImage: "exclamationmark.triangle")
                    .font(.caption).foregroundStyle(Theme.attention)
                    .padding(.top, Theme.Spacing.s)
            }
            HStack {
                Button("New rule…", systemImage: "plus") {
                    isNew = true
                    editing = CustomAlertRule(title: "", clauses: [CustomRuleClause(field: .domainOrSNI, op: .contains, values: [""])])
                }
                .controlSize(.small)
                Spacer()
            }
            .padding(.top, Theme.Spacing.s)
        }
        .sheet(item: $editing) { rule in
            CustomRuleEditorSheet(rule: rule, isNew: isNew)
        }
        .alert(item: $report) { report in
            Alert(title: Text("Import: \(report.summary)"),
                  message: report.details.isEmpty ? nil : Text(report.details.prefix(10).joined(separator: "\n")),
                  dismissButton: .default(Text("OK")))
        }
    }

    private func row(_ rule: CustomAlertRule) -> some View {
        HStack(spacing: Theme.Spacing.s) {
            Toggle("", isOn: Binding<Bool>(get: { rule.isEnabled }, set: { (on: Bool) in model.setCustomRuleEnabled(id: rule.id, on) }))
                .labelsHidden().toggleStyle(.switch).controlSize(.mini)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: Theme.Spacing.xs) {
                    Text(rule.title).font(.callout.weight(.medium))
                    if rule.sigmaID != nil { TagLabel("Sigma", tone: .info) }
                }
                Text(rule.phrase).font(.caption).foregroundStyle(.secondary).lineLimit(2)
            }
            Spacer()
            if let hits = rule.hitCount > 0 ? "×\(rule.hitCount)" : nil {
                Text(hits).font(.caption).foregroundStyle(.secondary).tabularNumbers()
            }
            if let last = rule.lastHitAt {
                Text(Formatting.relativeTime(from: last)).font(.caption).foregroundStyle(.secondary).tabularNumbers()
            }
            Button {
                editing = rule; isNew = false
            } label: { Image(systemName: "pencil") }
                .buttonStyle(.plain).foregroundStyle(.secondary)
                .help("Edit this rule")
            Button {
                model.removeCustomRule(id: rule.id)
            } label: { Image(systemName: "trash") }
                .buttonStyle(.plain).foregroundStyle(.secondary)
                .help("Delete this rule")
        }
        .padding(.vertical, Theme.Spacing.xs)
    }

    private var menu: some View {
        Menu {
            Button("Import JSON…") { importRules(kind: .json) }
            Button("Import Sigma…") { importRules(kind: .sigma) }
            Button("Export JSON…") { exportRules() }
                .disabled(model.customRules.rules.isEmpty)
        } label: {
            Image(systemName: "square.and.arrow.down")
        }
        .menuStyle(.borderlessButton)
        .fixedSize()
        .help("Import or export custom rules (JSON), or a Sigma file")
    }

    private enum ImportKind { case json, sigma }

    private func importRules(kind: ImportKind) {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        if kind == .json {
            panel.allowedContentTypes = [.json, .plainText]
            panel.message = "Choose an Egron custom-rules JSON export (or a bare array of rules)."
        } else {
            let yaml = UTType(filenameExtension: "yml") ?? .plainText
            panel.allowedContentTypes = [yaml, UTType(filenameExtension: "yaml") ?? .plainText, .plainText, .text]
            panel.message = "Choose a Sigma rule file. Egron imports the supported subset and lists what it left out."
        }
        guard panel.runModal() == .OK, let url = panel.url,
              let text = try? String(contentsOf: url, encoding: .utf8) else { return }
        if kind == .json {
            let (added, dropped) = model.importCustomRulesJSON(text)
            report = ImportReport(summary: "Imported \(added) rule\(added == 1 ? "" : "s")", details: dropped)
        } else {
            let (added, warnings) = model.importSigmaFile(text)
            report = ImportReport(summary: "Imported \(added) Sigma rule\(added == 1 ? "" : "s")", details: warnings)
        }
    }

    private func exportRules() {
        guard let text = try? model.exportCustomRulesJSON() else { return }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.json]
        panel.nameFieldStringValue = "Egron alert rules.json"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        try? text.write(to: url, atomically: true, encoding: .utf8)
    }
}

/// Editor sheet for one custom rule: title, severity, match mode and its conditions.
private struct CustomRuleEditorSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    private struct ClauseDraft: Identifiable {
        let id = UUID()
        var field: CustomRuleField
        var op: CustomRuleOperator
        var valuesText: String
        var upperText: String
    }

    @State private var title: String
    @State private var notes: String
    @State private var severity: AlertSeverity
    @State private var matchMode: CustomAlertRule.MatchMode
    @State private var drafts: [ClauseDraft]
    @State private var problem: String?
    private let existingID: UUID
    private let existingSigmaID: String?
    private let isNew: Bool

    init(rule: CustomAlertRule, isNew: Bool) {
        existingID = rule.id; existingSigmaID = rule.sigmaID; self.isNew = isNew
        _title = State(initialValue: rule.title)
        _notes = State(initialValue: rule.notes)
        _severity = State(initialValue: rule.severity)
        _matchMode = State(initialValue: rule.matchMode)
        _drafts = State(initialValue: rule.clauses.map {
            ClauseDraft(field: $0.field, op: $0.op, valuesText: $0.values.joined(separator: ", "),
                        upperText: $0.upperValues.joined(separator: ", "))
        })
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            Text(isNew ? "New alert rule" : "Edit alert rule").font(.title3.weight(.semibold))
            Grid(alignment: .leading, horizontalSpacing: Theme.Spacing.m, verticalSpacing: Theme.Spacing.s) {
                GridRow {
                    Text("Title").foregroundStyle(.secondary)
                    TextField("Short name you will recognise in the feed", text: $title).textFieldStyle(.roundedBorder)
                }
                GridRow {
                    Text("Severity").foregroundStyle(.secondary)
                    Picker("Severity", selection: $severity) {
                        ForEach(AlertSeverity.allCases, id: \.self) { Text($0.title).tag($0) }
                    }.labelsHidden().fixedSize()
                    Text("Match").foregroundStyle(.secondary)
                    Picker("Match", selection: $matchMode) {
                        ForEach(CustomAlertRule.MatchMode.allCases, id: \.self) { Text($0.title).tag($0) }
                    }.labelsHidden().fixedSize()
                }
                GridRow {
                    Text("Notes").foregroundStyle(.secondary)
                    TextField("Why this rule exists (optional)", text: $notes).textFieldStyle(.roundedBorder)
                }
            }
            Divider()
            Text("Conditions").font(.callout.weight(.medium))
            ForEach($drafts) { $draft in clauseRow($draft) }
            Button {
                drafts.append(ClauseDraft(field: .domainOrSNI, op: .contains, valuesText: "", upperText: ""))
            } label: { Label("Add condition", systemImage: "plus") }
                .controlSize(.small)
            if let problem {
                Text(problem).font(.caption).foregroundStyle(Theme.denied)
            }
            HStack {
                Button("Save") { save() }.keyboardShortcut(.defaultAction)
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Spacer()
            }
        }
        .padding(Theme.Spacing.l)
        .frame(minWidth: 560, minHeight: 320)
    }

    @ViewBuilder private func clauseRow(_ draft: Binding<ClauseDraft>) -> some View {
        HStack(spacing: Theme.Spacing.s) {
            Picker("Field", selection: draft.field) {
                ForEach(CustomRuleField.allCases) { Text($0.title).tag($0) }
            }.labelsHidden().fixedSize()
            let supported = CustomRuleOperator.supported(for: draft.wrappedValue.field)
            Picker("Operator", selection: Binding(
                get: { supported.contains(draft.wrappedValue.op) ? draft.wrappedValue.op : supported.first! },
                set: { draft.wrappedValue.op = $0 })) {
                ForEach(supported, id: \.self) { Text($0.title).tag($0) }
            }.labelsHidden().fixedSize()
            TextField("value(s), comma separated", text: draft.valuesText).textFieldStyle(.roundedBorder)
            if draft.wrappedValue.op.takesUpperBound {
                TextField("and", text: draft.upperText).textFieldStyle(.roundedBorder).frame(width: 110)
            }
            Button {
                drafts.removeAll { $0.id == draft.wrappedValue.id }
            } label: { Image(systemName: "minus.circle") }
                .buttonStyle(.plain).foregroundStyle(.secondary)
        }
        .onChange(of: draft.wrappedValue.field) { _, newField in
            if !CustomRuleOperator.supported(for: newField).contains(draft.wrappedValue.op) {
                draft.wrappedValue.op = CustomRuleOperator.supported(for: newField).first!
            }
        }
    }

    private func save() {
        let clauses = drafts.map {
            CustomRuleClause(field: $0.field, op: $0.op,
                             values: $0.valuesText.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) },
                             upperValues: $0.upperText.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) })
        }
        let rule = CustomAlertRule(id: existingID, title: title, notes: notes, severity: severity,
                                   matchMode: matchMode, clauses: clauses, sigmaID: existingSigmaID)
        do {
            // An edit keeps the rule where it is, with its enabled state and hit counters.
            if isNew { try model.addCustomRule(rule) } else { try model.updateCustomRule(rule) }
            dismiss()
        } catch let error as CustomRuleProblem {
            problem = error.reason
        } catch {
            problem = "\(error)"
        }
    }
}
