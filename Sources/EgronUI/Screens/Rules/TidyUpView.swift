import SwiftUI
import EgronCore

/// The Tidy Up window: findings on the left, everything known about the chosen rule on the right. Every change is an
/// explicit button, and deleting asks for confirmation.
public struct TidyUpView: View {
    @Environment(AppModel.self) private var model
    @State private var selection: Set<UUID> = []
    @State private var pendingDelete: [UUID] = []

    public init() {}

    /// Initial selection, for rendering the detail without a click.
    init(selecting ids: Set<UUID>) { _selection = State(initialValue: ids) }

    private static let kinds: [RuleSuggestionKind] = [.programChanged, .redundant, .appMissing, .unused]

    private var findings: [RuleSuggestion] { model.ruleSuggestions }

    public var body: some View {
        let all = findings
        NavigationSplitView {
            list(all).navigationSplitViewColumnWidth(min: 300, ideal: 360, max: 520)
        } detail: {
            detail(all)
        }
        .navigationTitle("Tidy Up")
        .navigationSubtitle(all.count == 1 ? "1 rule to review" : "\(all.count) rules to review")
        .toolbar {
            ToolbarItemGroup {
                Button("Turn Off", systemImage: "pause.circle") { turnOff(selection) }
                    .disabled(!selection.contains { model.rule(id: $0)?.isEnabled == true })
                    .help("Disable the selected rules without deleting them")
                Button("Delete…", systemImage: "trash") { pendingDelete = Array(selection) }
                    .disabled(selection.isEmpty)
                    .help("Delete the selected rules")
            }
        }
        .onAppear { if selection.isEmpty, let first = all.first { selection = [first.ruleID] } }
        .onChange(of: all.map(\.ruleID)) { _, ids in
            selection = selection.intersection(ids)
            if selection.isEmpty, let first = ids.first { selection = [first] }
        }
        .confirmationDialog(pendingDelete.count == 1 ? "Delete this rule?" : "Delete \(pendingDelete.count) rules?",
                            isPresented: Binding(get: { !pendingDelete.isEmpty }, set: { if !$0 { pendingDelete = [] } }),
                            titleVisibility: .visible) {
            Button(pendingDelete.count == 1 ? "Delete Rule" : "Delete Rules", role: .destructive) {
                for id in pendingDelete { model.deleteRule(id) }
                pendingDelete = []
            }
            Button("Cancel", role: .cancel) {}
        } message: { Text("This can’t be undone.") }
    }

    private func turnOff(_ ids: Set<UUID>) {
        for id in ids where model.rule(id: id)?.isEnabled == true { model.setRuleEnabled(id, false) }
    }

    // MARK: - List

    @ViewBuilder private func list(_ all: [RuleSuggestion]) -> some View {
        List(selection: $selection) {
            ForEach(Self.kinds, id: \.self) { kind in
                let items = all.filter { $0.kind == kind }
                if !items.isEmpty {
                    Section("\(sectionTitle(kind)) (\(items.count))") {
                        ForEach(items, id: \.ruleID) { item in
                            if let rule = model.rule(id: item.ruleID) { row(rule).tag(item.ruleID) }
                        }
                    }
                }
            }
        }
    }

    private func row(_ rule: Rule) -> some View {
        Label {
            VStack(alignment: .leading, spacing: 2) {
                Text(model.ruleTitle(rule)).lineLimit(2)
                Text("\(rule.condition.port == .any ? "Any port" : "Port \(rule.condition.port.title)"), \(rule.condition.direction.title), \(groupName(rule))\(rule.isEnabled ? "" : ", off")")
                    .font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
        } icon: {
            RuleActionIcon(action: rule.action)
        }
    }

    private func sectionTitle(_ kind: RuleSuggestionKind) -> String {
        switch kind {
        case .redundant: "Redundant"
        case .appMissing: "App no longer installed"
        case .unused: "Unused for 90 days"
        case .programChanged: "Program changed"
        }
    }

    private func groupName(_ rule: Rule) -> String { model.groups.first { $0.id == rule.groupID }?.name ?? "No group" }

    // MARK: - Detail

    @ViewBuilder private func detail(_ all: [RuleSuggestion]) -> some View {
        if all.isEmpty {
            ContentUnavailableView("Nothing to Tidy", systemImage: "checkmark.seal",
                                   description: Text("No redundant, unused or orphaned rules were found."))
        } else if selection.count == 1, let id = selection.first, let finding = all.first(where: { $0.ruleID == id }),
                  let rule = model.rule(id: id) {
            findingForm(rule, finding: finding)
        } else {
            ContentUnavailableView("\(selection.count) Rules Selected", systemImage: "checklist")
        }
    }

    private func findingForm(_ rule: Rule, finding: RuleSuggestion) -> some View {
        let cover = model.rule(id: finding.coveredBy)
        return Form {
            Section("Finding") {
                Text(reason(rule, finding: finding, cover: cover)).fixedSize(horizontal: false, vertical: true)
                LabeledContent("Suggested step", value: model.tidyStep(for: finding.kind).title)
                HStack {
                    Button("Show in Rules") { model.showInRules(rule.id) }
                    Spacer()
                    if finding.kind == .programChanged { Button("Update Rule") { model.repinRuleToProgramOnDisk(rule.id) } }
                    if rule.isEnabled { Button("Turn Off") { model.setRuleEnabled(rule.id, false) } }
                    Button("Delete…", role: .destructive) { pendingDelete = [rule.id] }
                }
            }
            comparison(rule, cover: cover)
            applicationSection(rule)
            trafficSection(rule)
            adviceSection(rule)
            aiSection(rule, finding: finding)
        }
        .formStyle(.grouped)
        .textSelection(.enabled)
    }

    private func reason(_ rule: Rule, finding: RuleSuggestion, cover: Rule?) -> String {
        switch finding.kind {
        case .redundant:
            let name = cover.map { "“\(model.ruleTitle($0))”" } ?? "another rule"
            return "\(name) already decides every connection this rule matches, the same way. Deleting this rule changes no decision."
        case .appMissing:
            return "The application can’t be found on this Mac, so this rule can’t match anything."
        case .unused:
            return "No connection has matched since \(rule.lastMatchedAt.map { Formatting.shortDate($0) } ?? "it was made")."
        case .programChanged:
            return "The program at this path is different code than when the rule was made, so the rule does not apply to it."
        }
    }

    /// Field by field, so what sets two similar looking rules apart can be seen.
    private func comparison(_ rule: Rule, cover: Rule?) -> some View {
        Section(cover == nil ? "Rule" : "Rule and the rule covering it") {
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: Theme.Spacing.l, verticalSpacing: Theme.Spacing.s) {
                if cover != nil {
                    GridRow {
                        Text("")
                        Text("This rule").font(.headline)
                        Text("Covered by").font(.headline)
                    }
                }
                ForEach(fields(rule).indices, id: \.self) { i in
                    let mine = fields(rule)[i]
                    let theirs = cover.map { fields($0)[i].value }
                    GridRow {
                        Text(mine.label).foregroundStyle(.secondary).gridColumnAlignment(.leading)
                        Text(mine.value).fontWeight(theirs != nil && theirs != mine.value ? .semibold : .regular)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        if let theirs {
                            Text(theirs).fontWeight(theirs != mine.value ? .semibold : .regular)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                }
            }
            .padding(.vertical, Theme.Spacing.xs)
        }
    }

    private func fields(_ rule: Rule) -> [(label: String, value: String)] {
        let condition = rule.condition
        return [
            ("Action", rule.action.title + (rule.isPriority ? " (priority)" : "")),
            ("Application", RuleText.appName(condition.app, appGroups: model.appGroups)),
            ("Server", condition.server.phrase),
            ("Port", condition.port.title),
            ("Protocol", condition.transport.title),
            ("Direction", condition.direction.title),
            ("Network", condition.interface.title),
            ("Countries", condition.geo.phrase ?? "Any"),
            ("Group", groupName(rule)),
            ("State", rule.isEnabled ? "On" : "Off"),
            ("Duration", rule.lifetime.title),
            ("Created", Formatting.shortDate(rule.createdAt)),
            ("Matches", Formatting.count(rule.matchCount)),
            ("Last match", rule.lastMatchedAt.map { Formatting.shortDate($0) } ?? "Never"),
        ]
    }

    @ViewBuilder private func applicationSection(_ rule: Rule) -> some View {
        if case .app(let ref) = rule.condition.app {
            Section("Application") {
                LabeledContent("Installed", value: model.isInstalled(ref) ? "Yes" : "No")
                if let id = ref.bundleID { LabeledContent("Bundle identifier", value: id) }
                if let team = ref.teamID { LabeledContent("Team", value: team) }
                if let path = ref.path { LabeledContent("Path") { Text(path).lineLimit(3).truncationMode(.middle) } }
                LabeledContent("Identified by", value: ref.identifyBy == .signature ? "Code signature" : "Path")
                if !rule.notes.isEmpty { LabeledContent("Notes", value: rule.notes) }
            }
        }
    }

    @ViewBuilder private func trafficSection(_ rule: Rule) -> some View {
        let connections = model.connectionsDecided(by: rule.id)
        Section("Recorded connections (\(connections.count))") {
            if connections.isEmpty {
                Text("None in the recorded history").foregroundStyle(.secondary)
            } else {
                ForEach(connections.prefix(AppModel.tidyDestinationLimit), id: \.id) { c in
                    LabeledContent("\(c.endpoint.displayHost), port \(c.endpoint.port)") {
                        Text("\(c.app.name), \(Formatting.shortDate(c.lastSeen))")
                    }
                }
            }
        }
    }

    private func adviceSection(_ rule: Rule) -> some View {
        let advice = model.tidyAdvice(for: rule)
        return Section("On this Mac, from your other rules") {
            LabeledContent("Suggestion") {
                if let action = advice.recommendation {
                    Text("\(action.title) (\(Int((advice.confidence * 100).rounded()))% confidence)")
                        .foregroundStyle(action == rule.action ? Theme.allowed : Theme.attention)
                } else {
                    Text("Not enough to suggest").foregroundStyle(.secondary)
                }
            }
            ForEach(advice.reasons, id: \.self) { Text($0).foregroundStyle(.secondary) }
        }
    }

    private func aiSection(_ rule: Rule, finding: RuleSuggestion) -> some View {
        let id = model.tidyAIID(for: rule)
        return Section("AI explanation") {
            if let text = model.aiExplanation(for: id) {
                Text(text).fixedSize(horizontal: false, vertical: true)
            }
            if model.aiBusy(for: id) {
                ProgressView().controlSize(.small)
            } else if model.aiConfigured {
                Button(model.aiExplanation(for: id) == nil ? "Explain" : "Explain Again") { model.askAIAbout(rule: rule, finding: finding) }
            } else {
                LabeledContent("No model set up") {
                    Button("Open Settings") { model.openSettingsWindow() }
                }
            }
        }
    }
}
