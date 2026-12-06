import SwiftUI
import EgronCore

/// Rules are never changed without the user asking: Tidy Up only lists suggestions, and every action on them
/// is an explicit button.
struct RulesScreen: View {
    @Environment(AppModel.self) var model

    @State var actionFilter: ActionFilter = .all
    @State var quickFilter: QuickFilter = .none
    @State var sortOrder: [KeyPathComparator<RuleRow>] = []
    @State var selection: Set<UUID> = []
    @State var columns = TableColumnCustomization<RuleRow>()
    @State var showInspector = true
    @State var autoHiddenColumns: Set<String> = []
    /// Group the list into one expandable section per application.
    /// View state only — persisted so the list looks the same next time.
    @AppStorage("egron.rules.groupByApp") var groupByApp = true
    /// Which application sections are expanded. @AppStorage cannot store a Set,
    /// so the keys live here as JSON — section keys contain file paths, which is
    /// why a plain comma-joined string would be fragile.
    @AppStorage("egron.rules.expandedApps") private var expandedAppsJSON = ""

    var expandedApps: Set<String> {
        get {
            guard let data = expandedAppsJSON.data(using: .utf8),
                  let keys = try? JSONDecoder().decode([String].self, from: data) else { return [] }
            return Set(keys)
        }
        // View structs are immutable in their methods; @AppStorage's own setter is
        // nonmutating, so the whole property can be too.
        nonmutating set { expandedAppsJSON = (try? String(data: JSONEncoder().encode(Array(newValue)), encoding: .utf8)) ?? "" }
    }
    /// Which half of "Recent Changes" the list shows: the Added/Modified toggle.
    @AppStorage("egron.rules.recentChangesMode") private var recentChangesModeRaw = "added"

    var recentChangesMode: RecentChangesMode { RecentChangesMode(rawValue: recentChangesModeRaw) ?? .added }
    @State var pendingDelete: DeleteRequest?
    @State var pendingImport: PendingImport?
    @State var importResult: String?

    struct DeleteRequest: Identifiable {
        let id = UUID()
        var ids: [UUID]
    }

    struct PendingImport: Identifiable {
        let id = UUID()
        var data: Data
        var fileName: String
        var ruleCount: Int
        var groupCount: Int
        var blocklistCount: Int = 0
        /// Parsed rule file, kept so `runImport` does not re-parse a large export.
        var ruleFile: RuleFileImport.Result?
    }

    var searchQuery: String { model.searchText.trimmingCharacters(in: .whitespacesAndNewlines) }

    /// Drag-to-reorder only makes sense when what is shown is the manual order of complete groups.
    var canReorder: Bool { sortOrder.isEmpty && actionFilter == .all && quickFilter == .none && searchQuery.isEmpty }

    func displayedRows(from all: [RuleRow]) -> [RuleRow] {
        var rows = all
        if case .group(let id) = model.effectiveRulesScope {
            rows = rows.filter { $0.rule.groupID == id }
        } else if case .smart(let list) = model.effectiveRulesScope {
            // Smart lists narrow the same rule set. Blocklist pseudo-rows stay out of
            // them so a list means exactly what its name says.
            let now = Date()
            rows = rows.filter { list.matches($0, now: now, changes: recentChangesMode) }
        } else if quickFilter == .none && (actionFilter == .all || actionFilter.accepts(.deny)) {
            // Subscribed blocklists show right inside the rule
            // list ("any app → deny" with a counter); do the same, but only in
            // the unfiltered views so group/filter semantics stay honest.
            rows.insert(contentsOf: model.blocklistRuleRows(), at: 0)
        }
        if actionFilter != .all { rows = rows.filter { actionFilter.accepts($0.rule.action) } }
        switch quickFilter {
        case .none: break
        case .suggestions: rows = rows.filter { $0.suggestion != nil }
        case .disabled: rows = rows.filter { $0.isInert }
        case .temporary: rows = rows.filter { $0.rule.lifetime != .forever }
        case .priority: rows = rows.filter { $0.rule.isPriority }
        case .unapproved: rows = rows.filter { $0.rule.isUnapproved }
        }
        let query = searchQuery
        if !query.isEmpty { rows = rows.filter { $0.matches(search: query) } }
        if !sortOrder.isEmpty { rows.sort(using: sortOrder) }
        if groupByApp && sortOrder.isEmpty {
            // Sections only make sense in manual order; a sorted list is flat by definition.
            // An active search force-expands every section so matches stay visible.
            rows = RuleRow.grouped(byApplication: rows, expandedKeys: expandedApps, forceExpanded: !query.isEmpty)
        }
        return rows
    }

    var body: some View {
        let suggestions = model.suggestionKinds
        let allRows = model.ruleRows(suggestions: suggestions)
        let rows = displayedRows(from: allRows)
        // Section headers and blocklist pseudo-rows are not rules; the subtitle counts rules only.
        let shownRules = rows.filter { !$0.isSection && !$0.isBlocklist }.count
        let unapprovedCount = model.rules.filter(\.isUnapproved).count
        VStack(spacing: 0) {
            suggestionBanner(suggestions)
            unapprovedBanner(unapprovedCount: unapprovedCount)
            monitorBanner
            rulesTable(rows: rows, allCount: allRows.count)
        }
        .inspector(isPresented: $showInspector) {
            inspectorContent(suggestions: suggestions)
                .inspectorColumnWidth(min: 280, ideal: 300, max: 440)
        }
        .navigationTitle(Route.rules.title)
        .navigationSubtitle(subtitle(shown: shownRules, total: allRows.count, suggestionCount: suggestions.count))
        .toolbar { toolbarContent(shown: shownRules, total: allRows.count, suggestionCount: suggestions.count, unapprovedCount: unapprovedCount) }
        .background { keyboardShortcuts }
        .confirmationDialog(deleteTitle(pendingDelete), isPresented: Binding(get: { pendingDelete != nil }, set: { if !$0 { pendingDelete = nil } }),
                            titleVisibility: .visible, presenting: pendingDelete) { request in
            Button(request.ids.count == 1 ? "Delete Rule" : "Delete \(request.ids.count) Rules", role: .destructive) { performDelete(request) }
            Button("Cancel", role: .cancel) {}
        } message: { request in
            Text(deleteMessage(request))
        }
        .confirmationDialog("Import “\(pendingImport?.fileName ?? "")”?",
                            isPresented: Binding(get: { pendingImport != nil }, set: { if !$0 { pendingImport = nil } }),
                            titleVisibility: .visible, presenting: pendingImport) { item in
            if item.ruleFile != nil {
                // Rule file imports are additive by design: duplicates are skipped, so there
                // is nothing to "replace" — offering it would invite data loss for no gain.
                Button("Import") { runImport(item, mode: .merge) }
            } else {
                Button("Merge with Existing Rules") { runImport(item, mode: .merge) }
                Button("Replace All Rules", role: .destructive) { runImport(item, mode: .replace) }
            }
            Button("Cancel", role: .cancel) {}
        } message: { item in
            if item.ruleFile != nil {
                Text("Rule file: \(item.ruleCount) \(item.ruleCount == 1 ? "rule" : "rules") in one group"
                     + (item.blocklistCount > 0 ? ", plus \(item.blocklistCount) \(item.blocklistCount == 1 ? "blocklist" : "blocklists") distilled from its list rules" : "")
                     + ". Rules you already have are skipped.")
            } else {
                Text("The file has \(item.ruleCount) \(item.ruleCount == 1 ? "rule" : "rules") in \(item.groupCount) \(item.groupCount == 1 ? "group" : "groups"). Merging keeps your rules and adds the ones you don’t have yet. Replacing deletes every current rule and group first.")
            }
        }
        .alert("Import Finished", isPresented: Binding(get: { importResult != nil }, set: { if !$0 { importResult = nil } })) {
            Button("OK", role: .cancel) {}
        } message: { Text(importResult ?? "") }
        .onChange(of: selection) { _, new in
            let single = new.count == 1 ? new.first : nil
            if model.selectedRuleID != single { model.selectedRuleID = single }
        }
        .onChange(of: model.selectedRuleID) { _, id in
            if let id, selection != [id] { reveal(id) }
        }
        .onChange(of: model.rules.count) {
            let live = selection.filter { model.rule(id: $0) != nil }
            if live != selection { selection = live }
        }
        .onAppear { if let id = model.selectedRuleID, model.rule(id: id) != nil { reveal(id) } }
    }

    func openTidyUp() {
        model.openWindow(id: AppModel.tidyUpWindowID)
    }

    @ViewBuilder
    func suggestionBanner(_ suggestions: [UUID: RuleSuggestionKind]) -> some View {
        if !suggestions.isEmpty {
            HStack(spacing: Theme.Spacing.m) {
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Theme.attention).accessibilityHidden(true)
                Text(suggestionSummary(suggestions)).font(.callout).frame(maxWidth: .infinity, alignment: .leading)
                Button("Review…") { openTidyUp() }
            }
            .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.s)
            .background(Theme.attention.opacity(0.12), in: RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
            .padding([.horizontal, .top], Theme.Spacing.s)
            .accessibilityElement(children: .contain)
        }
    }

    @ViewBuilder
    func unapprovedBanner(unapprovedCount: Int) -> some View {
        if unapprovedCount > 0 {
            HStack(spacing: Theme.Spacing.m) {
                Image(systemName: "hand.raised.fill").foregroundStyle(Theme.attention).accessibilityHidden(true)
                Text("\(unapprovedCount) \(unapprovedCount == 1 ? "rule was" : "rules were") created from an alert answer and await your review. They still apply until you approve or delete them.")
                    .font(.callout).frame(maxWidth: .infinity, alignment: .leading)
                Button("Approve All") { model.approveAllUnapproved() }
            }
            .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.s)
            .background(Theme.attention.opacity(0.12), in: RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
            .padding([.horizontal, .top], Theme.Spacing.s)
            .accessibilityElement(children: .contain)
        }
    }

    /// Shown while IDS mode is on: rules still match and are counted, but nothing is blocked.
    @ViewBuilder
    var monitorBanner: some View {
        if model.monitorOnly {
            HStack(spacing: Theme.Spacing.m) {
                Image(systemName: "eye.fill").foregroundStyle(Theme.accent).accessibilityHidden(true)
                Text("Monitoring mode (IDS): rules are evaluated and matched, but no connection is blocked. Use the Allow control on a connection in the Network Monitor to make a rule for it.")
                    .font(.callout).frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.s)
            .background(Theme.accent.opacity(0.10), in: RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
            .padding([.horizontal, .top], Theme.Spacing.s)
            .accessibilityElement(children: .contain)
        }
    }

    func suggestionSummary(_ suggestions: [UUID: RuleSuggestionKind]) -> String {
        let parts = [RuleSuggestionKind.redundant, .appMissing, .unused].compactMap { kind -> String? in
            let n = suggestions.values.filter { $0 == kind }.count
            guard n > 0 else { return nil }
            return kind == .redundant ? "\(n) redundant \(n == 1 ? "rule" : "rules")" : "\(n) \(n == 1 ? "rule" : "rules") \(kind.pluralSummary)"
        }
        let n = suggestions.count
        return "\(n) \(n == 1 ? "suggestion" : "suggestions"): " + parts.joined(separator: ", ") + ". Nothing changes until you decide."
    }

    @ToolbarContentBuilder
    func toolbarContent(shown: Int, total: Int, suggestionCount: Int, unapprovedCount: Int) -> some ToolbarContent {
        ToolbarItem {
            Picker("Show", selection: $actionFilter) {
                ForEach(ActionFilter.allCases) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)
            .help("Show rules by action")
        }
        ToolbarItem {
            Menu {
                Picker("Filter", selection: $quickFilter) {
                    ForEach(QuickFilter.allCases) { Label($0.title, systemImage: $0.symbolName).tag($0) }
                }
                .pickerStyle(.inline)
                Divider()
                Toggle("Group by Application", isOn: $groupByApp)
                Button("Manual Order", systemImage: "arrow.up.arrow.down") { sortOrder = [] }.disabled(sortOrder.isEmpty)
            } label: {
                Label("Filter", systemImage: quickFilter == .none ? "line.3.horizontal.decrease.circle" : "line.3.horizontal.decrease.circle.fill")
            }
            .help("Filter, sort and group rules")
        }
        ToolbarItem {
            Button { model.setMonitorOnly(!model.monitorOnly) } label: {
                HStack(spacing: Theme.Spacing.xs) {
                    Image(systemName: model.monitorOnly ? "eye.fill" : "eye")
                    Text("Monitoring")
                }
                .foregroundStyle(model.monitorOnly ? Theme.accent : Color.secondary)
            }
            .help(model.monitorOnly
                  ? "Monitoring mode (IDS) is on: rules are matched and counted, but nothing is blocked. Click to protect again."
                  : "Monitoring mode (IDS): evaluate and count rule matches without blocking anything; pair it with a Catch-All rule to see what would go through")
            .accessibilityLabel(model.monitorOnly ? "Monitoring mode, on" : "Turn on monitoring mode")
        }
        ToolbarItem {
            Button { openTidyUp() } label: {
                HStack(spacing: Theme.Spacing.xs) {
                    Image(systemName: "wand.and.sparkles")
                    Text("Tidy Up")
                    if suggestionCount > 0 {
                        Text("\(suggestionCount)").font(.caption2.weight(.semibold)).tabularNumbers().foregroundStyle(.white)
                            .padding(.horizontal, 5).padding(.vertical, 1).background(Theme.attention, in: Capsule())
                    }
                }
            }
            .help("Review suggestions to tidy up your rules")
            .accessibilityLabel(suggestionCount > 0 ? "Tidy Up, \(suggestionCount) suggestions" : "Tidy Up")
        }
        if unapprovedCount > 0 {
            ToolbarItem {
                Button { model.approveAllUnapproved() } label: {
                    HStack(spacing: Theme.Spacing.xs) {
                        Image(systemName: "hand.raised")
                        Text("Approve All")
                        Text("\(unapprovedCount)").font(.caption2.weight(.semibold)).tabularNumbers().foregroundStyle(.white)
                            .padding(.horizontal, 5).padding(.vertical, 1).background(Theme.attention, in: Capsule())
                    }
                }
                .help("Approve every rule created from an alert answer")
                .accessibilityLabel("Approve All, \(unapprovedCount) unapproved rules")
            }
        }
        if case .smart(.recentChanges) = model.effectiveRulesScope {
            ToolbarItem {
                Picker("Recent changes view", selection: $recentChangesModeRaw) {
                    ForEach(RecentChangesMode.allCases) { mode in
                        Text(mode.title).tag(mode.rawValue)
                    }
                }
                .pickerStyle(.segmented)
                .fixedSize()
                .help("Show rules added recently, or rules whose definition changed recently")
            }
        }
        ToolbarItem {
            Menu {
                Button("Import Rules…", systemImage: "square.and.arrow.down") { chooseImport() }
                    .help("Add rules from a file")
                Button("Export Rules…", systemImage: "square.and.arrow.up") { exportRules() }.disabled(model.rules.isEmpty)
                    .help("Save your rules to a file")
                Divider()
                Button("Add Catch-All Rule", systemImage: "stop.circle") {
                    if let r = model.addCatchAllRule() { reveal(r.id) }
                }
            } label: {
                Label("Import, Export and Rules", systemImage: "ellipsis.circle")
            }
            .help("Import or export rules, add a catch-all deny rule")
        }
        ToolbarItem(placement: .primaryAction) {
            Button { model.presentNewRuleEditor() } label: { Label("New Rule", systemImage: "plus") }
                .help("New rule (⌘N)")
        }
        ToolbarItem {
            Button { showInspector.toggle() } label: { Label("Inspector", systemImage: "sidebar.trailing") }
                .help(showInspector ? "Hide the rule details" : "Show the rule details")
        }
    }

    var screenTitle: String {
        if case .group(let id) = model.effectiveRulesScope, let g = model.group(id: id) { return g.name }
        if case .smart(let list) = model.effectiveRulesScope { return list.title }
        return "All Rules"
    }

    func subtitle(shown: Int, total: Int, suggestionCount: Int) -> String {
        var s = shown == total ? "\(total) \(total == 1 ? "rule" : "rules")" : "\(shown) shown of \(total)"
        if suggestionCount > 0 { s += ", \(suggestionCount) \(suggestionCount == 1 ? "suggestion" : "suggestions")" }
        return s
    }

    var keyboardShortcuts: some View {
        ZStack {
            Button("Duplicate Rule") { duplicate(selection) }.keyboardShortcut("d", modifiers: .command)
            Button("Edit Rule") { edit(selection) }.keyboardShortcut("e", modifiers: .command)
        }
        .disabled(selection.isEmpty)
        .opacity(0).frame(width: 0, height: 0).allowsHitTesting(false).accessibilityHidden(true)
    }
}

#Preview("Rules") {
    RulesScreen().environment(AppModel.preview).frame(width: 1100, height: 700)
}
