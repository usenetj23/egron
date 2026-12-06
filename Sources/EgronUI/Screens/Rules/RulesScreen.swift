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
    /// Width of the grouped list, which decides the columns it shows.
    @State var listWidth: CGFloat = 1_000
    /// Keep each application's rules together and name it once.
    /// View state only — persisted so the list looks the same next time.
    @AppStorage("egron.rules.groupByApp") var groupByApp = true
    /// Collapsed application blocks, stored as JSON because the keys contain file paths.
    @AppStorage("egron.rules.collapsedApps") private var collapsedAppsJSON = ""

    /// Applications the user moved, first to last, stored as JSON like the collapsed blocks.
    @AppStorage("egron.rules.appOrder") var appOrderJSON = ""
    /// Rules shown apart from their application's block, by rule id, stored the same way.
    @AppStorage("egron.rules.splitRows") var splitRowsJSON = ""

    var collapsedApps: Set<String> {
        get { Set((try? JSONDecoder().decode([String].self, from: Data(collapsedAppsJSON.utf8))) ?? []) }
        nonmutating set {
            collapsedAppsJSON = (try? JSONEncoder().encode(newValue.sorted())).map { String(decoding: $0, as: UTF8.self) } ?? ""
        }
    }

    /// Which half of "Recent Changes" the list shows: the Added/Modified toggle.
    @AppStorage("egron.rules.recentChangesMode") private var recentChangesModeRaw = "added"

    var recentChangesMode: RecentChangesMode { RecentChangesMode(rawValue: recentChangesModeRaw) ?? .added }
    @State var pendingDelete: DeleteRequest?
    @State var pendingImport: PendingImport?
    @State var importResult: String?
    @State var separatorPrompt: SeparatorPrompt?
    @State var separatorName = ""
    /// A revealed rule the list still has to scroll to.
    @State var scrollTarget: UUID?
    /// Set while asking to switch to top to bottom: how many recorded connections would be decided differently.
    @State var topToBottomChange: Int?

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
    var canReorder: Bool { (sortOrder.isEmpty || model.isTopToBottom) && actionFilter == .all && quickFilter == .none && searchQuery.isEmpty }

    /// Blocks only make sense in manual order; a sorted list is flat by definition.
    var isGrouped: Bool { model.isTopToBottom || ((groupByApp || showsSeparators) && sortOrder.isEmpty) }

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
        if let order = model.evaluationOrder {
            // The list is the evaluation order: it cannot be sorted or grouped by application.
            return RuleRow.inOrder(rows, order: order, separators: offersSeparators ? model.ruleSeparators : [],
                                   searching: !query.isEmpty, filtered: actionFilter != .all || quickFilter != .none,
                                   byApplication: groupByApp, collapsedApps: collapsedApps, places: model.separatorPlaces)
        }
        if !sortOrder.isEmpty { rows.sort(using: sortOrder) }
        if isGrouped {
            // A search opens every block and separator, so matches stay visible.
            if showsSeparators {
                rows = RuleRow.sectioned(rows, separators: model.ruleSeparators, byApplication: groupByApp, collapsedApps: collapsedApps,
                                         searching: !query.isEmpty, filtered: actionFilter != .all || quickFilter != .none, appOrder: appOrder, split: splitRows)
            } else {
                rows = RuleRow.grouped(byApplication: rows, collapsed: query.isEmpty ? collapsedApps : [], order: appOrder, split: splitRows)
            }
        }
        return rows
    }

    var body: some View {
        let suggestions = model.suggestionKinds
        let allRows = model.ruleRows(suggestions: suggestions)
        let rows = displayedRows(from: allRows)
        // Blocklist pseudo-rows are not rules; the subtitle counts rules only.
        let hiddenInSeparators = rows.reduce(0) { total, row in
            guard let header = row.separator, header.separator.isCollapsed, searchQuery.isEmpty else { return total }
            return total + header.ruleCount
        }
        let shownRules = rows.reduce(hiddenInSeparators) { $0 + ($1.isBlocklist || $1.separator != nil ? 0 : $1.group?.hidden ?? 1) }
        let unapprovedCount = model.rules.filter(\.isUnapproved).count
        VStack(spacing: 0) {
            suggestionBanner(suggestions)
            unapprovedBanner(unapprovedCount: unapprovedCount)
            monitorBanner
            ScrollViewReader { proxy in
                Group {
                    if isGrouped { groupedList(rows: rows, allCount: allRows.count) }
                    else { rulesTable(rows: rows, allCount: allRows.count) }
                }
                // After the next layout pass, when a block or separator opened by the reveal has its rows.
                .task(id: scrollTarget) {
                    guard let id = scrollTarget else { return }
                    try? await Task.sleep(for: .milliseconds(150))
                    proxy.scrollTo(id, anchor: .center)
                    scrollTarget = nil
                }
            }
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
                Text("The file has \(item.ruleCount) \(item.ruleCount == 1 ? "rule" : "rules") in \(item.groupCount) \(item.groupCount == 1 ? "group" : "groups"). Merging keeps your rules and adds the ones you don’t have yet. Replacing deletes every current rule and group first, and takes the file’s separators and rule evaluation.")
            }
        }
        .alert(separatorPrompt.map { if case .new = $0 { "New Separator" } else { "Rename Separator" } } ?? "",
               isPresented: Binding(get: { separatorPrompt != nil }, set: { if !$0 { separatorPrompt = nil } }), presenting: separatorPrompt) { prompt in
            TextField("Name", text: $separatorName)
            Button("OK") { commitSeparatorPrompt(prompt) }
            Button("Cancel", role: .cancel) {}
        }
        .confirmationDialog("Switch to Top to Bottom?",
                            isPresented: Binding(get: { topToBottomChange != nil }, set: { if !$0 { topToBottomChange = nil } }),
                            titleVisibility: .visible, presenting: topToBottomChange) { _ in
            Button("Switch") { model.setTopToBottom(true) }
            Button("Cancel", role: .cancel) {}
        } message: { changed in
            Text("The first rule from the top that matches will decide. Recorded connections that would be decided differently: \(changed) of \(model.connections.count).")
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
                Button("Manual Order", systemImage: "arrow.up.arrow.down") { sortOrder = [] }
                    .disabled(sortOrder.isEmpty || model.isTopToBottom)
            } label: {
                Label("Filter", systemImage: quickFilter == .none ? "line.3.horizontal.decrease.circle" : "line.3.horizontal.decrease.circle.fill")
            }
            .help("Filter, sort and group rules")
        }
        ToolbarItemGroup {
            Button { setAllCollapsed(false) } label: { Label("Expand All", systemImage: "rectangle.expand.vertical") }
                .help("Expand All")
                .disabled(!isGrouped)
            Button { setAllCollapsed(true) } label: { Label("Collapse All", systemImage: "rectangle.compress.vertical") }
                .help("Collapse All")
                .disabled(!isGrouped)
        }
        evaluationToolbar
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
                Button("New Separator…", systemImage: "rectangle.split.1x2") { beginSeparatorPrompt(.new(members: [])) }
                    .disabled(!offersSeparators)
                    .help("Add a named, colored section to All Rules")
                ForEach(RuleSeparator.Automatic.allCases, id: \.self) { kind in
                    Button("Add \(kind.title) Section", systemImage: kind == .temporary ? "hourglass" : "questionmark.square.dashed") {
                        model.addAutomaticSeparator(kind)
                    }
                    .disabled(!offersSeparators || model.ruleSeparators.contains { $0.automatic == kind })
                }
                Divider()
                Button("Add Catch-All Rule", systemImage: "stop.circle") {
                    if let r = model.addCatchAllRule() { reveal(r.id) }
                }
            } label: {
                Label("Import, Export and Rules", systemImage: "ellipsis.circle")
            }
            .help("Import or export rules, add a catch-all deny rule")
        }
        trailingToolbar
    }

    @ToolbarContentBuilder
    private var trailingToolbar: some ToolbarContent {
        ToolbarItem(placement: .primaryAction) {
            Button {
                model.presentNewRuleEditor()
                // Top to bottom, the new rule goes above the selected one.
                model.newRuleAnchor = selection.count == 1 ? selection.first : nil
            } label: { Label("New Rule", systemImage: "plus") }
                .help("New rule (⌘N)")
        }
        ToolbarItem {
            Button { showInspector.toggle() } label: { Label("Inspector", systemImage: "sidebar.trailing") }
                .help(showInspector ? "Hide the rule details" : "Show the rule details")
        }
    }

    @ToolbarContentBuilder
    private var evaluationToolbar: some ToolbarContent {
        ToolbarItemGroup {
            Menu {
                Picker("Rule Evaluation", selection: Binding(get: { model.isTopToBottom }, set: { on in
                    if on { topToBottomChange = model.connectionsChangedByTopToBottom() } else { model.setTopToBottom(false) }
                })) {
                    Text("By Precedence").tag(false)
                    Text("Top to Bottom").tag(true)
                }
                .pickerStyle(.inline)
            } label: {
                Label("Rule Evaluation", systemImage: model.isTopToBottom ? "list.number" : "scale.3d")
            }
            .help(model.isTopToBottom ? "Rule Evaluation: Top to Bottom" : "Rule Evaluation: By Precedence")
            if model.isTopToBottom {
                Button { model.undoOrderChange() } label: { Label("Undo Move", systemImage: "arrow.uturn.backward") }
                    .keyboardShortcut("z", modifiers: .command)
                    .help("Undo Move (⌘Z)")
                    .disabled(!model.canUndoOrderChange)
            }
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
