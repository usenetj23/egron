import SwiftUI
import AppKit
import UniformTypeIdentifiers
import EgronCore

extension RulesScreen {

    /// Selects a rule and makes sure the table shows it (clears filters that would hide it).
    func reveal(_ id: UUID) {
        guard let rule = model.rule(id: id) else { return }
        // If the list is grouped, the rule's application section has to be open for the row to be visible.
        var keys = expandedApps
        keys.insert(RuleSection.key(for: rule.condition.app))
        expandedApps = keys
        if case .group(let g) = model.effectiveRulesScope, g != rule.groupID { model.rulesScope = .all }
        if case .smart(let list) = model.effectiveRulesScope {
            // A rule that no longer belongs to the list (an allow rule revealed while
            // viewing "Denied", say) must not stay hidden behind its own scope.
            let probe = model.ruleRows(suggestions: [:]).first { $0.id == id }
            if let probe, !list.matches(probe, changes: recentChangesMode) { model.rulesScope = .all }
        }
        let hidden = !actionFilter.accepts(rule.action)
        if hidden { actionFilter = .all }
        if quickFilter != .none { quickFilter = .none }
        let query = searchQuery
        if !query.isEmpty {
            let probe = model.ruleRows(suggestions: [:]).first { $0.id == id }
            if let probe, !probe.matches(search: query) { model.searchText = "" }
        }
        if selection != [id] { selection = [id] }
    }

    /// Expands or collapses an application section. View state only; nothing about the rules changes.
    func toggleSection(_ section: RuleSection) {
        var keys = expandedApps
        if keys.contains(section.key) { keys.remove(section.key) }
        else { keys.insert(section.key) }
        expandedApps = keys
    }

    /// Jumps to the monitor focused on the section's application — the binoculars next to a section header.
    /// `navigate` clears any previous focus first, so set the new one afterwards.
    func monitorSection(_ section: RuleSection) {
        guard case .app(let ref) = section.matcher else { return }
        model.navigate(to: .networkMonitor)
        model.monitorFocusApp = ref
    }

    func orderedRules(_ ids: Set<UUID>) -> [Rule] {
        model.rules.filter { ids.contains($0.id) }
    }

    func edit(_ ids: Set<UUID>) {
        guard let rule = orderedRules(ids).first else { return }
        model.presentRuleEditor(editing: rule)
    }

    func duplicate(_ ids: Set<UUID>) {
        let copies = orderedRules(ids).compactMap { model.duplicateRule($0.id) }
        if !copies.isEmpty { selection = Set(copies.map(\.id)) }
    }

    func setEnabled(_ ids: Set<UUID>, _ enabled: Bool) {
        for rule in orderedRules(ids) { model.setRuleEnabled(rule.id, enabled) }
    }

    func setPriority(_ ids: Set<UUID>, _ isPriority: Bool) {
        for rule in orderedRules(ids) { model.setRulePriority(rule.id, isPriority) }
    }

    func moveRules(_ ids: [UUID], to group: RuleGroup) {
        for id in ids { model.moveRule(id, toGroup: group.id) }
    }

    func requestDelete(_ ids: Set<UUID>) {
        let rules = orderedRules(ids)
        guard !rules.isEmpty else { return }
        pendingDelete = DeleteRequest(ids: rules.map(\.id))
    }

    /// Context menu for the pseudo-rows that stand for subscribed blocklists,
    /// driven from the table-level selection (which mixes rule and blocklist
    /// ids).
    @ViewBuilder
    func blocklistMenu(for ids: Set<UUID>) -> some View {
        ForEach(model.blocklists.filter { ids.contains($0.id) }) { list in
            Button("Open “\(list.name)” in Blocklists", systemImage: "shield.lefthalf.filled") {
                model.selectedBlocklistID = list.id
                model.navigate(to: .blocklists)
            }
            Button(list.isEnabled ? "Turn “\(list.name)” Off" : "Turn “\(list.name)” On",
                   systemImage: list.isEnabled ? "poweroff" : "checkmark.circle") {
                model.toggleBlocklist(list.id)
            }
            if case .remote = list.source {
                Button("Update “\(list.name)” Now", systemImage: "arrow.clockwise") { model.refreshBlocklistReportingErrors(list.id) }
            }
        }
    }

    func performDelete(_ request: DeleteRequest) {
        for id in request.ids { model.deleteRule(id) }
        selection.subtract(request.ids)
    }

    func deleteTitle(_ request: DeleteRequest?) -> String {
        guard let request else { return "Delete rules?" }
        if request.ids.count == 1, let r = model.rule(id: request.ids[0]) { return "Delete “\(model.ruleTitle(r))”?" }
        return "Delete \(request.ids.count) rules?"
    }

    func deleteMessage(_ request: DeleteRequest) -> String { "This can’t be undone." }

    @ViewBuilder
    func ruleMenu(for ids: Set<UUID>) -> some View {
        let rules = orderedRules(ids)
        if !rules.isEmpty {
            Button("Edit…", systemImage: "pencil") { edit(ids) }
            Button("Duplicate", systemImage: "plus.square.on.square") { duplicate(ids) }
            Divider()
            if rules.contains(where: { !$0.isEnabled }) { Button("Turn On", systemImage: "checkmark.circle") { setEnabled(ids, true) } }
            if rules.contains(where: { $0.isEnabled }) { Button("Turn Off", systemImage: "poweroff") { setEnabled(ids, false) } }
            if rules.contains(where: { !$0.isPriority }) { Button("Set as Priority Rule", systemImage: "arrow.up.to.line") { setPriority(ids, true) } }
            if rules.contains(where: { $0.isPriority }) { Button("Clear Priority", systemImage: "arrow.down.to.line") { setPriority(ids, false) } }
            Menu("Move to Group", systemImage: "folder") {
                ForEach(model.groups) { group in
                    Button(group.name) { moveRules(rules.map(\.id), to: group) }
                        .disabled(rules.allSatisfy { $0.groupID == group.id })
                }
            }
            Divider()
            Button("Delete…", systemImage: "trash", role: .destructive) { requestDelete(ids) }
        }
        blocklistMenu(for: ids)
    }

    /// A drop between table rows: reorder inside a group, or move into the group of the row it was dropped at.
    func dropOnTable(at offset: Int, payloads: [String], rows: [RuleRow]) {
        guard canReorder, !rows.isEmpty else { return }
        let dropped = RuleDrag.ids(from: payloads).compactMap { model.rule(id: $0) }
        guard !dropped.isEmpty else { return }
        let target: Rule? = offset < rows.count ? rows[offset].rule : nil
        let targetGroupID = target?.groupID ?? rows[rows.count - 1].rule.groupID
        guard let group = model.group(id: targetGroupID) else { return }
        for r in dropped where r.groupID != targetGroupID { model.moveRule(r.id, toGroup: targetGroupID) }
        let movedIDs = Set(dropped.map(\.id))
        let ordered = model.rules(in: group)
        let sources = IndexSet(ordered.indices.filter { movedIDs.contains(ordered[$0].id) })
        guard !sources.isEmpty else { return }
        let destination = target.flatMap { t in ordered.firstIndex { $0.id == t.id } } ?? ordered.count
        model.moveRules(in: group, fromOffsets: sources, toOffset: destination)
    }

    func chooseImport() {
        guard model.requirePro(.rulesTransfer) else { return }
        let panel = NSOpenPanel()
        panel.title = "Import Rules"
        panel.message = "Choose an Egron rules archive or a JSON rule file (.lsrules)."
        var types: [UTType] = [.json]
        if let lsrules = UTType(filenameExtension: "lsrules") { types.append(lsrules) }
        panel.allowedContentTypes = types
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        Task { await prepareImport(from: url) }
    }

    /// Reads and validates the file (as data only) before asking how to import it. JSON rule
    /// files are detected by shape and carried through as a parsed result — the confirmation
    /// dialog then reports rules and blocklists, not groups.
    func prepareImport(from url: URL) async {
        do {
            let data = try await Task.detached(priority: .userInitiated) { () throws -> Data in
                let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
                guard size <= RuleFileImport.maxBytes else { throw RulesArchive.ImportError.tooLarge }
                return try Data(contentsOf: url)
            }.value
            if RuleFileImport.looksLikeRuleFile(data) {
                let result = try RuleFileImport.parse(data)
                pendingImport = PendingImport(data: data, fileName: url.lastPathComponent,
                                              ruleCount: result.rules.count, groupCount: 1,
                                              blocklistCount: result.blocklists.filter { !$0.entries.isEmpty }.count,
                                              ruleFile: result)
                return
            }
            let archive = try RulesArchive.decode(data)
            pendingImport = PendingImport(data: data, fileName: url.lastPathComponent, ruleCount: archive.rules.count, groupCount: archive.groups.count)
        } catch {
            model.lastError = ModelError(title: "Can’t import “\(url.lastPathComponent)”", message: error.localizedDescription)
        }
    }

    func runImport(_ item: PendingImport, mode: RulesImportMode) {
        do {
            if let parsed = item.ruleFile {
                let summary = try model.importRuleFile(parsed)
                var text = "\(summary.addedRules) rules added"
                if summary.addedBlocklists > 0 {
                    text += ", \(summary.addedBlocklists) blocklists with \(summary.listEntries) entries"
                }
                if summary.updatedBlocklists > 0 { text += ", \(summary.updatedBlocklists) lists refreshed" }
                if summary.skippedRules > 0 { text += ", \(summary.skippedRules) skipped (already present or unmappable)" }
                if !summary.warnings.isEmpty {
                    text += "\n\n" + summary.warnings.prefix(3).joined(separator: "\n")
                    if summary.warnings.count > 3 { text += "\n…and \(summary.warnings.count - 3) more" }
                }
                importResult = text + "."
                selection = []
                return
            }
            let summary = try model.importRules(from: item.data, mode: mode)
            var text = "\(summary.addedRules) \(summary.addedRules == 1 ? "rule" : "rules") added"
            if summary.addedGroups > 0 { text += " in \(summary.addedGroups) new \(summary.addedGroups == 1 ? "group" : "groups")" }
            if summary.skippedRules > 0 { text += ", \(summary.skippedRules) skipped because you already have \(summary.skippedRules == 1 ? "it" : "them")" }
            importResult = text + "."
            selection = []
        } catch {
            model.lastError = ModelError(title: "Can’t import “\(item.fileName)”", message: error.localizedDescription)
        }
    }

    func exportRules() {
        guard model.requirePro(.rulesTransfer) else { return }
        let data: Data
        do { data = try model.exportRulesJSON() }
        catch { model.lastError = ModelError(title: "Can’t export rules", message: error.localizedDescription); return }
        let panel = NSSavePanel()
        panel.title = "Export Rules"
        panel.message = "Rules that last only until quit or restart are not included."
        panel.allowedContentTypes = [.json]
        panel.nameFieldStringValue = "Egron Rules.json"
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do { try data.write(to: url, options: .atomic) }
        catch { model.lastError = ModelError(title: "Can’t save “\(url.lastPathComponent)”", message: error.localizedDescription) }
    }
}
