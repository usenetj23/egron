import SwiftUI
import AppKit
import EgronCore

extension Blocklist {
    /// "Local file", "Built in" or "Subscription" (also the sort key of the Source column).
    var sourceTitle: String {
        switch source { case .imported: "Local file"; case .builtIn: "Built in"; case .remote: "Subscription" }
    }
    var sourceSymbol: String {
        switch source { case .imported: "doc.text"; case .builtIn: "shield.checkered"; case .remote: "link" }
    }
    var isSubscription: Bool {
        if case .remote = source { true } else { false }
    }
    /// A subscribed list whose last download failed still blocks with its last good entries.
    var statusTitle: String { lastError != nil && isEnabled ? "Update failed" : status.title }
    var statusTone: TagLabel.Tone {
        if lastError != nil && isEnabled { return .warning }
        switch status { case .on: return .success; case .off: return .neutral }
    }
    var importedFileURL: URL? {
        if case .imported(let path) = source { URL(fileURLWithPath: path) } else { nil }
    }
    var updatedText: String { Formatting.shortDate(updatedAt) }
}

/// `containedKinds` walks every entry; lists can be large, so the result is remembered per list.
enum BlocklistKindsCache {
    private static var store: [UUID: (entries: Int, updatedAt: Date, text: String)] = [:]

    static func kinds(for list: Blocklist) -> String {
        if list.entries.isEmpty { return "Empty" }
        if let hit = store[list.id], hit.entries == list.entries.count, hit.updatedAt == list.updatedAt { return hit.text }
        let text = list.containedKinds
        store[list.id] = (list.entries.count, list.updatedAt, text)
        return text
    }
}

extension AppModel {
    func blocklistEnabledBinding(_ id: UUID) -> Binding<Bool> {
        Binding(get: { self.blocklists.first { $0.id == id }?.isEnabled ?? false },
                set: { newValue in
                    if let l = self.blocklists.first(where: { $0.id == id }), l.isEnabled != newValue { self.toggleBlocklist(id) }
                })
    }

    /// Scope of a list (every app vs browsers only) — “ads in browsers” control.
    func blocklistScopeBinding(_ id: UUID) -> Binding<BlocklistScope> {
        Binding(get: { self.blocklists.first { $0.id == id }?.scope ?? .allApps },
                set: { newValue in
                    guard let i = self.blocklists.firstIndex(where: { $0.id == id }),
                          self.blocklists[i].scope != newValue else { return }
                    self.blocklists[i].scope = newValue
                    self.persist(.blocklist(self.blocklists[i], withEntries: false))
                    self.pushConfiguration()
                })
    }

    /// Opens the rule editor with an allow rule for `query`, marked as an exception to `list`. Stored only on Save.
    func presentBlocklistException(for list: Blocklist, query: String) {
        let q = query.trimmingCharacters(in: .whitespaces).lowercased()
        guard let group = defaultGroup else {
            lastError = ModelError(title: "No rule group", message: "Create a rule group first, then add the exception.")
            return
        }
        let server: ServerMatcher
        if let cidr = CIDR(q) { server = .cidr(cidr) }
        else if DomainName.isValid(q) { server = .host(DomainName.normalize(q)) }
        else {
            lastError = ModelError(title: "Can’t add an exception", message: "“\(query)” is not a valid domain or address.")
            return
        }
        let rule = Rule(action: .allow, condition: RuleCondition(server: server), groupID: group.id, exceptionForBlocklistID: list.id)
        ruleEditorRequest = RuleEditorRequest(rule: rule, isNew: true, context: "Exception to the blocklist “\(list.name)”")
    }
}

extension AppModel {
    /// "Update Now": a failure is also shown as an alert.
    func refreshBlocklistReportingErrors(_ id: UUID) {
        Task {
            await refreshBlocklist(id)
            if let list = blocklists.first(where: { $0.id == id }), let error = list.lastError {
                fail("Couldn’t update “\(list.name)”", error)
            }
        }
    }
}

@MainActor enum BlocklistFiles {
    static func chooseFiles() -> [URL] {
        let panel = NSOpenPanel()
        panel.title = "Import Blocklist"
        panel.message = "Choose text files with one domain, address or range per line. Egron reads them as data only."
        panel.prompt = "Import"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = true
        return panel.runModal() == .OK ? panel.urls : []
    }

    static func exportEntries(of list: Blocklist, model: AppModel) {
        let panel = NSSavePanel()
        panel.title = "Export Entries"
        panel.nameFieldStringValue = (list.name as NSString).deletingPathExtension + ".txt"
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do { try model.exportBlocklist(list.id, to: url) }
        catch { model.lastError = ModelError(title: "Couldn’t export “\(list.name)”", message: error.localizedDescription) }
    }

    static func reveal(_ list: Blocklist, model: AppModel) {
        guard let url = list.importedFileURL else { return }
        guard FileManager.default.fileExists(atPath: url.path) else {
            model.lastError = ModelError(title: "File not found", message: "“\(url.path)” has been moved or deleted. The list keeps working from the entries Egron already imported.")
            return
        }
        NSWorkspace.shared.activateFileViewerSelecting([url])
    }
}
