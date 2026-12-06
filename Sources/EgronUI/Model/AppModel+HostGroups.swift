import Foundation
import EgronCore

/// Named server lists rules can point at. Kept as one setting, like the separators.
extension AppModel {
    @discardableResult
    public func addHostGroup(name: String, entries: [String] = [], kind: HostGroup.Kind = .group) -> HostGroup {
        let group = HostGroup(name: name, entries: kind == .group ? cleaned(entries) : Array(entries.prefix(1)), kind: kind)
        hostGroups.append(group)
        persistHostGroups()
        return group
    }

    public func updateHostGroup(_ group: HostGroup) {
        guard let i = hostGroups.firstIndex(where: { $0.id == group.id }) else { return }
        var group = group
        group.kind = hostGroups[i].kind
        if group.kind == .group { group.entries = cleaned(group.entries) }
        // A host, network or range keeps its one value, or the change is refused.
        guard group.kind == .group || group.isWellFormed || group.entries.isEmpty else { return }
        guard hostGroups[i] != group else { return }
        hostGroups[i] = group
        persistHostGroups()
    }

    /// Rules naming the group are deleted with it when `deletingRules` is true; otherwise nothing is deleted while
    /// there are any. A rule left without its group would silently stop applying.
    @discardableResult
    public func deleteHostGroup(_ id: UUID, deletingRules: Bool) -> Bool {
        guard hostGroups.contains(where: { $0.id == id }) else { return false }
        let targeting = rules(targetingHostGroup: id)
        if !targeting.isEmpty {
            guard deletingRules else { return false }
            for rule in targeting { deleteRule(rule.id) }
        }
        hostGroups.removeAll { $0.id == id }
        persistHostGroups()
        return true
    }

    public func rules(targetingHostGroup id: UUID) -> [Rule] { rules.filter { $0.condition.server == .group(id) } }

    /// How the list and search name a rule's server.
    func serverText(_ server: ServerMatcher) -> String {
        guard case .group(let id) = server else { return server.phrase }
        return hostGroups.first { $0.id == id }.map { "\($0.name) (\($0.kind.title.lowercased()))" } ?? "Missing host group"
    }

    /// Only entries that mean something, each once, and no more than a group may hold.
    private func cleaned(_ entries: [String]) -> [String] {
        var seen = Set<String>()
        let valid = entries.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { HostGroup.isValid($0) && seen.insert($0).inserted }
        return Array(valid.prefix(HostGroup.maxEntries))
    }

    func persistHostGroups() {
        pushConfiguration()
        guard let data = try? JSONEncoder().encode(hostGroups) else { return }
        persist(.setting(StoreKey.hostGroups, String(decoding: data, as: UTF8.self)))
    }
}
