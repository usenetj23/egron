import Foundation
import EgronCore

/// Named port lists rules can point at. Kept as one setting, like the host groups.
extension AppModel {
    @discardableResult
    public func addPortGroup(name: String, entries: [String] = []) -> PortGroup {
        let group = PortGroup(name: name, entries: cleanedPorts(entries))
        portGroups.append(group)
        persistPortGroups()
        return group
    }

    public func updatePortGroup(_ group: PortGroup) {
        guard let i = portGroups.firstIndex(where: { $0.id == group.id }) else { return }
        var group = group
        group.entries = cleanedPorts(group.entries)
        guard portGroups[i] != group else { return }
        portGroups[i] = group
        persistPortGroups()
    }

    /// Rules naming the group are deleted with it when `deletingRules` is true; otherwise nothing is deleted while
    /// there are any. A rule left without its group would silently stop applying.
    @discardableResult
    public func deletePortGroup(_ id: UUID, deletingRules: Bool) -> Bool {
        guard portGroups.contains(where: { $0.id == id }) else { return false }
        let targeting = rules(targetingPortGroup: id)
        if !targeting.isEmpty {
            guard deletingRules else { return false }
            for rule in targeting { deleteRule(rule.id) }
        }
        portGroups.removeAll { $0.id == id }
        persistPortGroups()
        return true
    }

    public func rules(targetingPortGroup id: UUID) -> [Rule] { rules.filter { $0.condition.port == .group(id) } }

    /// How the list and search name a rule's port.
    func portText(_ condition: RuleCondition) -> String {
        let base: String
        if case .group(let id) = condition.port {
            base = portGroups.first { $0.id == id }.map { "\($0.name) (port group)" } ?? "Missing port group"
        } else {
            base = condition.port.title
        }
        return condition.transport == .any ? base : "\(base) \(condition.transport.title)"
    }

    /// Only entries that mean something, each once, and no more than a group may hold.
    private func cleanedPorts(_ entries: [String]) -> [String] {
        var seen = Set<String>()
        let valid = entries.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { PortGroup.isValid($0) && seen.insert($0).inserted }
        return Array(valid.prefix(PortGroup.maxEntries))
    }

    func persistPortGroups() {
        pushConfiguration()
        guard let data = try? JSONEncoder().encode(portGroups) else { return }
        persist(.setting(StoreKey.portGroups, String(decoding: data, as: UTF8.self)))
    }
}
