import AppKit
import EgronCore

extension AppModel {
    /// Blocked means every domain and host rule of the service is present and applies.
    func isServiceBlocked(_ service: InternetService) -> Bool {
        guard group(id: ServiceCatalog.groupID)?.isEnabled == true else { return false }
        let needed = ServiceCatalog.rules(for: service, apps: [], createdAt: .distantPast).map(\.id)
        let enabled = Set(rules.filter { $0.groupID == ServiceCatalog.groupID && $0.isEnabled && $0.action == .deny }.map(\.id))
        return needed.allSatisfy(enabled.contains)
    }

    func setService(_ service: InternetService, blocked: Bool) {
        let ids = ServiceCatalog.ruleIDs(for: service)
        guard blocked else {
            for rule in rules where ids.contains(rule.id) { deleteRule(rule.id) }
            return
        }
        ensureServiceGroup()
        let apps = service.bundleIDs.compactMap { installedServiceApp($0) }
        for rule in ServiceCatalog.rules(for: service, apps: apps, createdAt: clock()) {
            if let existing = self.rule(id: rule.id) {
                if !existing.isEnabled { setRuleEnabled(rule.id, true) }
            } else {
                addRule(rule)
            }
        }
    }

    /// Enabled allow rules that name one of the service's servers and so can still let it through.
    func serviceExceptions(_ service: InternetService) -> Int {
        rules.count { rule in
            guard rule.action == .allow, rule.isEnabled, group(id: rule.groupID)?.isEnabled == true else { return false }
            let name: String
            switch rule.condition.server {
            case .host(let host): name = host
            case .domain(let domain): name = domain
            case .any, .cidr: return false
            }
            return service.hosts.contains(name) || service.domains.contains { name == $0 || name.hasSuffix(".\($0)") }
        }
    }

    /// The group blocked services live in, on and enabled in every profile.
    private func ensureServiceGroup() {
        if group(id: ServiceCatalog.groupID) == nil {
            let g = ServiceCatalog.group(sortOrder: (groups.map(\.sortOrder).max() ?? -1) + 1)
            groups.append(g)
            persist(.groups([g]))
        } else if group(id: ServiceCatalog.groupID)?.isEnabled == false {
            setGroupEnabled(ServiceCatalog.groupID, true)
        }
        for profile in profiles where !profile.enabledGroupIDs.contains(ServiceCatalog.groupID) {
            var changed = profile
            changed.enabledGroupIDs.insert(ServiceCatalog.groupID)
            updateProfile(changed)
        }
    }

    nonisolated static func defaultInstalledApp(bundleID: String) -> AppRef? {
        guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID),
              let executable = Bundle(url: url)?.executableURL else { return nil }
        return AppIdentityResolver().identity(executablePath: executable.path).ref()
    }
}
