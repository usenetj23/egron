import Foundation
import EgronCore

/// Runs what rules do besides deciding. This happens in the app, for connections it sees while it is open.
extension AppModel {
    /// A short capture, so one match cannot record for long.
    private static let captureSeconds = 30
    private static let alertInterval: TimeInterval = 60
    /// macOS asks for an administrator password for every capture, so one server is not captured again for a while.
    private static let captureInterval: TimeInterval = 3600

    func runExtras(for c: Connection) {
        // Nothing to build or evaluate for the usual rule set, which has no extras.
        guard rules.contains(where: { $0.extras?.isEmpty == false }) else { return }
        let request = ConnectionRequest(app: c.app, endpoint: c.endpoint, direction: c.direction, interface: c.interface)
        let configuration = engineConfiguration
        let engine = (evaluator as? CachedRuleEvaluator)?.engine(for: configuration) ?? RuleEngine(configuration)
        for rule in engine.extraRules(for: request, now: clock()) {
            guard let extras = rule.extras else { continue }
            // The deciding rule is counted with the verdict; a rule that only continues is counted here.
            if rule.action == .pass { countMatch(of: rule.id, at: c.lastSeen) }
            if let id = extras.hostGroupID { addServer(of: c, toHostGroup: id) }
            if let id = extras.appGroupID { addApp(of: c, toGroup: id) }
            if extras.alert { postAlert(for: rule, connection: c) }
            if extras.capture { capture(c, for: rule) }
        }
    }

    private func addServer(of c: Connection, toHostGroup id: UUID) {
        guard var group = hostGroups.first(where: { $0.id == id }), group.kind == .group, group.entries.count < HostGroup.maxEntries else { return }
        // An incoming caller's name is whatever its own DNS says, so only its address is taken.
        let entry = (c.direction == .incoming ? c.endpoint.ip : c.endpoint.host ?? c.endpoint.ip).lowercased()
        guard IPAddress(entry)?.isLoopback != true, !group.entries.contains(entry), HostGroup.isValid(entry) else { return }
        group.entries.append(entry)
        updateHostGroup(group)
    }

    private func addApp(of c: Connection, toGroup id: UUID) {
        guard var group = appGroups.first(where: { $0.id == id }), !group.contains(c.app) else { return }
        group.members.append(c.app.ref())
        updateAppGroup(group)
    }

    private func postAlert(for rule: Rule, connection c: Connection) {
        guard isDue("alert|\(rule.id)|\(c.app.name)|\(c.endpoint.displayHost)", every: Self.alertInterval) else { return }
        SystemNotifier.post(title: ruleTitle(rule), body: "\(c.app.name): \(c.endpoint.displayHost), port \(c.servicePort)", category: "threat")
    }

    private func capture(_ c: Connection, for rule: Rule) {
        // One capture runs at a time; a match while one runs is let go rather than queued.
        guard captures.activeID == nil, !c.endpoint.ip.isEmpty,
              isDue("capture|\(rule.id)|\(c.endpoint.ip)", every: Self.captureInterval) else { return }
        let spec = CaptureSpec(seconds: Self.captureSeconds, hosts: .init(values: c.endpoint.ip))
        do { try captures.start(spec) }
        catch { lastError = ModelError(title: "Can’t capture \(c.endpoint.displayHost)", message: error.localizedDescription) }
    }

    private func isDue(_ key: String, every interval: TimeInterval) -> Bool {
        let now = clock()
        if let last = extraRuns[key], now.timeIntervalSince(last) < interval { return false }
        extraRuns[key] = now
        return true
    }
}
