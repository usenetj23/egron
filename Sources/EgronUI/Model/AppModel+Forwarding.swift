import Foundation
import EgronCore

/// The audit log and syslog forwarding. Both record what already happened and never change it.
extension AppModel {
    /// Writes new findings to the audit log and sends them to the syslog server, each once a day at most.
    func recordFindings(_ alerts: [SecurityAlert], now: Date) {
        recordedFindings = recordedFindings.filter { now.timeIntervalSince($0.value) < 86_400 }
        let fresh = alerts.filter { recordedFindings[$0.id] == nil }
        guard !fresh.isEmpty else { return }
        for alert in fresh {
            recordedFindings[alert.id] = now
            auditLog?.append("finding", "\(alert.severity.rawValue) \(alert.id)", at: now)
        }
        guard let target = SyslogTarget(settings.syslogTarget) else { return }
        let host = ProcessInfo.processInfo.hostName
        sendSyslog(target, fresh.map { settings.syslogFormat.message($0, host: host) })
    }

    /// Writes what changed in the rules since the last call. The first call after loading only notes where it starts.
    func auditRules() {
        guard let auditLog, isLoaded else { return }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        struct Enforced: Encodable { let action: RuleAction; let condition: RuleCondition; let lifetime: RuleLifetime; let enabled: Bool }
        let current = Dictionary(rules.map { rule in
            let enforced = Enforced(action: rule.action, condition: rule.condition, lifetime: rule.lifetime, enabled: rule.isEnabled)
            return (rule.id, String(decoding: (try? encoder.encode(enforced)) ?? Data(), as: UTF8.self))
        }, uniquingKeysWith: { first, _ in first })
        defer { auditedRules = current }
        guard let before = auditedRules else { return }
        for (id, detail) in current where before[id] != detail {
            auditLog.append(before[id] == nil ? "rule added" : "rule changed", "\(id.uuidString) \(detail)")
        }
        for (id, detail) in before where current[id] == nil { auditLog.append("rule removed", "\(id.uuidString) \(detail)") }
    }
}
