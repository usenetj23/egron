import Foundation
import EgronCore

extension AppModel {
    func detectionPolicy(for kind: SecurityAlertKind) -> DetectionPolicy {
        detectionPolicies[kind.rawValue] ?? DetectionPolicy()
    }

    func setDetectionPolicy(_ policy: DetectionPolicy, for kind: SecurityAlertKind) {
        if policy == DetectionPolicy() { detectionPolicies[kind.rawValue] = nil } else { detectionPolicies[kind.rawValue] = policy }
        if let json = try? JSONEncoder().encode(detectionPolicies) {
            persist(.setting(StoreKey.detectionPolicies, String(decoding: json, as: UTF8.self)))
        }
        refreshSecurityIntelligence()
    }

    func isDetectionEnabled(_ kind: SecurityAlertKind) -> Bool {
        !settings.alertsIgnoredKinds.contains(kind.rawValue)
    }

    func setDetectionEnabled(_ kind: SecurityAlertKind, _ enabled: Bool) {
        updateSettings { s in
            s.alertsIgnoredKinds.removeAll { $0 == kind.rawValue }
            if !enabled { s.alertsIgnoredKinds.append(kind.rawValue) }
        }
        refreshSecurityIntelligence()
    }

    func applyDetectionPriorities(_ findings: [SecurityAlert]) -> [SecurityAlert] {
        guard !detectionPolicies.isEmpty else { return findings }
        return findings.map { finding in
            guard let priority = detectionPolicy(for: finding.kind).priority else { return finding }
            var changed = finding
            changed.severity = priority
            return changed
        }
    }

    /// Carries out the policies for findings not seen before. Each finding is acted on once a day, so a block the
    /// user removes is not put back by the next pass.
    func reactToFindings(_ findings: [SecurityAlert], now: Date) {
        guard !detectionPolicies.isEmpty else { return }
        var handled = handledReactions.filter { $0.value >= now.addingTimeInterval(-86_400) }
        var notify: [SecurityAlert] = [], post: [SecurityAlert] = []
        for finding in findings where handled[finding.id] == nil {
            let policy = detectionPolicy(for: finding.kind)
            guard policy.block != .none || policy.notify || policy.webhook else { continue }
            handled[finding.id] = now
            if policy.block != .none, finding.kind.entityIsHost { block(finding.entity, for: policy.block, now: now) }
            // Critical findings are announced anyway (`actOnNewCriticals`).
            if finding.severity != .critical {
                if policy.notify { notify.append(finding) }
                if policy.webhook { post.append(finding) }
            }
        }
        if handled != handledReactions {
            handledReactions = handled
            if let json = try? JSONEncoder().encode(handled) {
                persist(.setting(StoreKey.handledReactions, String(decoding: json, as: UTF8.self)))
            }
        }
        if !notify.isEmpty { notifyThreats(notify, anySeverity: true) }
        if !post.isEmpty { dispatchWebhooks(for: post, now: now, anySeverity: true) }
    }

    private func block(_ entity: String, for duration: DetectionPolicy.Block, now: Date) {
        guard let server = DetectionPolicy.blockTarget(entity), let group = defaultGroup else { return }
        let condition = RuleCondition(app: .any, server: server, port: .any, transport: .any, direction: .outgoing)
        guard !rules.contains(where: { $0.action == .deny && $0.isEnabled && $0.condition == condition }) else { return }
        addRule(Rule(action: .deny, condition: condition, createdAt: now,
                     lifetime: duration == .day ? .until(now.addingTimeInterval(86_400)) : .forever,
                     groupID: group.id, isUnapproved: true))
    }
}
