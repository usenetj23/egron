//
//  AppModel+AttackPatterns.swift
//  EgronUI
//
//  Wires the attack-pattern engine (EgronCore/Alerts/AttackPatterns.swift) into the
//  security feed: every housekeeping pass feeds connections the engine has not seen
//  yet, confirmed patterns become alerts, and — when the user enabled auto-blocking —
//  temporary deny rules that expire with the pattern's TTL.
//

import Foundation
import EgronCore

extension AppModel {
    /// Feeds the attack-pattern engine with connections it has not seen yet and returns
    /// the alerts for the confirmed patterns that are still fresh.
    ///
    /// Each connection is fed exactly once per run (keyed by id): the detectors count
    /// events, so re-feeding the same flow every pass would inflate every burst. The
    /// byte count a pattern sees is therefore the total at first sighting — a long-lived
    /// flow keeps growing afterwards and is under-counted; the engine is a heuristic,
    /// not a meter.
    ///
    /// - Parameters:
    ///   - ignoredKinds/ignoredHosts: the user's alert ignore list, applied the same way
    ///     as in `refreshSecurityIntelligence` (hosts only for host entities).
    func refreshAttackPatterns(now: Date, ignoredKinds: Set<SecurityAlertKind>, ignoredHosts: Set<String>) -> [SecurityAlert] {
        // The policy is baked into the engine, so a settings change means a fresh engine:
        // the learning window resets, which is the honest cost of changing thresholds.
        let policy = AutoBlockPolicy(enabled: settings.attackPatternAutoBlockEnabled,
                                     ttlSeconds: TimeInterval(max(1, settings.attackPatternAutoBlockTTLMinutes)) * 60)
        if patternEngine.policy != policy {
            patternEngine = PatternEngine(policy: policy)
            patternCursors = [:]
        }

        // Drop cursors of flows that left the ledger so the map cannot grow without bound.
        patternCursors = patternCursors.filter { flows[$0.key] != nil }
        // Oldest first: the detectors slide their windows forward in time.
        let window = connections.filter { $0.lastSeen >= now.addingTimeInterval(-86_400) }.reversed()
        for connection in window where AttackPatternGuard.shouldFeed(connection) {
            let (feed, cursor) = PatternFeedCursor.delta(for: connection, previous: patternCursors[connection.id],
                                                         window: patternEngine.window)
            patternCursors[connection.id] = cursor
            if let feed { _ = patternEngine.observe(feed) }
        }

        // Confirmed patterns surface as alerts while they stay fresh; `occurredAt` keeps
        // the evidence timestamp so clearing the feed works like for every other detector.
        let freshCutoff = now.addingTimeInterval(-86_400)
        var alerts: [SecurityAlert] = []
        for pattern in patternEngine.confirmedPatterns where pattern.lastSeen >= freshCutoff {
            let kind = Self.alertKind(for: pattern.kind)
            if ignoredKinds.contains(kind) { continue }
            if kind.entityIsHost, ignoredHosts.contains(pattern.entity) { continue }
            alerts.append(SecurityAlert(kind: kind,
                                        severity: pattern.kind == .bruteForce || pattern.kind == .exfiltrationBurst ? .critical : .warning,
                                        message: "\(pattern.kind.title): \(pattern.detail)",
                                        entity: pattern.entity,
                                        appNames: [],
                                        occurredAt: pattern.lastSeen))
        }

        // Only patterns with evidence inside the TTL earn a block: once a block expired, the
        // same old evidence does not install it again.
        let blockCutoff = now.addingTimeInterval(-policy.ttlSeconds)
        let fresh = Set(patternEngine.confirmedPatterns.filter { $0.lastSeen >= blockCutoff }.map(\.id))
        // A pair the user marked as normal often enough is suppressed everywhere, blocks included.
        installAutoBlocks(for: patternEngine.autoBlockCandidates(now: now).filter {
            fresh.contains("\($0.patternKind.rawValue)|\($0.entity)")
                && !alertFeedback.isSuppressed(kind: Self.alertKind(for: $0.patternKind), entity: $0.entity)
        })
        return alerts
    }

    /// The feed bucket for a pattern kind. `synFlood`/`icmpFlood` have no detector over
    /// flow metadata (the extension cannot see SYN/ICMP flags) and never confirm, but the
    /// switch stays exhaustive; they would bucket next to port scans if they ever did.
    private static func alertKind(for patternKind: ThreatPatternKind) -> SecurityAlertKind {
        switch patternKind {
        case .portScan: .portScan
        case .connectionBurst: .connectionBurst
        case .bruteForce: .bruteForce
        case .exfiltrationBurst: .exfiltrationBurst
        case .synFlood, .icmpFlood: .portScan
        }
    }

    /// Turns auto-block candidates into temporary deny rules. Off unless the user enabled
    /// it in Settings; every rule carries the pattern TTL, so a false positive expires
    /// instead of lingering, and the stable name keeps a re-confirmed pattern from
    /// piling up duplicate rules across passes.
    private func installAutoBlocks(for candidates: [AutoBlockRule]) {
        guard !candidates.isEmpty, let group = defaultGroup else { return }
        for candidate in candidates {
            // The local network, resolvers and time servers are never blocked automatically.
            guard !AttackPatternGuard.isProtected(entity: candidate.entity) else { continue }
            let name = "Auto-block \(candidate.entity) (\(candidate.patternKind.title))"
            guard !rules.contains(where: { $0.name == name }) else { continue }
            // Entities are addresses, which a host matcher never compares against; the
            // patterns are seen on flows in either direction, so the block covers both.
            let server: ServerMatcher = CIDR(candidate.entity).map { .cidr($0) } ?? .host(candidate.entity)
            let rule = Rule(name: name,
                            notes: candidate.reason,
                            action: .deny,
                            condition: RuleCondition(server: server, direction: .both),
                            lifetime: .until(candidate.expiresAt),
                            groupID: group.id)
            addRule(rule)
        }
    }
}