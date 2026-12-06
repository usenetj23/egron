import Foundation

// MARK: - Security audit (port of Wiretap's /security/audit)

public struct AuditRecommendation: Sendable, Codable, Hashable {
    public enum Level: String, Sendable, Codable, Hashable { case high, medium, low }
    public var level: Level
    public var text: String
}

public struct SecurityAudit: Sendable, Codable, Hashable {
    public var score: Int
    public var critical: Int
    public var warning: Int
    public var alertCounts: [SecurityAlertKind: Int]
    public var highRiskHosts: [String]
    public var unresolvedHosts: [String]
    public var cleartextCount: Int
    public var dnsTunnelCount: Int
    public var threatHitCount: Int
    public var activeRules: Int
    public var blockedAttempts: Int
    public var recommendations: [AuditRecommendation]
}

public enum AuditEngine {
    /// Hardening report over the current alert set + live posture, with
    /// Wiretap's exact penalty shape: 100 − min(60, critical·8) − min(20,
    /// warning) − min(10, risky hosts), plus the same plain-language advice.
    public static func evaluate(alerts: [SecurityAlert], connections: [Connection], activeRules: Int, now: Date = Date()) -> SecurityAudit {
        var counts: [SecurityAlertKind: Int] = [:]
        for a in alerts { counts[a.kind, default: 0] += 1 }
        let critical = alerts.filter { $0.severity == .critical }.count
        let warning = alerts.filter { $0.severity == .warning }.count

        let risky = Set(connections.compactMap { c -> String? in
            guard let cc = c.endpoint.geo?.countryCode, SecurityAlertEngine.watchlistCountries.contains(cc),
                  c.endpoint.onLocalSubnet != true, c.endpoint.geo?.isLocal != true else { return nil }
            return c.endpoint.displayHost
        }).sorted()
        let unresolved = Set(connections.compactMap { c -> String? in
            guard c.direction == .outgoing, c.endpoint.host == nil, c.endpoint.geo?.isLocal != true,
                  c.endpoint.onLocalSubnet != true, !c.endpoint.ip.isEmpty else { return nil }
            return c.endpoint.ip
        }).sorted()

        let blockedAttempts = connections.filter(\.isDenied).reduce(0) { $0 + $1.connectionCount }
        let cleartext = counts[.cleartext, default: 0]
        let tunnels = counts[.dnsTunnel, default: 0]
        let threat = counts[.threatHit, default: 0]

        var score = 100 - min(60, critical * 8) - min(20, warning) - min(10, risky.count)
        score = max(0, score)

        var recs: [AuditRecommendation] = []
        if cleartext > 0 {
            recs.append(.init(level: .high, text: "Plain-text traffic on unencrypted ports: prefer HTTPS or block the destination."))
        }
        if tunnels > 0 {
            recs.append(.init(level: .high, text: "Possible DNS tunnelling: inspect the flagged application and consider blocking it."))
        }
        if threat > 0 {
            recs.append(.init(level: .high, text: "Threat intelligence flagged hosts: add block rules for the reported addresses."))
        }
        if counts[.beacon, default: 0] > 0 {
            recs.append(.init(level: .medium, text: "Regular-interval connections (beaconing) observed: review the flagged application before trusting it."))
        }
        if !risky.isEmpty {
            recs.append(.init(level: .medium, text: "Connections to high-risk countries observed: verify they match expected services."))
        }
        if activeRules == 0 {
            recs.append(.init(level: .low, text: "No rules configured: create one from any connection row to harden egress."))
        }
        if unresolved.count > 20 {
            recs.append(.init(level: .low, text: "Many contacts have no resolved domain: the offline GeoIP data may be incomplete."))
        }

        return SecurityAudit(score: score, critical: critical, warning: warning, alertCounts: counts,
                             highRiskHosts: risky, unresolvedHosts: Array(unresolved.prefix(50)),
                             cleartextCount: cleartext, dnsTunnelCount: tunnels, threatHitCount: threat,
                             activeRules: activeRules, blockedAttempts: blockedAttempts, recommendations: recs)
    }
}

// MARK: - Privacy score (port of Wiretap's frontend/src/scoring/privacy.js)

public struct PrivacyScore: Sendable, Codable, Hashable {
    /// Where the evidence for a factor can be looked at and acted on.
    public enum Source: String, Sendable, Codable, Hashable {
        case trackers, beaconing, suspiciousPorts, criticalAlerts, warnings, encryptedTraffic
    }

    public struct Factor: Sendable, Codable, Hashable {
        public var text: String
        public var penalty: Int
        public var bad: Bool
        public var source: Source?
        /// How the penalty comes about, in a sentence.
        public var rule: String
        /// A few of the hosts or findings behind it.
        public var examples: [String]

        public init(text: String, penalty: Int, bad: Bool, source: Source? = nil, rule: String = "", examples: [String] = []) {
            self.text = text; self.penalty = penalty; self.bad = bad; self.source = source; self.rule = rule; self.examples = examples
        }
    }
    public var score: Int
    public var grade: String
    public var label: String
    public var factors: [Factor]
}

public enum PrivacyScoreEngine {
    /// Wiretap splits trackers (classifier) from ad-network orgs (ASN/org
    /// substrings). Egron has hostnames, so the org list is kept verbatim and
    /// the tracker tier uses the dedicated tracking/ad-serving domains.
    static let adOrgs = [
        "google", "doubleclick", "facebook", "meta", "amazon ads", "amazon advertising",
        "twitter", "tiktok", "snap", "pinterest", "taboola", "outbrain", "criteo",
        "appnexus", "pubmatic", "openx", "rubicon", "sharethrough", "index exchange",
    ]
    static let trackingTokens = [
        "doubleclick", "googlesyndication", "googleadservices", "google-analytics",
        "googletagmanager", "adservice.google", "criteo", "taboola", "outbrain",
        "appnexus", "pubmatic", "openx", "rubicon", "sharethrough", "indexexchange",
        "scorecardresearch", "quantserve", "mixpanel", "segment.", "amplitude",
        "hotjar", "branch.io", "appsflyer", "adjust.", "facebook.net", "analytics",
    ]

    public static func isAdHost(_ host: String) -> Bool {
        let lower = host.lowercased()
        return adOrgs.contains { lower.contains($0) }
    }

    static func isTrackingHost(_ host: String) -> Bool {
        let lower = host.lowercased()
        return trackingTokens.contains { lower.contains($0) }
    }

    /// Same shape as Wiretap: start at 100, subtract per-signal penalties with
    /// the same caps, list good factors, map to a letter grade.
    public static func evaluate(connections: [Connection], alerts: [SecurityAlert],
                                resolvedHosts: [String: String] = [:]) -> PrivacyScore {
        func isLocal(_ c: Connection) -> Bool {
            c.endpoint.geo?.isLocal == true || c.endpoint.onLocalSubnet == true
        }
        func name(of c: Connection) -> String? {
            c.endpoint.host ?? resolvedHosts[c.endpoint.ip].flatMap { $0.isEmpty ? nil : $0 }
        }
        let ext = connections.filter { $0.direction == .outgoing && !isLocal($0) }
        let totalBytes = ext.reduce(UInt64(0)) { $0 + $1.bytesSent + $1.bytesReceived }

        var trackerHosts: Set<String> = [], adHosts: Set<String> = [], trackerBytes: UInt64 = 0
        for c in ext {
            let host = c.endpoint.displayHost
            guard let n = name(of: c) else { continue }
            if isTrackingHost(n) {
                if trackerHosts.insert(host).inserted { trackerBytes += c.bytesSent + c.bytesReceived }
            }
            if isAdHost(n) { adHosts.insert(host) }
        }

        let beaconCount = alerts.filter { $0.kind == .beacon }.count
        let suspPortCount = alerts.filter { $0.kind == .suspiciousPort }.count
        let criticalCount = alerts.filter { $0.severity == .critical }.count
        let warningCount = alerts.filter { $0.severity == .warning }.count

        var score = 100
        var factors: [PrivacyScore.Factor] = []

        if !trackerHosts.isEmpty {
            let p = min(trackerHosts.count * 4, 28)
            score -= p
            factors.append(.init(text: "\(trackerHosts.count) ad/tracking network\(trackerHosts.count == 1 ? "" : "s") contacted", penalty: p, bad: true,
                                 source: .trackers, rule: "4 points per tracking host, at most 28.", examples: Array(trackerHosts.sorted().prefix(8))))
        }
        if totalBytes > 0 && trackerBytes > 0 {
            let pct = Double(trackerBytes) / Double(totalBytes) * 100
            if pct > 3 {
                let p = min(Int(pct) / 3, 15)
                score -= p
                factors.append(.init(text: "\(Int(pct))% of traffic went to ad/tracking hosts", penalty: p, bad: true,
                                     source: .trackers, rule: "1 point per 3% of outgoing traffic to tracking hosts above 3%, at most 15.", examples: Array(trackerHosts.sorted().prefix(8))))
            }
        }
        if adHosts.count > trackerHosts.count {
            let extra = adHosts.count - trackerHosts.count
            let p = min(extra * 3, 12)
            score -= p
            factors.append(.init(text: "\(adHosts.count) ad-network host\(adHosts.count == 1 ? "" : "s")", penalty: p, bad: true,
                                 source: .trackers, rule: "3 points per ad-network host beyond the tracking hosts, at most 12.", examples: Array(adHosts.sorted().prefix(8))))
        }
        if beaconCount > 0 {
            let p = min(beaconCount * 12, 24)
            score -= p
            factors.append(.init(text: "\(beaconCount) beaconing destination\(beaconCount == 1 ? "" : "s")", penalty: p, bad: true,
                                 source: .beaconing, rule: "12 points per beaconing destination, at most 24.", examples: Array(alerts.filter { $0.kind == .beacon }.map(\.entity).prefix(8))))
        }
        if suspPortCount > 0 {
            let p = min(suspPortCount * 7, 18)
            score -= p
            factors.append(.init(text: "\(suspPortCount) suspicious-port contact\(suspPortCount == 1 ? "" : "s")", penalty: p, bad: true,
                                 source: .suspiciousPorts, rule: "7 points per suspicious-port contact, at most 18.", examples: Array(alerts.filter { $0.kind == .suspiciousPort }.map(\.entity).prefix(8))))
        }
        if criticalCount > 0 {
            let p = min(criticalCount * 10, 20)
            score -= p
            factors.append(.init(text: "\(criticalCount) critical alert\(criticalCount == 1 ? "" : "s")", penalty: p, bad: true,
                                 source: .criticalAlerts, rule: "10 points per critical alert, at most 20.", examples: Array(alerts.filter { $0.severity == .critical }.map(\.message).prefix(8))))
        }
        if warningCount > 5 {
            let p = min((warningCount - 5) * 2, 10)
            score -= p
            factors.append(.init(text: "\(warningCount) warnings", penalty: p, bad: true,
                                 source: .warnings, rule: "2 points per warning beyond the first 5, at most 10.", examples: Array(alerts.filter { $0.severity == .warning }.map(\.message).prefix(8))))
        }

        // Positive signals: encrypted share of traffic and a clean tracker ledger.
        let secureBytes = ext.filter { [443, 8443].contains(Int($0.endpoint.port)) }
            .reduce(UInt64(0)) { $0 + $1.bytesSent + $1.bytesReceived }
        if totalBytes > 0 && Double(secureBytes) / Double(totalBytes) > 0.7 {
            factors.append(.init(text: "\(Int(Double(secureBytes) / Double(totalBytes) * 100))% of traffic on HTTPS ports", penalty: 0, bad: false,
                                 source: .encryptedTraffic, rule: "Shown when more than 70% of outgoing traffic uses ports 443 or 8443. It does not add points."))
        }
        if !ext.isEmpty && trackerHosts.isEmpty {
            factors.append(.init(text: "No ad or tracking networks contacted", penalty: 0, bad: false, source: .trackers,
                                 rule: "No outgoing connection went to a known ad or tracking host."))
        }

        score = max(0, min(100, score))
        let grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : "F"
        let label = score >= 80 ? "Excellent" : score >= 60 ? "Good" : score >= 40 ? "Average" : score >= 20 ? "Weak" : "Critical"
        return PrivacyScore(score: score, grade: grade, label: label, factors: factors)
    }
}
