import Foundation

/// Suggests an answer to a connection prompt, on this Mac only. It learns from the allow and deny rules the user
/// already made (naive Bayes over the app, the domain and the port) and adds what local checks know about the
/// destination. With little to go on it suggests nothing.
public struct ConnectionAdvisor: Sendable {
    public struct Signals: Sendable, Equatable {
        public var threat: ThreatIntelVerdict.Status?
        public var tracker: String?
        public var trackerIsNeeded: Bool
        public var looksGenerated: Bool
        public var isSigned: Bool
        public var isSuspiciousPort: Bool

        public init(threat: ThreatIntelVerdict.Status? = nil, tracker: String? = nil, trackerIsNeeded: Bool = false,
                    looksGenerated: Bool = false, isSigned: Bool = true, isSuspiciousPort: Bool = false) {
            self.threat = threat; self.tracker = tracker; self.trackerIsNeeded = trackerIsNeeded
            self.looksGenerated = looksGenerated; self.isSigned = isSigned; self.isSuspiciousPort = isSuspiciousPort
        }
    }

    public struct Advice: Sendable, Equatable {
        /// `.allow` or `.deny`; nil when there is not enough to suggest either.
        public var recommendation: RuleAction?
        /// 0 (a coin toss) to 1.
        public var confidence: Double
        /// What spoke for the result, strongest first.
        public var reasons: [String]

        /// Nothing to say.
        public static let none = Advice(recommendation: nil, confidence: 0, reasons: [])
    }

    private struct Counts { var allow = 0, deny = 0 }
    private let history: [String: Counts]

    private static let threshold = 0.75
    /// Leaning of a signed app with nothing else known: most prompts are ordinary traffic.
    private static let prior = -0.3

    public init(rules: [Rule]) {
        var history: [String: Counts] = [:]
        for rule in rules where rule.action != .ask && !rule.name.hasPrefix("Auto-block ") {
            var keys: [String] = []
            if case .app(let ref) = rule.condition.app { keys.append(Self.appKey(bundleID: ref.bundleID, path: ref.path, name: ref.name)) }
            switch rule.condition.server {
            case .host(let h): keys.append("domain:\(DomainName.baseDomain(of: h))")
            case .domain(let d): keys.append("domain:\(DomainName.baseDomain(of: d))")
            case .any, .cidr: break
            }
            if case .single(let port) = rule.condition.port { keys.append("port:\(port)") }
            for key in keys {
                var counts = history[key] ?? Counts()
                if rule.action == .deny { counts.deny += 1 } else { counts.allow += 1 }
                history[key] = counts
            }
        }
        self.history = history
    }

    /// The bundle identifier names an app across versions; programs without one go by path.
    private static func appKey(bundleID: String?, path: String?, name: String) -> String {
        "app:\(bundleID ?? path.flatMap { $0.isEmpty ? nil : $0 } ?? name)"
    }

    public func advise(_ request: ConnectionRequest, signals: Signals) -> Advice {
        // Each entry: log-odds towards deny, and the reason to show.
        var evidence: [(Double, String)] = []
        func learned(_ key: String, weight: Double, subject: String) {
            guard let c = history[key], c.allow + c.deny > 0, c.allow != c.deny else { return }
            let odds = log(Double(c.deny + 1) / Double(c.allow + 1)) * weight
            let (times, verb) = c.deny > c.allow ? (c.deny, "denied") : (c.allow, "allowed")
            evidence.append((odds, "You \(verb) \(subject) in \(times) \(times == 1 ? "rule" : "rules")"))
        }
        if let host = request.host, IPAddress(host) == nil {
            let base = DomainName.baseDomain(of: host)
            learned("domain:\(base)", weight: 2, subject: base)
        }
        learned(Self.appKey(bundleID: request.app.bundleID, path: request.app.path, name: request.app.name), weight: 1, subject: request.app.name)
        learned("port:\(request.port)", weight: 0.25, subject: "port \(request.port)")

        switch signals.threat {
        case .malicious: evidence.append((4, "The address has a malicious reputation"))
        case .suspicious: evidence.append((2, "The address has a suspicious reputation"))
        case .clean, .error, nil: break
        }
        if let tracker = signals.tracker {
            if signals.trackerIsNeeded { evidence.append((-0.5, "\(tracker) is a service apps need")) }
            else { evidence.append((1.7, "\(tracker) is a known tracker")) }
        }
        if signals.looksGenerated { evidence.append((1.5, "The host name looks machine generated")) }
        if !signals.isSigned { evidence.append((1.2, "The program is not signed")) }
        if signals.isSuspiciousPort { evidence.append((1.2, "The port is one backdoors have used")) }

        let score = evidence.reduce(Self.prior) { $0 + $1.0 }
        let deny = 1 / (1 + exp(-score))
        let recommendation: RuleAction? = evidence.isEmpty ? nil
            : deny >= Self.threshold ? .deny : (deny <= 1 - Self.threshold ? .allow : nil)
        let sorted = evidence.sorted { abs($0.0) > abs($1.0) }
        return Advice(recommendation: recommendation, confidence: abs(deny - 0.5) * 2, reasons: sorted.map(\.1))
    }
}
