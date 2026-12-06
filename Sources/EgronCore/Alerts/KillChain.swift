import Foundation

// MARK: - Kill-chain correlator
//
// Port of Wiretap's backend/detection/killchain.py. One weak signal is noise;
// three DIFFERENT signal families hitting the same entity inside a short
// sliding window is an attack unfolding. The correlator keeps, per entity
// (process preferred over host/IP — post-2015 malware lives in processes,
// not hosts), a sliding window of distinct signal families; when the
// diversity threshold is reached it emits ONE critical composite alert that
// names the whole chain with a human-readable timeline (Wiretap's UI dumped
// raw chain objects — here the timeline is rendered into the message itself).
// It never invents severity: it REQUIRES multiple independent detector
// families to have fired, so false-positive amplification is structurally
// bounded.

public extension SecurityAlertKind {
    /// Egron's kill-chain signal families — our mapping (documented here on
    /// purpose). Wiretap groups detector types into families so that three
    /// alerts from the same class never count as a chain; Egron has fewer
    /// detector kinds, so the taxonomy is narrower:
    ///
    ///   c2:        beacon, dga, threatHit, mlAnomaly
    ///   exfil:     uploadSpike
    ///   dns:       dnsTunnel
    ///   recon:     portScan, suspiciousPort
    ///   transport: cleartext
    ///   denial:    repeatedBlock
    ///
    /// `newHost` and `watchlistHit` deliberately map to NO family — noise and
    /// geo-context respectively — and never count toward a chain. The
    /// `default:` branch keeps this forward-compatible when new kinds
    /// (including `killchain` itself) land in the taxonomy.
    var killChainFamily: String? {
        switch self {
        case .beacon, .dga, .threatHit, .mlAnomaly: "c2"
        case .uploadSpike: "exfil"
        case .dnsTunnel: "dns"
        case .portScan, .suspiciousPort: "recon"
        case .cleartext: "transport"
        case .repeatedBlock: "denial"
        case .newHost, .watchlistHit: nil
        default: nil
        }
    }
}

// MARK: - Result

/// A fired kill chain, kind-agnostic. `KillChainCorrelator.observe` turns it
/// into a `SecurityAlert` once the taxonomy carries a `killchain` kind;
/// until then callers can render it directly or attach any kind themselves.
public struct KillChainResult: Sendable, Codable, Hashable {
    /// Correlator entity key: `proc:<lowercased app>`, `host:<name>` or `ip:<addr>`.
    public let entityKey: String
    /// Display entity — the key minus its type prefix (Wiretap's split).
    public let entity: String
    /// Sorted distinct families that made up the chain.
    public let families: [String]
    /// Chronological chain steps (Wiretap consumed the window on fire — so do we).
    public let steps: [KillChainCorrelator.ChainStep]
    /// Multi-line, UI-ready: Wiretap-style summary + one readable step per line.
    public let message: String
    public let firedAt: Date

    public init(entityKey: String, entity: String, families: [String],
                steps: [KillChainCorrelator.ChainStep], message: String, firedAt: Date) {
        self.entityKey = entityKey; self.entity = entity; self.families = families
        self.steps = steps; self.message = message; self.firedAt = firedAt
    }

    /// Materialise as a `SecurityAlert` once `SecurityAlertKind` has a
    /// `killchain` case (severity is always critical, Wiretap parity).
    public func alert(kind: SecurityAlertKind) -> SecurityAlert {
        SecurityAlert(kind: kind, severity: .critical, message: message,
                      entity: entity, appNames: [], occurredAt: firedAt)
    }
}

// MARK: - Correlator

/// Sliding-window correlator. Feed every alert via `observe(_:`/`observeChain(_:`;
/// emits at most one composite chain per entity per cooldown. Wiretap's
/// defaults: 15 min window, 3 distinct families, 1 h cooldown per entity.
public struct KillChainCorrelator: Sendable {
    /// One event in an entity's window — Wiretap's (ts, family, type, message) tuple.
    public struct ChainStep: Sendable, Codable, Hashable {
        public var at: Date
        public var family: String
        public var kind: SecurityAlertKind
        public var message: String

        public init(at: Date, family: String, kind: SecurityAlertKind, message: String) {
            self.at = at; self.family = family; self.kind = kind; self.message = message
        }
    }

    public var window: TimeInterval
    public var threshold: Int
    public var cooldown: TimeInterval
    /// Wiretap's `enabled` kill switch.
    public var enabled: Bool

    private var events: [String: [ChainStep]] = [:]
    private var lastFired: [String: Date] = [:]

    /// RawValue of the taxonomy kind the composite alert should carry.
    static let chainKindRawValue = "killchain"

    public init(window: TimeInterval = 900, threshold: Int = 3, cooldown: TimeInterval = 3600) {
        self.window = window; self.threshold = threshold; self.cooldown = cooldown
        self.enabled = true
    }

    /// Entities currently tracked (Wiretap's `entities_tracked` — keys stay
    /// tracked after a fire, the window list is just consumed).
    public var trackedEntities: Int { events.count }
    /// Entities that have fired a chain (Wiretap's `chains_fired`).
    public var chainsFired: Int { lastFired.count }

    /// Wiretap's entity_key: process wins over host/IP ("malware lives in
    /// processes, not hosts"). Egron equivalent: first appNames entry, else
    /// the alert entity itself when it looks like a host/IP.
    public static func entityKey(for alert: SecurityAlert) -> String? {
        if let app = alert.appNames.first?.trimmingCharacters(in: .whitespacesAndNewlines), !app.isEmpty {
            return "proc:\(app.lowercased())"
        }
        let host = alert.entity.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty else { return nil }
        return IPAddress(host) != nil ? "ip:\(host)" : "host:\(host)"
    }

    /// Feed one alert. Returns the composite critical alert once the entity
    /// crosses the diversity threshold — but only once `SecurityAlertKind`
    /// actually carries a `killchain` case. Until the taxonomy lands that
    /// case, use `observeChain(_:now:)`, which fires identically and returns
    /// the kind-agnostic `KillChainResult` (the chain is consumed and the
    /// cooldown recorded either way).
    public mutating func observe(_ alert: SecurityAlert, now: Date) -> SecurityAlert? {
        guard let result = observeChain(alert, now: now),
              let kind = SecurityAlertKind(rawValue: Self.chainKindRawValue) else { return nil }
        return result.alert(kind: kind)
    }

    /// Kind-agnostic core — Wiretap `KillChain.observe` ported exactly.
    public mutating func observeChain(_ alert: SecurityAlert, now: Date) -> KillChainResult? {
        guard enabled, let family = alert.kind.killChainFamily else { return nil }
        guard let key = Self.entityKey(for: alert) else { return nil }

        // Wiretap stores message[:120].
        var steps = events[key] ?? []
        steps.append(ChainStep(at: alert.occurredAt, family: family, kind: alert.kind,
                               message: String(alert.message.prefix(120))))
        // Window GC — events strictly older than the cutoff are dropped.
        let cutoff = now.addingTimeInterval(-window)
        steps = steps.filter { $0.at > cutoff }
        events[key] = steps

        let families = Array(Set(steps.map(\.family))).sorted()
        guard families.count >= threshold else { return nil }
        if let fired = lastFired[key], now.timeIntervalSince(fired) < cooldown { return nil }
        lastFired[key] = now

        // Wiretap sorts the (ts, family, type, message) tuples.
        let timeline = steps.sorted {
            if $0.at != $1.at { return $0.at < $1.at }
            if $0.family != $1.family { return $0.family < $1.family }
            if $0.kind != $1.kind { return $0.kind.rawValue < $1.kind.rawValue }
            return $0.message < $1.message
        }
        events[key] = [] // chain consumed

        // Wiretap display entity = key.split(":", 1)[1].
        let display = String(key.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false).last ?? Substring(key))
        return KillChainResult(entityKey: key, entity: display, families: families,
                               steps: timeline,
                               message: Self.renderMessage(entity: display, families: families,
                                                            window: window, timeline: timeline),
                               firedAt: now)
    }

    /// Wiretap-style summary plus the human-readable timeline Wiretap's UI
    /// never rendered: one `HH:mm  family/kind — message` line per step.
    static func renderMessage(entity: String, families: [String], window: TimeInterval, timeline: [ChainStep]) -> String {
        var lines = ["Correlated attack chain on \(entity): \(families.count) independent "
                   + "signal families (\(families.joined(separator: ", "))) inside \(Int(window / 60)) min "
                   + "(treat as an active incident)"]
        let clock = DateFormatter()
        clock.locale = Locale(identifier: "en_US_POSIX")
        clock.dateFormat = "HH:mm"
        for step in timeline {
            let msg = step.message.count > 80 ? String(step.message.prefix(80)) + "…" : step.message
            lines.append("\(clock.string(from: step.at))  \(step.family)/\(step.kind.title): \(msg)")
        }
        return lines.joined(separator: "\n")
    }
}
