import Foundation

// MARK: - Offense history + escalation tiers (policy floors)
//
// Clean-room reading of qaegis' policy floors / tier escalation (Apache-2.0
// fragments — behaviour patterns only, no code): repeat offenses earn longer
// auto-blocks, but two floors keep the response from ever being dialled down —
// the TTL never drops below the base policy TTL, and floor-protected offenses
// (critical patterns, watchlist geo) never step down while they age.

/// One entity's offense history against one detector kind.
public struct PatternOffense: Codable, Sendable, Hashable, Identifiable {
    public var kind: String
    public var entity: String
    public var count: Int
    /// Set when the offense involves a floor-protected target (a critical
    /// pattern kind or watchlist geo): the tier never steps down while the
    /// offense ages, so the response can decay for everyone else but not here.
    public var floorProtected: Bool
    public var firstSeen: Date
    public var lastSeen: Date

    public var id: String { Self.key(kind: kind, entity: entity) }

    public static func key(kind: String, entity: String) -> String { "\(kind)|\(entity)" }

    public init(kind: String, entity: String, count: Int = 1, floorProtected: Bool = false,
                firstSeen: Date, lastSeen: Date) {
        self.kind = kind
        self.entity = entity
        self.count = count
        self.floorProtected = floorProtected
        self.firstSeen = firstSeen
        self.lastSeen = lastSeen
    }
}

/// Escalation parameters.
public struct EscalationPolicy: Codable, Sendable, Hashable {
    /// Offenses older than this no longer escalate at all.
    public var lookback: TimeInterval
    /// Multiplier applied per tier on top of the base block TTL.
    public var escalationFactor: Double
    /// Cap: beyond this a block needs a human, not a loop.
    public var maxTtlSeconds: TimeInterval

    public init(lookback: TimeInterval = 7 * 86_400,
                escalationFactor: Double = 2,
                maxTtlSeconds: TimeInterval = 7 * 86_400) {
        self.lookback = lookback
        self.escalationFactor = escalationFactor
        self.maxTtlSeconds = maxTtlSeconds
    }
}

/// Persisted offense history keyed by "kind|entity".
///
/// The ledger is intentionally dumb: it counts confirmations and derives a
/// tier; deciding whether to block at all stays with the auto-block policy.
public struct OffenseLedger: Codable, Sendable {
    public private(set) var policy: EscalationPolicy
    public private(set) var offenses: [String: PatternOffense] = [:]

    public init(policy: EscalationPolicy = EscalationPolicy()) {
        self.policy = policy
    }

    private enum CodingKeys: String, CodingKey { case policy, offenses }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        policy = try c.decodeIfPresent(EscalationPolicy.self, forKey: .policy) ?? EscalationPolicy()
        offenses = try c.decodeIfPresent([String: PatternOffense].self, forKey: .offenses) ?? [:]
    }

    /// Record one freshly confirmed pattern; returns the updated offense.
    ///
    /// A pattern whose evidence starts no later than the offense's last evidence is
    /// the same incident seen again (a relaunch re-feeds the last 24 hours of flows
    /// to a fresh engine, which confirms it once more): it refreshes the offense but
    /// does not count as a new one, so a restart never raises the tier.
    @discardableResult
    public mutating func record(_ pattern: ThreatPattern, floorProtected: Bool, at date: Date) -> PatternOffense {
        let key = PatternOffense.key(kind: pattern.kind.rawValue, entity: pattern.entity)
        // Base entry starts at 0 — this record is the first offense, not a second one.
        var entry = offenses[key] ?? PatternOffense(kind: pattern.kind.rawValue, entity: pattern.entity,
                                                    count: 0, floorProtected: floorProtected,
                                                    firstSeen: date, lastSeen: date)
        let sameIncident = entry.count > 0 && pattern.firstSeen <= entry.lastSeen
        if !sameIncident { entry.count += 1 }
        entry.lastSeen = max(entry.lastSeen, date)
        // Once protected, always protected for this offense's lifetime.
        entry.floorProtected = entry.floorProtected || floorProtected
        offenses[key] = entry
        return entry
    }

    /// 1-based tier from recent offense history; 0 when nothing is fresh.
    ///
    /// Offenses age in two steps: inside the first half of the lookback window
    /// they count in full, then they step down one tier until they expire.
    /// Floor-protected offenses never step down and never fall below 1.
    public func tier(kind: String, entity: String, at now: Date) -> Int {
        guard let o = offenses[PatternOffense.key(kind: kind, entity: entity)] else { return 0 }
        let age = now.timeIntervalSince(o.lastSeen)
        guard age < policy.lookback else { return 0 }
        let stepped = age >= policy.lookback / 2 && !o.floorProtected ? o.count - 1 : o.count
        return max(o.floorProtected ? 1 : 0, stepped)
    }

    /// Escalated block TTL: base × factor^(tier−1), floored at the base TTL
    /// (escalation only ever lengthens) and capped at `maxTtlSeconds`.
    public func ttl(baseTtl: TimeInterval, tier: Int) -> TimeInterval {
        guard tier > 0 else { return 0 }
        let factor = pow(policy.escalationFactor, Double(tier - 1))
        return min(policy.maxTtlSeconds, max(baseTtl, baseTtl * factor))
    }

    /// Drops offenses not seen within the lookback window. Returns how many were dropped.
    @discardableResult
    public mutating func prune(before cutoff: Date) -> Int {
        let before = offenses.count
        offenses = offenses.filter { $0.value.lastSeen >= cutoff }
        return before - offenses.count
    }

    public var sortedOffenses: [PatternOffense] {
        offenses.values.sorted { ($0.lastSeen, $0.count) > ($1.lastSeen, $1.count) }
    }
}