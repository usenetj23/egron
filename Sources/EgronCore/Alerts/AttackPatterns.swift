import Foundation

// Attack-pattern heuristics: port scans, connection bursts, credential
// brute force and exfiltration bursts detected from flow metadata alone, plus
// an auto-block rule model with TTLs that the UI or a background job can apply.
//
// Feature ideas (taxonomy + detection style) adapted — not copied — from two
// MIT-licensed projects:
//   * SbusisoTech/allben-ngfw-ml-firewall — the attack-pattern taxonomy
//     (port scan / flood / brute force / exfiltration) and sliding-window
//     threshold detection.
//   * Aakash02A/AI-Powered-Stateful-Personal-Firewall — auto-block rules with
//     TTLs that expire instead of silently rotting in the rule store.
// All Swift here is original; neither project's code is vendored.
//
// Why neutral types instead of SecurityAlert: the Egron network extension only
// ever sees flow metadata (endpoint, ports, byte counts, direction,
// timestamps), so these detectors are deliberately conservative. `ThreatPattern`
// is a neutral struct the UI layer maps onto whatever alert surface it owns —
// this module never mints alerts or installs rules itself.

// MARK: - Pattern kinds

/// What kind of attack a `ThreatPattern` describes.
public enum ThreatPatternKind: String, Sendable, Codable, CaseIterable, Hashable, Identifiable {
    case portScan
    case synFlood
    case icmpFlood
    case connectionBurst
    case bruteForce
    case exfiltrationBurst

    public var id: String { rawValue }

    /// Human-readable name for alert text and the UI.
    public var title: String {
        switch self {
        case .portScan: "Port scan"
        case .synFlood: "SYN flood"
        case .icmpFlood: "ICMP flood"
        case .connectionBurst: "Connection burst"
        case .bruteForce: "Brute force"
        case .exfiltrationBurst: "Exfiltration burst"
        }
    }

    /// True when a detector in this file can fire on flow metadata alone —
    /// which is all the Egron network extension sees.
    ///
    /// `.synFlood` and `.icmpFlood` need per-packet visibility (SYN-without-ACK
    /// ratios, ICMP echo rates) that connection records cannot express, so no
    /// detector exists for them. The cases stay in the taxonomy so the public
    /// surface is stable when a packet-level detector ever arrives, and so
    /// parents mapping patterns to alerts see the full picture.
    public var isDetectableFromFlows: Bool {
        switch self {
        case .portScan, .connectionBurst, .bruteForce, .exfiltrationBurst: true
        case .synFlood, .icmpFlood: false
        }
    }
}

// MARK: - Threat pattern

/// One detected attack pattern against one remote entity.
///
/// `occurrences` is the number of qualifying events currently supporting the
/// pattern inside the detection window — distinct destination ports for a
/// scan, connection events for a burst, attempts for brute force, outbound
/// chunks for exfiltration. Patterns are re-evaluated per observation and
/// reflect live window state, never accumulated history.
public struct ThreatPattern: Sendable, Codable, Hashable, Identifiable {
    public var kind: ThreatPatternKind
    /// Remote IP (or host) the pattern was observed against — the entity an
    /// auto-block rule would target.
    public var entity: String
    /// Human-readable evidence summary.
    public var detail: String
    public var firstSeen: Date
    public var lastSeen: Date
    public var occurrences: Int

    /// Stable identity: one pattern per (kind, entity) pair.
    public var id: String { "\(kind.rawValue)|\(entity)" }

    public init(kind: ThreatPatternKind, entity: String, detail: String,
                firstSeen: Date, lastSeen: Date, occurrences: Int) {
        self.kind = kind
        self.entity = entity
        self.detail = detail
        self.firstSeen = firstSeen
        self.lastSeen = lastSeen
        self.occurrences = occurrences
    }
}

// MARK: - Feed

/// One neutral observation handed to the detectors. Deliberately primitive —
/// no `Connection`, no `Endpoint` — so the detectors stay pure and testable
/// without the engine's models.
public struct PatternFeed: Sendable, Codable, Hashable {
    /// Remote endpoint address the event is about.
    public var ip: String
    /// Local port, when the source knows it. Optional: flow records from the
    /// extension often don't carry it.
    public var localPort: UInt16?
    public var remotePort: UInt16
    /// Bytes this Mac SENT in this event. Received bytes never count: a download is
    /// not data leaving the machine.
    public var bytes: UInt64
    public var direction: TrafficDirection
    public var timestamp: Date
    /// Connections this event stands for. An aggregated flow record can carry many
    /// connections in one observation; 0 means only bytes moved.
    public var count: Int

    public init(ip: String, localPort: UInt16? = nil, remotePort: UInt16,
                bytes: UInt64, direction: TrafficDirection, timestamp: Date, count: Int = 1) {
        self.ip = ip
        self.localPort = localPort
        self.remotePort = remotePort
        self.bytes = bytes
        self.direction = direction
        self.timestamp = timestamp
        self.count = max(0, count)
    }

    /// Map an engine flow record onto the neutral feed shape: one connection and the
    /// bytes it sent.
    public init(_ connection: Connection) {
        self.init(ip: connection.endpoint.ip,
                  localPort: nil,
                  remotePort: connection.endpoint.port,
                  bytes: connection.bytesSent,
                  direction: connection.direction,
                  timestamp: connection.lastSeen)
    }
}

// MARK: - Feed cursor

/// Turns successive snapshots of one aggregated flow record into the traffic it gained
/// in between, so a record is counted by what it did, not once per id.
public struct PatternFeedCursor: Sendable, Hashable {
    public var count: Int
    public var bytesSent: UInt64

    public init(count: Int, bytesSent: UInt64) {
        self.count = count
        self.bytesSent = bytesSent
    }

    /// The feed for what `connection` gained since `previous` (nil when nothing moved) and
    /// the cursor to keep. On first sighting the record's totals only count when its whole
    /// lifetime fits inside `window`; an older record contributes one connection and no
    /// bytes, because its totals are spread over a span no detector window covers. A record
    /// whose counters went backwards is re-seeded without contributing anything.
    public static func delta(for connection: Connection, previous: PatternFeedCursor?,
                             window: TimeInterval) -> (feed: PatternFeed?, cursor: PatternFeedCursor) {
        let cursor = PatternFeedCursor(count: connection.connectionCount, bytesSent: connection.bytesSent)
        let count: Int
        let bytes: UInt64
        if let previous {
            guard connection.connectionCount >= previous.count, connection.bytesSent >= previous.bytesSent else {
                return (nil, cursor)
            }
            count = connection.connectionCount - previous.count
            bytes = connection.bytesSent - previous.bytesSent
        } else if connection.lastSeen.timeIntervalSince(connection.firstSeen) <= window {
            count = max(1, connection.connectionCount)
            bytes = connection.bytesSent
        } else {
            count = 1
            bytes = 0
        }
        guard count > 0 || bytes > 0 else { return (nil, cursor) }
        let feed = PatternFeed(ip: connection.endpoint.ip, remotePort: connection.endpoint.port, bytes: bytes,
                               direction: connection.direction, timestamp: connection.lastSeen, count: count)
        return (feed, cursor)
    }
}

// MARK: - Protected targets

/// Destinations the attack-pattern layer never feeds on and never blocks: the local
/// network (loopback, link-local, private ranges, multicast, broadcast), well-known
/// public resolvers and time servers, and resolver/time ports. Blocking any of them
/// would cut the Mac off its own network or name resolution.
public enum AttackPatternGuard {
    /// True when an auto-block against `entity` must never be installed.
    public static func isProtected(entity: String) -> Bool {
        let trimmed = entity.trimmingCharacters(in: .whitespaces)
        if trimmed.isEmpty { return true }
        if SecurityAlertEngine.beaconWhitelist.contains(trimmed) { return true }
        if let address = IPAddress(trimmed), address.isLocalNetwork { return true }
        return false
    }

    /// True when a flow may be fed to the pattern detectors.
    public static func shouldFeed(_ connection: Connection) -> Bool {
        let endpoint = connection.endpoint
        if endpoint.geo?.isLocal == true || endpoint.onLocalSubnet == true { return false }
        if SecurityAlertEngine.resolverPorts.contains(endpoint.port) { return false }
        return !isProtected(entity: endpoint.ip)
    }
}

// MARK: - Window

/// A small sliding window of feeds that BOTH prunes by age AND caps the stored
/// count, so no detector can grow memory without bound no matter the event
/// rate. Window pruning alone cannot bound a flood that fits inside one
/// window; the cap drops the oldest events past `maxStored` and makes the
/// detectors fail open under extreme load, which is the right trade for a
/// heuristic layer.
struct PatternEventWindow: Sendable {
    let window: TimeInterval
    let maxStored: Int
    private(set) var events: [PatternFeed] = []

    init(window: TimeInterval, maxStored: Int) {
        self.window = window
        self.maxStored = maxStored
    }

    mutating func record(_ feed: PatternFeed, now: Date) {
        events.append(feed)
        prune(now: now)
        if events.count > maxStored {
            events.removeFirst(events.count - maxStored)
        }
    }

    /// Drop events older than `window` seconds before `now`.
    mutating func prune(now: Date) {
        let cutoff = now.addingTimeInterval(-window)
        events.removeAll { $0.timestamp < cutoff }
    }

    mutating func clear() {
        events.removeAll()
    }
}

// MARK: - Detectors
//
// Every detector is a value type with an explicit `now:` on each observation:
// hermetic tests drive time directly, and nothing reads the wall clock.

/// Flags one remote IP probing many distinct destination ports in a short
/// window — the fingerprint of a service-discovery scan. Repeated hits on the
/// same port do NOT increase the distinct count, so a chatty client talking to
/// one service never trips it.
///
/// Default: 12 distinct destination ports within 60 s.
public struct PortScanDetector: Sendable {
    public static let defaultWindow: TimeInterval = 60
    public static let defaultMinDistinctPorts = 12
    public static let defaultMaxStoredEvents = 4_096

    public let window: TimeInterval
    public let minDistinctPorts: Int
    private var events: PatternEventWindow

    public init(window: TimeInterval = PortScanDetector.defaultWindow,
                minDistinctPorts: Int = PortScanDetector.defaultMinDistinctPorts,
                maxStoredEvents: Int = PortScanDetector.defaultMaxStoredEvents) {
        self.window = window
        self.minDistinctPorts = minDistinctPorts
        self.events = PatternEventWindow(window: window, maxStored: maxStoredEvents)
    }

    /// Returns the scan pattern for `ip` once its distinct-port count inside
    /// the window reaches `minDistinctPorts`, else nil.
    public mutating func observe(ip: String, remotePort: UInt16, now: Date, count: Int = 1) -> ThreatPattern? {
        guard count > 0 else { return nil }
        let feed = PatternFeed(ip: ip, remotePort: remotePort, bytes: 0,
                               direction: .outgoing, timestamp: now, count: count)
        events.record(feed, now: now)
        // Events newer than `now` belong to a later window, not to this one.
        let mine = events.events.filter { $0.ip == ip && $0.timestamp <= now }
        let ports = Set(mine.map(\.remotePort))
        guard ports.count >= minDistinctPorts else { return nil }
        return ThreatPattern(
            kind: .portScan,
            entity: ip,
            detail: "\(ports.count) distinct destination ports probed from \(ip) within \(Int(window))s",
            firstSeen: mine.map(\.timestamp).min() ?? now,
            lastSeen: mine.map(\.timestamp).max() ?? now,
            occurrences: ports.count)
    }

    /// Forget all history (tests, or an operator clearing the detector).
    public mutating func reset() {
        events.clear()
    }
}

/// Flags one remote IP opening an abnormal number of connections in a short
/// window — the shape of a flood or an aggressive crawler. Counts events, not
/// bytes, so a flood of tiny connections is caught just as well as a torrent.
///
/// Default: 100 connections within 60 s.
public struct ConnectionBurstDetector: Sendable {
    public static let defaultWindow: TimeInterval = 60
    public static let defaultMinConnections = 100
    public static let defaultMaxStoredEvents = 4_096

    public let window: TimeInterval
    public let minConnections: Int
    private var events: PatternEventWindow

    public init(window: TimeInterval = ConnectionBurstDetector.defaultWindow,
                minConnections: Int = ConnectionBurstDetector.defaultMinConnections,
                maxStoredEvents: Int = ConnectionBurstDetector.defaultMaxStoredEvents) {
        self.window = window
        self.minConnections = minConnections
        self.events = PatternEventWindow(window: window, maxStored: maxStoredEvents)
    }

    public mutating func observe(ip: String, now: Date, count: Int = 1) -> ThreatPattern? {
        guard count > 0 else { return nil }
        let feed = PatternFeed(ip: ip, remotePort: 0, bytes: 0,
                               direction: .outgoing, timestamp: now, count: count)
        events.record(feed, now: now)
        let mine = events.events.filter { $0.ip == ip && $0.timestamp <= now }
        let total = mine.reduce(0) { $0 + $1.count }
        guard total >= minConnections else { return nil }
        return ThreatPattern(
            kind: .connectionBurst,
            entity: ip,
            detail: "\(total) connections from \(ip) within \(Int(window))s",
            firstSeen: mine.map(\.timestamp).min() ?? now,
            lastSeen: mine.map(\.timestamp).max() ?? now,
            occurrences: total)
    }

    public mutating func reset() {
        events.clear()
    }
}

/// Flags repeated connection attempts to authentication or database service
/// ports — the shape of credential brute forcing. Only ports in the configured
/// set count, so ordinary browsing volume never inflates it.
///
/// Default: 20 attempts on any of 22 (SSH), 23 (Telnet), 3389 (RDP),
/// 5432 (PostgreSQL), 3306 (MySQL), 1433 (MSSQL) within 60 s.
public struct BruteForceDetector: Sendable {
    public static let defaultWindow: TimeInterval = 60
    public static let defaultMinAttempts = 20
    public static let defaultMaxStoredEvents = 4_096
    /// SSH, Telnet, RDP, PostgreSQL, MySQL, MSSQL.
    public static let defaultPorts: Set<UInt16> = [22, 23, 3_389, 5_432, 3_306, 1_433]

    public let window: TimeInterval
    public let ports: Set<UInt16>
    public let minAttempts: Int
    private var events: PatternEventWindow

    public init(window: TimeInterval = BruteForceDetector.defaultWindow,
                ports: Set<UInt16> = BruteForceDetector.defaultPorts,
                minAttempts: Int = BruteForceDetector.defaultMinAttempts,
                maxStoredEvents: Int = BruteForceDetector.defaultMaxStoredEvents) {
        self.window = window
        self.ports = ports
        self.minAttempts = minAttempts
        self.events = PatternEventWindow(window: window, maxStored: maxStoredEvents)
    }

    /// Attempts to ports outside `ports` are ignored entirely — they are not
    /// recorded, so a chatty service on another port cannot ever push this
    /// detector over its threshold.
    public mutating func observe(ip: String, remotePort: UInt16, now: Date, count: Int = 1) -> ThreatPattern? {
        guard ports.contains(remotePort), count > 0 else { return nil }
        let feed = PatternFeed(ip: ip, remotePort: remotePort, bytes: 0,
                               direction: .outgoing, timestamp: now, count: count)
        events.record(feed, now: now)
        let mine = events.events.filter { $0.ip == ip && $0.remotePort == remotePort && $0.timestamp <= now }
        let total = mine.reduce(0) { $0 + $1.count }
        guard total >= minAttempts else { return nil }
        return ThreatPattern(
            kind: .bruteForce,
            entity: ip,
            detail: "\(total) connection attempts to port \(remotePort) from \(ip) within \(Int(window))s",
            firstSeen: mine.map(\.timestamp).min() ?? now,
            lastSeen: mine.map(\.timestamp).max() ?? now,
            occurrences: total)
    }

    public mutating func reset() {
        events.clear()
    }
}

/// Flags a large volume of OUTBOUND bytes from one remote entity in a short
/// window — the shape of data being pushed out. Inbound bytes never count, and
/// zero-byte events are not recorded at all.
///
/// Default: 200 MB outbound within 60 s.
public struct ExfiltrationDetector: Sendable {
    public static let defaultWindow: TimeInterval = 60
    /// 200 MB — above any plausible honest single-minute upload for a laptop
    /// client, low enough to catch staged exfiltration.
    public static let defaultMinBytes: UInt64 = 200 * 1_024 * 1_024
    public static let defaultMaxStoredEvents = 4_096

    public let window: TimeInterval
    public let minBytes: UInt64
    private var events: PatternEventWindow

    public init(window: TimeInterval = ExfiltrationDetector.defaultWindow,
                minBytes: UInt64 = ExfiltrationDetector.defaultMinBytes,
                maxStoredEvents: Int = ExfiltrationDetector.defaultMaxStoredEvents) {
        self.window = window
        self.minBytes = minBytes
        self.events = PatternEventWindow(window: window, maxStored: maxStoredEvents)
    }

    public mutating func observe(ip: String, bytes: UInt64, direction: TrafficDirection, now: Date) -> ThreatPattern? {
        guard direction == .outgoing, bytes > 0 else { return nil }
        let feed = PatternFeed(ip: ip, remotePort: 0, bytes: bytes,
                               direction: direction, timestamp: now)
        events.record(feed, now: now)
        let mine = events.events.filter { $0.ip == ip && $0.direction == .outgoing && $0.timestamp <= now }
        let total = mine.reduce(UInt64(0)) { $0 &+ $1.bytes }
        guard total >= minBytes else { return nil }
        return ThreatPattern(
            kind: .exfiltrationBurst,
            entity: ip,
            detail: "\(Self.formatBytes(total)) sent from \(ip) across \(mine.count) outbound events within \(Int(window))s",
            firstSeen: mine.map(\.timestamp).min() ?? now,
            lastSeen: mine.map(\.timestamp).max() ?? now,
            occurrences: mine.count)
    }

    public mutating func reset() {
        events.clear()
    }

    /// Locale-independent megabyte formatting for `detail` strings.
    static func formatBytes(_ bytes: UInt64) -> String {
        let mb = Double(bytes) / (1_024 * 1_024)
        return mb >= 100 ? String(format: "%.0f MB", mb) : String(format: "%.1f MB", mb)
    }
}

// MARK: - Auto-block policy & rules

/// Operator-tunable knobs for turning confirmed patterns into block rules.
public struct AutoBlockPolicy: Sendable, Codable, Hashable {
    /// Master switch. When false, `PatternEngine.autoBlockCandidates` proposes
    /// nothing — detection keeps running, blocking stays off.
    public var enabled: Bool
    /// How long a generated rule stays effective before it must be re-earned.
    public var ttlSeconds: TimeInterval
    /// Hard cap on simultaneously-active generated rules.
    public var maxRules: Int
    /// Floor on pattern occurrences before a pattern may become a rule —
    /// a second gate on top of each detector's own threshold.
    public var minOccurrences: Int

    public init(enabled: Bool = true,
                ttlSeconds: TimeInterval = 900,
                maxRules: Int = 256,
                minOccurrences: Int = 3) {
        self.enabled = enabled
        self.ttlSeconds = ttlSeconds
        self.maxRules = maxRules
        self.minOccurrences = minOccurrences
    }
}

/// A proposed (or applied) temporary block against one entity, with a TTL so
/// mistakes expire instead of lingering forever.
public struct AutoBlockRule: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var entity: String
    public var reason: String
    public var patternKind: ThreatPatternKind
    public var createdAt: Date
    public var expiresAt: Date
    /// Escalation tier this block was generated for (1 = first offense).
    /// Additive with a default so decoded pre-escalation rules keep working.
    public var tier: Int = 1

    private enum CodingKeys: String, CodingKey {
        case id, entity, reason, patternKind, createdAt, expiresAt, tier
    }

    public init(id: UUID = UUID(), entity: String, reason: String,
                patternKind: ThreatPatternKind, createdAt: Date, expiresAt: Date, tier: Int = 1) {
        self.id = id
        self.entity = entity
        self.reason = reason
        self.patternKind = patternKind
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.tier = tier
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        entity = try c.decode(String.self, forKey: .entity)
        reason = try c.decode(String.self, forKey: .reason)
        patternKind = try c.decode(ThreatPatternKind.self, forKey: .patternKind)
        createdAt = try c.decode(Date.self, forKey: .createdAt)
        expiresAt = try c.decode(Date.self, forKey: .expiresAt)
        tier = try c.decodeIfPresent(Int.self, forKey: .tier) ?? 1
    }

    /// A rule is expired at exactly `expiresAt` — sliding-window dedupe and
    /// cap enforcement both treat the boundary as expired.
    public func isExpired(at date: Date) -> Bool {
        date >= expiresAt
    }
}

/// The set of generated auto-block rules, with dedupe, TTL expiry, cap
/// enforcement and pruning.
///
/// Dedupe: adding a rule whose (entity, kind) already has an ACTIVE rule does
/// not insert a duplicate — the existing rule's expiry slides to
/// `now + policy.ttlSeconds` (the "lastSeen bump") and its occurrence count
/// increments. Expired rules never block a fresh insertion.
///
/// Cap: whenever the set exceeds `policy.maxRules`, the OLDEST EXPIRED rules
/// are dropped first; only when no expired rules remain are the oldest active
/// rules dropped.
public struct AutoBlockSet: Sendable, Codable {
    public private(set) var rules: [AutoBlockRule]
    /// How many times each rule has been re-confirmed while active. Rules not
    /// present here (loaded from disk, say) count as 1.
    private(set) var occurrenceCounts: [UUID: Int] = [:]

    public init(rules: [AutoBlockRule] = []) {
        self.rules = rules
        // Loop (not `uniqueKeysWithValues`) so a corrupted store with duplicate
        // ids degrades gracefully instead of trapping.
        var counts: [UUID: Int] = [:]
        for rule in rules { counts[rule.id, default: 0] += 1 }
        self.occurrenceCounts = counts
    }

    /// Occurrences recorded for a rule (minimum 1 — a rule exists once).
    public func occurrenceCount(of rule: AutoBlockRule) -> Int {
        occurrenceCounts[rule.id] ?? 1
    }

    /// Insert `rule` unless an active rule already covers the same
    /// (entity, kind). Returns true when a NEW rule was inserted; false when
    /// the add deduped onto an existing active rule.
    @discardableResult
    public mutating func add(_ rule: AutoBlockRule, now: Date, policy: AutoBlockPolicy) -> Bool {
        if let idx = rules.firstIndex(where: {
            $0.entity == rule.entity
                && $0.patternKind == rule.patternKind
                && !$0.isExpired(at: now)
        }) {
            // Dedupe: slide the expiry (bump lastSeen) and count the re-confirmation.
            rules[idx].expiresAt = now.addingTimeInterval(policy.ttlSeconds)
            occurrenceCounts[rules[idx].id, default: 1] += 1
            return false
        }
        rules.append(rule)
        if occurrenceCounts[rule.id] == nil { occurrenceCounts[rule.id] = 1 }
        enforceCap(policy: policy, now: now)
        return true
    }

    /// Remove every expired rule (and its occurrence metadata).
    public mutating func prune(now: Date) {
        let expiredIDs = Set(rules.filter { $0.isExpired(at: now) }.map(\.id))
        rules.removeAll { expiredIDs.contains($0.id) }
        for id in expiredIDs { occurrenceCounts[id] = nil }
    }

    /// Drop rules until the set fits `policy.maxRules`: oldest expired first,
    /// then oldest active.
    mutating func enforceCap(policy: AutoBlockPolicy, now: Date) {
        guard policy.maxRules >= 0, rules.count > policy.maxRules else { return }
        var excess = rules.count - policy.maxRules
        let byAge = rules.sorted { $0.createdAt < $1.createdAt }
        var dropped = Set<UUID>()
        // Pass 1: oldest expired rules first.
        for rule in byAge {
            guard excess > 0 else { break }
            if rule.isExpired(at: now) {
                dropped.insert(rule.id)
                excess -= 1
            }
        }
        // Pass 2: still over cap — drop the oldest active rules.
        for rule in byAge {
            guard excess > 0 else { break }
            if !rule.isExpired(at: now), !dropped.contains(rule.id) {
                dropped.insert(rule.id)
                excess -= 1
            }
        }
        guard !dropped.isEmpty else { return }
        rules.removeAll { dropped.contains($0.id) }
        for id in dropped { occurrenceCounts[id] = nil }
    }
}

// MARK: - Engine

/// Aggregates every flow-detectable detector over one feed stream.
///
/// `observe(_:)` returns only NEWLY-CONFIRMED patterns: the detector fired on
/// this very event, `occurrences >= policy.minOccurrences`, the kind is
/// enabled, and this (kind, entity) pair has not been confirmed before.
/// Already-confirmed patterns are refreshed in `confirmedPatterns` as the
/// window evolves but are never re-emitted.
///
/// The engine holds NO rules. `autoBlockCandidates(now:)` only produces
/// proposals; whether to apply them (via `AutoBlockSet`, a NEFilter rule, or
/// nowhere) is the caller's decision.
public struct PatternEngine: Sendable {
    public let policy: AutoBlockPolicy
    public let enabledKinds: Set<ThreatPatternKind>
    /// Sliding window shared by every detector, in seconds.
    public let window: TimeInterval

    private var portScan: PortScanDetector
    private var burst: ConnectionBurstDetector
    private var bruteForce: BruteForceDetector
    private var exfiltration: ExfiltrationDetector

    /// Patterns confirmed so far. A confirmed pattern stays until `reset()`;
    /// its window state keeps refreshing while the detector keeps firing.
    public private(set) var confirmedPatterns: [ThreatPattern] = []

    public init(policy: AutoBlockPolicy = AutoBlockPolicy(),
                window: TimeInterval = PortScanDetector.defaultWindow,
                minDistinctPorts: Int = PortScanDetector.defaultMinDistinctPorts,
                minConnections: Int = ConnectionBurstDetector.defaultMinConnections,
                bruteForcePorts: Set<UInt16> = BruteForceDetector.defaultPorts,
                minAttempts: Int = BruteForceDetector.defaultMinAttempts,
                minOutboundBytes: UInt64 = ExfiltrationDetector.defaultMinBytes,
                enabledKinds: Set<ThreatPatternKind> = Set(ThreatPatternKind.allCases)) {
        self.policy = policy
        self.enabledKinds = enabledKinds
        self.window = window
        self.portScan = PortScanDetector(window: window, minDistinctPorts: minDistinctPorts)
        self.burst = ConnectionBurstDetector(window: window, minConnections: minConnections)
        self.bruteForce = BruteForceDetector(window: window, ports: bruteForcePorts, minAttempts: minAttempts)
        self.exfiltration = ExfiltrationDetector(window: window, minBytes: minOutboundBytes)
    }

    /// Feed one observation to every enabled detector and return the patterns
    /// that became confirmed on THIS event (see type docs for the exact gate).
    public mutating func observe(_ feed: PatternFeed) -> [ThreatPattern] {
        var candidates: [ThreatPattern] = []
        if enabledKinds.contains(.portScan),
           let p = portScan.observe(ip: feed.ip, remotePort: feed.remotePort, now: feed.timestamp, count: feed.count) {
            candidates.append(p)
        }
        if enabledKinds.contains(.connectionBurst),
           let p = burst.observe(ip: feed.ip, now: feed.timestamp, count: feed.count) {
            candidates.append(p)
        }
        if enabledKinds.contains(.bruteForce),
           let p = bruteForce.observe(ip: feed.ip, remotePort: feed.remotePort, now: feed.timestamp, count: feed.count) {
            candidates.append(p)
        }
        if enabledKinds.contains(.exfiltrationBurst),
           let p = exfiltration.observe(ip: feed.ip, bytes: feed.bytes, direction: feed.direction, now: feed.timestamp) {
            candidates.append(p)
        }

        var newly: [ThreatPattern] = []
        for pattern in candidates {
            guard pattern.occurrences >= policy.minOccurrences else { continue }
            if let idx = confirmedPatterns.firstIndex(where: { $0.kind == pattern.kind && $0.entity == pattern.entity }) {
                // Already confirmed — keep the freshest evidence, stay silent.
                confirmedPatterns[idx] = pattern
                continue
            }
            confirmedPatterns.append(pattern)
            newly.append(pattern)
        }
        return newly
    }

    /// Propose auto-block rules for every confirmed pattern. Returns nothing
    /// when `policy.enabled` is false. The engine installs nothing — the
    /// caller decides (typically `AutoBlockSet.add(_:now:policy:)`).
    public func autoBlockCandidates(now: Date) -> [AutoBlockRule] {
        guard policy.enabled else { return [] }
        return confirmedPatterns.map { pattern in
            AutoBlockRule(entity: pattern.entity,
                          reason: "\(pattern.kind.title) on \(pattern.entity): \(pattern.detail)",
                          patternKind: pattern.kind,
                          createdAt: now,
                          expiresAt: now.addingTimeInterval(policy.ttlSeconds))
        }
    }

    /// Clear every detector window and all confirmed patterns.
    public mutating func reset() {
        portScan.reset()
        burst.reset()
        bruteForce.reset()
        exfiltration.reset()
        confirmedPatterns = []
    }
}