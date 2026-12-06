import Foundation

// MARK: - False-positive feedback

/// One user "this is normal for me" mark against a (kind, entity) pair.
///
/// WHY a ledger instead of the blunt ignore list: `alertsIgnoredKinds` /
/// `alertsIgnoredHosts` silence a whole kind or host on one click and are
/// easy to set, hard to recall. Marks accumulate per pair instead, stay
/// visible in Settings, and only suppress after `suppressAfter` marks — so a
/// recurring false positive quiets down without a blanket ignore.
public struct AlertMark: Codable, Sendable, Hashable, Identifiable {
    public var kind: String
    public var entity: String
    public var count: Int
    public var firstMarkedAt: Date
    public var lastMarkedAt: Date

    public var id: String { AlertFeedbackLedger.key(kind: kind, entity: entity) }

    public init(kind: String, entity: String, count: Int = 1, firstMarkedAt: Date, lastMarkedAt: Date) {
        self.kind = kind
        self.entity = entity
        self.count = count
        self.firstMarkedAt = firstMarkedAt
        self.lastMarkedAt = lastMarkedAt
    }
}

/// Persisted false-positive marks, keyed by "kind|entity".
///
/// Versioned on purpose: `version` records the ledger schema so a future
/// sensitivity profile can migrate older ledgers instead of guessing their
/// shape (the Settings trio rule applies — tolerant decode, never throw).
public struct AlertFeedbackLedger: Codable, Sendable {
    /// Marks needed before a pair stops surfacing.
    public static let suppressAfter = 3
    /// Ledger schema version.
    public static let currentVersion = 1
    /// Marks untouched for this long are pruned, so a one-off mark from a
    /// year ago cannot suppress today's finding.
    public static let markLifetime: TimeInterval = 30 * 86_400

    public var version: Int = AlertFeedbackLedger.currentVersion
    public private(set) var marks: [String: AlertMark] = [:]

    public init() {}

    private enum CodingKeys: String, CodingKey { case version, marks }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        version = try c.decodeIfPresent(Int.self, forKey: .version) ?? AlertFeedbackLedger.currentVersion
        marks = try c.decodeIfPresent([String: AlertMark].self, forKey: .marks) ?? [:]
    }

    public static func key(kind: String, entity: String) -> String { "\(kind)|\(entity)" }

    public func count(kind: SecurityAlertKind, entity: String) -> Int {
        count(kind: kind.rawValue, entity: entity)
    }

    public func count(kind: String, entity: String) -> Int {
        marks[Self.key(kind: kind, entity: entity)]?.count ?? 0
    }

    /// Record one mark; returns the updated mark.
    @discardableResult
    public mutating func mark(_ alert: SecurityAlert, at date: Date) -> AlertMark {
        let key = Self.key(kind: alert.kind.rawValue, entity: alert.entity)
        var entry = marks[key] ?? AlertMark(kind: alert.kind.rawValue, entity: alert.entity,
                                            count: 0, firstMarkedAt: date, lastMarkedAt: date)
        entry.count += 1
        entry.lastMarkedAt = date
        marks[key] = entry
        return entry
    }

    public mutating func unmark(kind: String, entity: String) {
        marks.removeValue(forKey: Self.key(kind: kind, entity: entity))
    }

    public mutating func unmark(_ alert: SecurityAlert) {
        unmark(kind: alert.kind.rawValue, entity: alert.entity)
    }

    /// True once the pair has been marked `suppressAfter` times.
    public func isSuppressed(kind: SecurityAlertKind, entity: String) -> Bool {
        count(kind: kind, entity: entity) >= Self.suppressAfter
    }

    /// Sorted marks, most-recently-marked first — for the Settings list.
    public var sortedMarks: [AlertMark] {
        marks.values.sorted { ($0.lastMarkedAt, $0.count) > ($1.lastMarkedAt, $1.count) }
    }

    /// Drops marks not touched within `markLifetime`. Returns how many were dropped.
    @discardableResult
    public mutating func prune(before cutoff: Date) -> Int {
        let before = marks.count
        marks = marks.filter { $0.value.lastMarkedAt >= cutoff }
        return before - marks.count
    }
}

// MARK: - Alert-fatigue analysis

/// How loud the findings feed has been: per-kind counts and per-hour
/// percentiles inside a window. Fatigue is the signal that a detector's
/// threshold (or the user's marks) needs tuning — not that the traffic is safe.
public struct AlertFatigue: Sendable, Equatable {
    public struct KindCount: Sendable, Identifiable, Hashable {
        public var id: String { rawValue }
        public var rawValue: String
        public var title: String
        public var count: Int
    }

    /// A kind at or above this share of the window's alerts (and at least
    /// `fatiguedMinCount` of them) is worth tuning first.
    public static let fatiguedShare = 0.4
    public static let fatiguedMinCount = 10

    public var perKind: [KindCount] = []
    public var total = 0
    /// Median and 90th percentile of per-hour alert counts; hours with zero
    /// alerts count, so a quiet feed reads as quiet.
    public var medianPerHour = 0.0
    public var p90PerHour = 0.0
    public var fatiguedKinds: [KindCount] = []

    public init() {}

    public static func analyze(alerts: [SecurityAlert], now: Date, window: TimeInterval = 86_400) -> AlertFatigue {
        var fatigue = AlertFatigue()
        let start = now.addingTimeInterval(-window)
        let recent = alerts.filter { $0.occurredAt >= start && $0.occurredAt <= now }
        fatigue.total = recent.count
        guard !recent.isEmpty else { return fatigue }

        var byKind: [String: Int] = [:]
        for alert in recent { byKind[alert.kind.rawValue, default: 0] += 1 }
        fatigue.perKind = SecurityAlertKind.allCases.compactMap { kind in
            guard let count = byKind[kind.rawValue] else { return nil }
            return KindCount(rawValue: kind.rawValue, title: kind.title, count: count)
        }
        .sorted { $0.count > $1.count }

        let hours = max(1, Int((window / 3_600).rounded()))
        var buckets = [Int](repeating: 0, count: hours)
        for alert in recent {
            let offset = alert.occurredAt.timeIntervalSince(start)
            let hour = min(hours - 1, max(0, Int((offset / 3_600).rounded(.down))))
            buckets[hour] += 1
        }
        let sorted = buckets.sorted()
        func percentile(_ p: Double) -> Double {
            // Nearest-rank: honest for small buckets, no interpolation fiction.
            let rank = max(1, Int((p * Double(sorted.count)).rounded(.up)))
            return Double(sorted[min(sorted.count - 1, rank - 1)])
        }
        fatigue.medianPerHour = percentile(0.5)
        fatigue.p90PerHour = percentile(0.9)
        fatigue.fatiguedKinds = fatigue.perKind.filter {
            $0.count >= fatiguedMinCount && Double($0.count) >= fatiguedShare * Double(fatigue.total)
        }
        return fatigue
    }
}