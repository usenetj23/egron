import Foundation

// MARK: - Presence-correlated exfiltration
//
// Ported from Wiretap (AGPL-3.0-or-later), `backend/detection/presence.py`.
//
// Wiretap's insight, kept intact: every security tool asks "what left the
// machine?", none asks "was a human even there when it left?". That one bit
// splits the world in two — 5 MB to an AI provider while you type is you using
// your tools; the same 5 MB while you are in a meeting with the screen locked is
// something else acting in your name. Malware, rogue agents and compromised
// extensions share one structural weakness: they do not need you.
//
// Division of labour. Wiretap reads OS idle time itself (IOHIDSystem via ioreg,
// GetLastInputInfo, xprintidle). Egron's core stays free of that: the app layer
// already owns the display/session and will call `observe(idleSeconds:at:)`
// with the value it reads (IOHIDSystem `HIDIdleTime`, in seconds). Core keeps
// only pure data — the idle windows, the correlation, the dedupe — so the
// detector is testable without a keyboard and honest about where the input came
// from. If the app layer cannot read idle time, it must call nothing: Wiretap's
// answer there is "unknown", never a guess, and an absent window simply produces
// no hits.
//
// Wiretap's thresholds port unchanged: idle < 30 s is interactive, < 300 s is
// ambient, ≥ 300 s is unattended. Only unattended readings become windows,
// because that is the class the alert claims.
//
// What has to differ: Wiretap grades a live event the moment it sees it, so it
// needs no volume floor — it grades whatever the anomaly engine deemed sensitive
// and uses 1 MB only to pick critical vs warning. Egron grades 24 h aggregates,
// where every flow has some bytes, so a floor is mandatory or the alert becomes
// noise. The 1 MB line is therefore reused as the floor, and the critical line
// moves to Wiretap's own spike volume (50 MB, `anomaly.py` UPLOAD_SPIKE). This
// is a deliberate deviation from presence.py's severity split, stated here rather
// than hidden in a constant.

/// Wiretap's presence classes.
public enum PresenceClass: String, Sendable, Codable, Hashable, CaseIterable {
    case unknown, interactive, ambient, unattended

    public var title: String {
        switch self {
        case .unknown: "Unknown"
        case .interactive: "Interactive"
        case .ambient: "Ambient"
        case .unattended: "Unattended"
        }
    }
}

/// A stretch during which the machine had no input. Pure data — the app layer
/// supplies it, the gate never measures it.
public struct IdleWindow: Sendable, Codable, Hashable, Comparable {
    public let start: Date
    public let end: Date

    public init(start: Date, end: Date) { self.start = start; self.end = end }

    /// Idle duration reached at the end of the window.
    public var duration: TimeInterval { max(0, end.timeIntervalSince(start)) }

    /// Wiretap's reading → window: at `now` with `idleSeconds` of idle time, the
    /// last input happened at `now - idleSeconds`, so the machine has been idle
    /// over exactly that stretch.
    public static func ending(at now: Date, idleSeconds: TimeInterval) -> IdleWindow {
        IdleWindow(start: now.addingTimeInterval(-idleSeconds), end: now)
    }

    public func contains(_ moment: Date) -> Bool { moment >= start && moment <= end }

    /// Idle time accumulated by `moment` into the window.
    public func idle(at moment: Date) -> TimeInterval { max(0, moment.timeIntervalSince(start)) }

    public func overlaps(_ other: IdleWindow) -> Bool { start <= other.end && other.start <= end }

    public func merged(with other: IdleWindow) -> IdleWindow {
        IdleWindow(start: min(start, other.start), end: max(end, other.end))
    }

    public static func < (lhs: IdleWindow, rhs: IdleWindow) -> Bool {
        lhs.start == rhs.start ? lhs.end < rhs.end : lhs.start < rhs.start
    }
}

/// One unattended egress finding.
public struct UnattendedEgress: Sendable, Hashable {
    public let process: String
    /// Destination as displayed (`host`, else IP) — the alert's Block/Ignore handle.
    public let host: String
    public let bytesOut: UInt64
    public let idleWindowStart: Date
    public let idleWindowEnd: Date
    /// Idle time accumulated when this flow was last seen.
    public let idleSeconds: TimeInterval
    public let severity: AlertSeverity
    /// The flows that made up this total.
    public let endpoints: [String]

    public init(process: String, host: String, bytesOut: UInt64, idleWindowStart: Date,
                idleWindowEnd: Date, idleSeconds: TimeInterval, severity: AlertSeverity, endpoints: [String]) {
        self.process = process; self.host = host; self.bytesOut = bytesOut
        self.idleWindowStart = idleWindowStart; self.idleWindowEnd = idleWindowEnd
        self.idleSeconds = idleSeconds; self.severity = severity; self.endpoints = endpoints
    }

    public var megabytes: Double { Double(bytesOut) / (1024 * 1024) }

    /// Wiretap's UNATTENDED_EXFIL wording, including its honesty line.
    public var message: String {
        String(format: "%@ sent %.1f MB to %@ while you were away (%.0f min without input). ",
               process, megabytes, host, idleSeconds / 60)
        + "Legitimate tools fire when you type, this did not. "
        + "Presence is evidence, not verdict: confirm or dismiss."
    }
}

/// Correlates recorded idle windows against connection aggregates.
///
/// Feed idle readings as the app reads them (`observe(idleSeconds:at:)`), feed
/// the current connection snapshot (`egressHits(in:now:)`), and the two meet:
/// a hit is a (process, destination) whose flow was last seen inside an idle
/// window and whose outbound volume clears `minimumBytesOut`. Deduped per
/// (process, destination, UTC day) so a sync client that runs all night produces
/// one alert, not hundreds — plus Wiretap's per-process cooldown for the case
/// where the same pair clears the floor twice in one day on different flows.
public final class PresenceGate: @unchecked Sendable {
    /// Wiretap `INTERACTIVE_S`.
    public static let interactiveSeconds: TimeInterval = 30
    /// Wiretap `AMBIENT_S`, and the idle length at which a window is recorded.
    public static let ambientSeconds: TimeInterval = 300
    /// Wiretap's severity line, used here as the volume floor (see the header).
    public static let defaultMinimumBytesOut: UInt64 = 1_048_576
    /// Wiretap `UPLOAD_SPIKE` volume, used here as the critical line.
    public static let defaultCriticalBytesOut: UInt64 = 50 * 1_048_576
    /// Wiretap's per-process alert cooldown.
    public static let defaultCooldown: TimeInterval = 3600

    private let lock = NSLock()
    private var windows: [IdleWindow] = []
    private var dedupeKeys: [String: Date] = [:]     // process|host|day → when it was reported
    private var lastReported: [String: Date] = [:]   // process|host → cooldown

    private let minimumBytesOut: UInt64
    private let criticalBytesOut: UInt64
    private let cooldown: TimeInterval
    /// Idle readings shorter than this do not open a window (Wiretap: only
    /// `unattended` is a strong exfil precondition).
    private let minimumRecordedIdle: TimeInterval
    /// How long windows and dedupe keys are kept. Egron's whole world is a 24 h
    /// window, so nothing older can produce a hit.
    private let retention: TimeInterval
    /// Bound on retained windows: idle probes are cheap and frequent, and a long
    /// sleep can produce thousands of overlapping readings.
    private static let maxWindows = 512

    public init(minimumBytesOut: UInt64 = PresenceGate.defaultMinimumBytesOut,
                criticalBytesOut: UInt64 = PresenceGate.defaultCriticalBytesOut,
                cooldown: TimeInterval = PresenceGate.defaultCooldown,
                minimumRecordedIdle: TimeInterval = PresenceGate.ambientSeconds,
                retention: TimeInterval = 86_400) {
        self.minimumBytesOut = minimumBytesOut
        self.criticalBytesOut = max(criticalBytesOut, minimumBytesOut)
        self.cooldown = cooldown
        self.minimumRecordedIdle = minimumRecordedIdle
        self.retention = retention
    }

    /// Wiretap `classify`: an unreadable idle time is `unknown`, never a guess.
    /// Callers that cannot read idle time pass nil — or do not call this at all.
    public static func classify(idleSeconds: TimeInterval?) -> PresenceClass {
        guard let idle = idleSeconds, idle >= 0 else { return .unknown }
        if idle < PresenceGate.interactiveSeconds { return .interactive }
        if idle < PresenceGate.ambientSeconds { return .ambient }
        return .unattended
    }

    // MARK: idle bookkeeping

    /// Record the app's idle reading: at `now`, the machine had been idle for
    /// `idleSeconds`. Readings below `minimumRecordedIdle` are ignored on purpose.
    public func observe(idleSeconds: TimeInterval, at now: Date) {
        guard Self.classify(idleSeconds: idleSeconds) == .unattended else { return }
        recordIdle(start: now.addingTimeInterval(-idleSeconds), end: now)
    }

    /// Record a stretch explicitly (the app may know a screen-lock interval
    /// rather than a single reading).
    public func recordIdle(start: Date, end: Date) {
        guard end > start else { return }
        lock.withLock {
            let incoming = IdleWindow(start: start, end: end)
            // Merge overlaps: repeated probes during one long idle stretch must
            // not pile up into thousands of near-identical windows.
            var merged: [IdleWindow] = []
            var absorbed = incoming
            for window in windows where window.overlaps(incoming) { absorbed = absorbed.merged(with: window) }
            merged = windows.filter { !$0.overlaps(incoming) }
            merged.append(absorbed)
            merged.sort()
            if merged.count > Self.maxWindows { merged.removeFirst(merged.count - Self.maxWindows) }
            windows = merged
            pruneLocked(before: end.addingTimeInterval(-retention))
        }
    }

    /// Recorded windows, oldest first.
    public var idleWindows: [IdleWindow] { lock.withLock { windows } }

    /// Drop windows (and their dedupe bookkeeping) older than `cutoff`.
    public func prune(before cutoff: Date) { lock.withLock { pruneLocked(before: cutoff) } }

    private func pruneLocked(before cutoff: Date) {
        windows.removeAll { $0.end < cutoff }
        dedupeKeys = dedupeKeys.filter { $0.value >= cutoff }
        lastReported = lastReported.filter { $0.value >= cutoff }
    }

    public func reset() {
        lock.withLock {
            windows.removeAll(); dedupeKeys.removeAll(); lastReported.removeAll()
        }
    }

    /// Forget one process's dedupe/cooldown state (dismissed alert, re-check).
    public func reset(process: String) {
        let prefix = Self.dedupePrefix(process)
        lock.withLock {
            dedupeKeys = dedupeKeys.filter { !$0.key.hasPrefix(prefix) }
            lastReported = lastReported.filter { !$0.key.hasPrefix(prefix) }
        }
    }

    // MARK: correlation

    /// The connection classes Wiretap never sees and Egron must not grade: local
    /// subnets, loopback and Bonjour chatter are presence-irrelevant noise.
    static func isRemoteOutgoing(_ c: Connection) -> Bool {
        guard c.direction == .outgoing, !c.endpoint.ip.isEmpty else { return false }
        return !(c.endpoint.geo?.isLocal == true || c.endpoint.onLocalSubnet == true
                 || IPAddress(c.endpoint.ip)?.isLocalNetwork == true)
    }

    /// Grade the snapshot against the recorded idle windows.
    ///
    /// A flow qualifies when its `lastSeen` — the last moment that (process,
    /// destination) pair was alive — falls inside an idle window, and its
    /// outbound volume clears the floor. Volume is summed per
    /// (process, destination) across the qualifying flows, because the aggregate
    /// record is per port/transport and one night of sync is spread over several.
    public func egressHits(in connections: [Connection], now: Date) -> [UnattendedEgress] {
        var hits: [UnattendedEgress] = []
        lock.withLock {
            pruneLocked(before: now.addingTimeInterval(-retention))
            guard !windows.isEmpty else { return }

            struct Acc {
                var bytesOut: UInt64 = 0
                var window: IdleWindow?
                var endpoints: Set<String> = []
                var lastSeen = Date.distantPast
            }
            var pairs: [String: Acc] = [:]
            for c in connections where Self.isRemoteOutgoing(c) {
                guard let window = windows.first(where: { $0.contains(c.lastSeen) }) else { continue }
                let host = c.endpoint.displayHost
                let key = "\(c.app.name.lowercased())|\(host)"
                var acc = pairs[key] ?? Acc()
                acc.bytesOut += c.bytesSent
                acc.endpoints.insert(c.endpoint.portAndProtocol)
                acc.lastSeen = max(acc.lastSeen, c.lastSeen)
                // Widest matching window makes the "N min without input" honest.
                if acc.window == nil || (acc.window!.duration < window.duration) { acc.window = window }
                pairs[key] = acc
            }

            for key in pairs.keys.sorted() {
                guard let acc = pairs[key], let window = acc.window, acc.bytesOut >= minimumBytesOut else { continue }
                let day = Self.dayKey(acc.lastSeen)
                let dedupe = "\(key)|\(day)"
                if dedupeKeys[dedupe] != nil { continue }
                if let reported = lastReported[key], now.timeIntervalSince(reported) < cooldown { continue }
                dedupeKeys[dedupe] = now
                lastReported[key] = now
                hits.append(UnattendedEgress(
                    process: processName(of: key, in: connections),
                    host: Self.host(of: key),
                    bytesOut: acc.bytesOut,
                    idleWindowStart: window.start,
                    idleWindowEnd: window.end,
                    idleSeconds: window.idle(at: acc.lastSeen),
                    severity: acc.bytesOut >= criticalBytesOut ? .critical : .warning,
                    endpoints: acc.endpoints.sorted()))
            }
        }
        // Strongest first; process+host makes the order total, so runs repeat.
        return hits.sorted {
            if $0.bytesOut != $1.bytesOut { return $0.bytesOut > $1.bytesOut }
            if $0.process != $1.process { return $0.process < $1.process }
            return $0.host < $1.host
        }
    }

    /// One-call form for the app layer: record the idle reading, then grade.
    @discardableResult
    public func observe(connections: [Connection], idleSeconds: TimeInterval, at now: Date) -> [UnattendedEgress] {
        observe(idleSeconds: idleSeconds, at: now)
        return egressHits(in: connections, now: now)
    }

    /// Which presence class the flows in this snapshot would be graded under
    /// right now — for the UI line Wiretap shows ("Presence: Unattended").
    public struct Status: Sendable, Hashable {
        public let windows: Int
        public let totalIdleSeconds: TimeInterval
        public let reported: Int
    }

    public var status: Status {
        lock.withLock {
            Status(windows: windows.count,
                   totalIdleSeconds: windows.reduce(0) { $0 + $1.duration },
                   reported: dedupeKeys.count)
        }
    }

    // MARK: keys

    /// UTC day index — a fixed, locale-independent day boundary, so "once per
    /// day" means the same thing wherever the Mac is.
    static func dayKey(_ at: Date) -> Int { Int(floor(at.timeIntervalSince1970 / 86_400)) }

    static func dedupePrefix(_ process: String) -> String { "\(process.lowercased())|" }

    private static func host(of key: String) -> String {
        String(key.split(separator: "|", maxSplits: 1, omittingEmptySubsequences: false).last ?? Substring(key))
    }

    /// Recover the display process name from the lowercase key.
    private func processName(of key: String, in connections: [Connection]) -> String {
        let lower = key.split(separator: "|", maxSplits: 1).first.map(String.init) ?? key
        if let match = connections.first(where: { $0.app.name.lowercased() == lower })?.app.name { return match }
        return connections.first(where: { key.hasPrefix("\($0.app.name.lowercased())|") })?.app.name ?? lower
    }
}
