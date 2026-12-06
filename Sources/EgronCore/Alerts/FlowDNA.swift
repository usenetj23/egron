import Foundation

// MARK: - Flow DNA — per-process network metabolism with drift detection
//
// Ported from Wiretap (AGPL-3.0-or-later), `backend/detection/flowdna.py`.
//
// Wiretap's thesis, kept verbatim in spirit: a compromised process does not
// change its NAME, it changes its METABOLISM. Browsers spray many small
// bidirectional flows, backup agents do rare large uploads, chat apps
// heartbeat. Firefox that stops browsing and starts one sustained upload is
// not Firefox anymore, whatever the binary says.
//
// Platform difference that matters for the port. Wiretap sees one packet at a
// time, so its `ProcDNA` accumulates a genuine per-flow stream. Egron only ever
// sees `Connection` aggregates over a rolling 24 h window (see Models/
// Connection.swift): `connectionCount`, byte totals, `firstSeen`/`lastSeen`.
// So the same four features are computed, but from window deltas:
//
//   * `flows`      — sum of `connectionCount` deltas (Wiretap: one per flow)
//   * burst size   — (ΔbytesSent + ΔbytesReceived) / Δflows, one sample per
//                    connection per observation (Wiretap: one per flow)
//   * rhythm CV    — inter-arrival samples derived from `lastSeen` movement
//                    across observations, and `span / (Δflows - 1)` when a
//                    single observation covers several flows
//   * dest entropy — Shannon entropy over destinations weighted by flow count
//                    (algebraically identical to Wiretap's list-of-dests
//                    entropy; the "last 200 dests" truncation is not
//                    recoverable from aggregates, so the whole window is used)
//
// The absolute rhythm CV is therefore smoother than Wiretap's: per-flow timing
// inside a polling interval is gone. That does not weaken the comparison,
// because the baseline and the live window are built by the *same* code path
// from the same aggregate pipeline — drift is always measured against a
// like-for-like baseline, never against Wiretap's packet-level numbers.
//
// Honesty, as in Wiretap: metabolism legitimately changes (an update, a new
// habit), so drift is a question, not a verdict, and re-baselining is one
// click. A score demands MULTIPLE drifted features, so single-habit changes
// (watching a video = bigger downloads) do not fire.
//
// Wiretap declares `Z_TRIGGER = 3.0` and a per-feature z-score in its
// docstring, but the shipped `drift_score` never uses it — it compares
// baseline/live ratios against fixed multipliers. Those fixed multipliers are
// what is ported here (they are the real semantics); the z-score claim is not
// implemented, and "score" below is Wiretap's drifted-feature count, rescaled
// to 0…1 over the four features.

/// The four metabolism features Wiretap scores, plus the raw counters they came
/// from. Wiretap's `ProcDNA.profile()` dict keys are named in each comment.
public struct FlowDNA: Sendable, Codable, Hashable {
    /// Wiretap `mean_size`: mean bytes per flow (out + in).
    public var meanFlowBytes: Double
    /// Wiretap `rhythm_cv`: coefficient of variation of inter-flow gaps. 0 means
    /// "clockwork" — and also "not enough samples", which is why drift scoring
    /// only trusts it above `FlowDNAStore.rhythmTrustFloor`.
    public var rhythmCV: Double
    /// Wiretap `ratio`: bytes out : bytes in.
    public var outInRatio: Double
    /// Wiretap `log_ratio`: `log10(max(1e-3, ratio))` — drift is scored on this,
    /// so a 10× swing is one unit and direction-independent.
    public var logOutInRatio: Double
    /// Wiretap `dest_entropy`: Shannon entropy (bits) of the destination
    /// distribution. Browsers spray (high), exfil funnels (low).
    public var destEntropy: Double
    /// Wiretap `flows`: flows observed in the window.
    public var flows: Int
    public var bytesOut: Int64
    public var bytesIn: Int64

    public init(meanFlowBytes: Double, rhythmCV: Double, outInRatio: Double, logOutInRatio: Double,
                destEntropy: Double, flows: Int, bytesOut: Int64 = 0, bytesIn: Int64 = 0) {
        self.meanFlowBytes = meanFlowBytes; self.rhythmCV = rhythmCV; self.outInRatio = outInRatio
        self.logOutInRatio = logOutInRatio; self.destEntropy = destEntropy; self.flows = flows
        self.bytesOut = bytesOut; self.bytesIn = bytesIn
    }

    /// Wiretap's `profile()` over a process's connections in one pass.
    ///
    /// Pass one application's connections (that is what `FlowDNAStore` does per
    /// process); mixing processes blends their metabolisms.
    public static func profile(for connections: [Connection]) -> FlowDNA {
        var metabolism = FlowMetabolism()
        for c in connections {
            metabolism.addWindow(flows: c.connectionCount,
                                 bytesOut: Int64(truncatingIfNeeded: c.bytesSent),
                                 bytesIn: Int64(truncatingIfNeeded: c.bytesReceived),
                                 destination: c.endpoint.displayHost,
                                 firstSeen: c.firstSeen, lastSeen: c.lastSeen, previousLastSeen: nil)
        }
        return metabolism.profile()
    }
}

/// One drift verdict for one process. Wiretap's `drift_score` returns
/// `(feature count, reasons)`; `score` is that count over the four features, so
/// 0…1 and directly renderable as a bar. Wiretap alerts at 2 features, i.e. 0.5.
public struct DriftResult: Sendable, Codable, Hashable {
    /// Process as first seen (matching is case-insensitive, display is not).
    public let process: String
    /// `driftedFeatureCount / FlowDNA.componentCount`, in 0…1.
    public let score: Double
    /// Wiretap's reason strings, in Wiretap's order — the alert is meant to read
    /// like "rhythm changed 4.2x, out:in ratio inverted", not like a model score.
    public let reasons: [String]
    public let baseline: FlowDNA
    public let live: FlowDNA
    public let firedAt: Date

    public init(process: String, score: Double, reasons: [String], baseline: FlowDNA, live: FlowDNA, firedAt: Date) {
        self.process = process; self.score = score; self.reasons = reasons
        self.baseline = baseline; self.live = live; self.firedAt = firedAt
    }

    public var driftedFeatureCount: Int { reasons.count }

    /// Wiretap raises FLOW_DRIFT as `warning` — drift alone is never proof.
    public var suggestedSeverity: AlertSeverity { .warning }

    /// Wiretap's message text, kept in its wording so the alert still says what
    /// to do next ("re-baseline to dismiss").
    public var message: String {
        "\(process) changed its network metabolism: \(reasons.joined(separator: "; ")). "
        + "The binary is the same but the behavior is not. Legit update or compromise? "
        + "Re-baseline to dismiss."
    }

    public func alert(kind: SecurityAlertKind) -> SecurityAlert {
        SecurityAlert(kind: kind, severity: suggestedSeverity, message: message,
                      entity: "proc:\(process.lowercased())", appNames: [process], occurredAt: firedAt)
    }
}

// MARK: - Accumulator

/// Window of observed flows for one process — Wiretap's `ProcDNA`, fed by
/// aggregate window deltas instead of single packets. Internal because a
/// half-fed window is meaningless on its own; the profile it produces is public.
struct FlowMetabolism {
    /// Wiretap's buffer caps: 500 samples, halved when exceeded.
    static let bufferCap = 500

    var flows: Int = 0
    var bytesOut: Int64 = 0
    var bytesIn: Int64 = 0
    var sizes: [Double] = []
    var gaps: [Double] = []
    /// Destination → flow count. Wiretap appends one destination per flow; the
    /// weighted entropy below is the same number without the memory cost.
    var destinations: [String: Int] = [:]
    var destinationFlows: Int = 0

    /// Feed the traffic of one connection since the previous observation.
    ///
    /// - Parameters:
    ///   - previousLastSeen: this connection's `lastSeen` at the previous
    ///     observation, when known — the only real inter-arrival aggregate data
    ///     still carries, so it is preferred over the span heuristic.
    mutating func addWindow(flows newFlows: Int, bytesOut out: Int64, bytesIn inbound: Int64,
                            destination: String, firstSeen: Date?, lastSeen: Date?,
                            previousLastSeen: Date?) {
        flows += max(0, newFlows)
        bytesOut += out
        bytesIn += inbound
        let newBytes = out + inbound

        if newFlows > 0 {
            destinations[destination, default: 0] += newFlows
            destinationFlows += newFlows
            // One size sample per connection per window: the mean flow size in
            // this delta. Wiretap gets one per flow; the mean is the honest
            // aggregate equivalent.
            if newBytes > 0 { sizes.append(Double(newBytes) / Double(newFlows)) }
        }

        // Rhythm. A single new flow whose previous arrival we know gives a true
        // gap; several new flows in one window only give their mean, which is
        // why the CV is smoother than Wiretap's.
        if newFlows >= 1, let previousLastSeen, let lastSeen, lastSeen > previousLastSeen {
            let span = lastSeen.timeIntervalSince(previousLastSeen)
            gaps.append(newFlows == 1 ? span : span / Double(newFlows - 1))
        } else if newFlows >= 2, let firstSeen, let lastSeen, lastSeen > firstSeen {
            gaps.append(lastSeen.timeIntervalSince(firstSeen) / Double(newFlows - 1))
        }

        // Wiretap's cap-and-halve, so a long-lived window stays bounded.
        if sizes.count > Self.bufferCap { sizes.removeFirst(Self.bufferCap / 2) }
        if gaps.count > Self.bufferCap { gaps.removeFirst(Self.bufferCap / 2) }
    }

    func profile() -> FlowDNA {
        let ratio = Double(bytesOut) / Double(max(1, bytesIn))
        return FlowDNA(meanFlowBytes: sizes.reduce(0, +) / Double(max(1, sizes.count)),
                       rhythmCV: Self.coefficientOfVariation(gaps),
                       outInRatio: ratio,
                       logOutInRatio: log10(max(1e-3, ratio)),
                       destEntropy: weightedEntropy(),
                       flows: flows, bytesOut: bytesOut, bytesIn: bytesIn)
    }

    /// Wiretap `_cv`: σ/μ, population variance, 0 when under two samples or μ = 0.
    static func coefficientOfVariation(_ values: [Double]) -> Double {
        guard values.count >= 2 else { return 0 }
        let mean = values.reduce(0, +) / Double(values.count)
        guard mean != 0 else { return 0 }
        let variance = values.reduce(0) { $0 + ($1 - mean) * ($1 - mean) } / Double(values.count)
        return sqrt(variance) / mean
    }

    /// Wiretap `_entropy`, with flow counts as weights instead of repeated keys.
    private func weightedEntropy() -> Double {
        guard destinationFlows > 0 else { return 0 }
        let n = Double(destinationFlows)
        return -destinations.values.reduce(0) { total, count in
            let p = Double(count) / n
            return total + p * log2(p)
        }
    }
}

// MARK: - Store

/// Learns one baseline per process, then scores every later window against it.
///
/// Wiretap's constants and lifecycle, ported: 30 flows before a baseline exists
/// (`minBaselineFlows`), 30 flows before a live window is scored, non-overlapping
/// windows — the live window is consumed at every scoring boundary whether or
/// not drift fired, so a slow drift cannot dilute itself across an ever-growing
/// window ("learning is not evidence"), 2 drifted features to alert, 2 h
/// per-process cooldown, 2000-process cap, `dismiss` and `rebaseline` overrides.
///
/// Feed it the same `[Connection]` snapshot the rest of the app sees, as often
/// as that snapshot is recomputed: it keeps per-connection cursors and only
/// scores the traffic that moved since the previous call.
public final class FlowDNAStore: @unchecked Sendable {
    /// Wiretap `MIN_BASELINE_FLOWS` — the statistical floor for both the
    /// baseline and each live window.
    public static let defaultMinBaselineFlows = 30
    /// Wiretap `DRIFT_THRESHOLD` — features that must drift before drift counts.
    public static let defaultDriftThreshold = 2
    /// Wiretap `MAX_PROCS`.
    public static let defaultMaxProcesses = 2000
    /// Wiretap's 7200 s per-process alert cooldown.
    public static let defaultAlertCooldown: TimeInterval = 7200
    /// The four scored features; also the denominator of `DriftResult.score`.
    public static let componentCount = 4
    /// Below this baseline CV the rhythm feature is considered unmeasured, not
    /// steady — Wiretap's `baseline["rhythm_cv"] > 0.1` guard.
    public static let rhythmTrustFloor = 0.1

    private let lock = NSLock()
    private var baselines: [String: FlowDNA] = [:]
    /// Wiretap `_baseline_live`: the ever-growing window a baseline was built
    /// from, kept so `rebaseline` can move the baseline to today's behaviour.
    private var baselineWindows: [String: FlowMetabolism] = [:]
    private var liveWindows: [String: FlowMetabolism] = [:]
    private var lastAlert: [String: Date] = [:]
    private var dismissed: Set<String> = []
    /// Per-connection cursors for turning snapshots into deltas.
    private var cursors: [String: ProcessCursor] = [:]
    private var displayNames: [String: String] = [:]

    private let minBaselineFlows: Int
    private let driftThreshold: Int
    private let maxProcesses: Int
    private let alertCooldown: TimeInterval

    struct ConnectionCursor { var flows: Int; var bytesOut: Int64; var bytesIn: Int64; var lastSeen: Date }
    struct ProcessCursor { var connections: [String: ConnectionCursor]; var flows: Int }

    public init(minBaselineFlows: Int = FlowDNAStore.defaultMinBaselineFlows,
                driftThreshold: Int = FlowDNAStore.defaultDriftThreshold,
                maxProcesses: Int = FlowDNAStore.defaultMaxProcesses,
                alertCooldown: TimeInterval = FlowDNAStore.defaultAlertCooldown) {
        self.minBaselineFlows = minBaselineFlows
        self.driftThreshold = driftThreshold
        self.maxProcesses = maxProcesses
        self.alertCooldown = alertCooldown
    }

    // MARK: scoring (pure)

    /// Wiretap `drift_score`, thresholds and wording ported as-is. Order of the
    /// components is Wiretap's: burst size, rhythm, out:in inversion, funneling.
    public static func drift(baseline: FlowDNA, live: FlowDNA, process: String = "", at now: Date = Date()) -> DriftResult {
        var reasons: [String] = []

        // Mean burst size jump / collapse.
        if baseline.meanFlowBytes > 0 {
            let ratio = live.meanFlowBytes / baseline.meanFlowBytes
            if ratio > 4 || ratio < 0.25 {
                reasons.append("mean burst size shifted \(String(format: "%.1f", ratio))x "
                    + "(\(String(format: "%.0f", baseline.meanFlowBytes))B → \(String(format: "%.0f", live.meanFlowBytes))B)")
            }
        }
        // Rhythm collapse or chaos.
        if baseline.rhythmCV > rhythmTrustFloor {
            let r = live.rhythmCV / baseline.rhythmCV
            if r > 3 || r < 0.33 {
                reasons.append("rhythm changed \(String(format: "%.1f", r))x "
                    + "(cv \(String(format: "%.2f", baseline.rhythmCV)) → \(String(format: "%.2f", live.rhythmCV)))")
            }
        }
        // Out:in ratio inversion — a 10× swing in either direction.
        if abs(live.logOutInRatio - baseline.logOutInRatio) > 1.0 {
            reasons.append("out:in ratio inverted (\(String(format: "%.2f", baseline.outInRatio)) → \(String(format: "%.2f", live.outInRatio)))")
        }
        // Destination entropy collapse = funneling (exfil shape).
        let de = baseline.destEntropy - live.destEntropy
        if de > 2.0 && baseline.destEntropy > 2 {
            reasons.append("destinations funneled (entropy \(String(format: "%.1f", baseline.destEntropy)) → \(String(format: "%.1f", live.destEntropy)) bits)")
        }

        return DriftResult(process: process, score: Double(reasons.count) / Double(componentCount),
                           reasons: reasons, baseline: baseline, live: live, firedAt: now)
    }

    // MARK: observation

    /// Feed the current connection snapshot. Returns one `DriftResult` per
    /// process that crossed the drift threshold *and* the cooldown — Wiretap
    /// returns an alert only then, and the same rule keeps the UI quiet.
    /// Sorted by process name so a run is reproducible.
    @discardableResult
    public func observe(_ connections: [Connection], now: Date) -> [DriftResult] {
        var fired: [DriftResult] = []
        lock.withLock {
            // Group the snapshot by process first: one process whose list is
            // long must not starve the others of a scoring pass.
            var byProcess: [String: [Connection]] = [:]
            for c in connections {
                let key = Self.key(c.app.name)
                if baselines[key] == nil && cursors[key] == nil && cursors.count >= maxProcesses { continue }
                byProcess[key, default: []].append(c)
            }
            for key in byProcess.keys.sorted() {
                if let result = observeProcess(key, connections: byProcess[key] ?? [], now: now) { fired.append(result) }
            }
        }
        return fired
    }

    /// Wiretap `observe`, one process, called with the lock held.
    private func observeProcess(_ key: String, connections: [Connection], now: Date) -> DriftResult? {
        let deltas = deltas(for: key, connections: connections)
        guard !deltas.isEmpty else { return nil }
        guard let name = displayNames[key] else { return nil }

        // Wiretap feeds the baseline window unconditionally — it keeps learning
        // so a later `rebaseline` has today's behaviour to move to.
        var baselineWindow = baselineWindows[key] ?? FlowMetabolism()
        for d in deltas { d.add(to: &baselineWindow, now: now) }
        baselineWindows[key] = baselineWindow

        if baselines[key] == nil {
            if baselineWindow.flows >= minBaselineFlows {
                baselines[key] = baselineWindow.profile()
                liveWindows.removeValue(forKey: key)   // learning is not evidence
            }
            return nil
        }

        var live = liveWindows[key] ?? FlowMetabolism()
        for d in deltas { d.add(to: &live, now: now) }

        if live.flows < minBaselineFlows || dismissed.contains(key) {
            liveWindows[key] = live
            return nil
        }

        // Non-overlapping windows: consumed at the boundary, drift or not.
        let profile = live.profile()
        liveWindows[key] = FlowMetabolism()

        let baseline = baselines[key]!
        let result = Self.drift(baseline: baseline, live: profile, process: name, at: now)
        guard result.driftedFeatureCount >= driftThreshold else { return nil }
        if let last = lastAlert[key], now.timeIntervalSince(last) < alertCooldown { return nil }
        lastAlert[key] = now
        return result
    }

    /// Turn a snapshot into per-connection deltas.
    ///
    /// A 24 h window rolls: a flow record can lose `connectionCount` and byte
    /// totals as old traffic ages out. A negative delta would corrupt the
    /// metabolism, so that record is re-seeded instead — the aged-out traffic is
    /// simply never observed, which is what a rolling window means.
    private func deltas(for key: String, connections: [Connection]) -> [FlowDelta] {
        var cursor = cursors[key] ?? ProcessCursor(connections: [:], flows: 0)
        if let first = connections.first?.app.name, displayNames[key] == nil { displayNames[key] = first }

        var out: [FlowDelta] = []
        var total = 0
        for c in connections {
            let sent = Int64(truncatingIfNeeded: c.bytesSent)
            let received = Int64(truncatingIfNeeded: c.bytesReceived)
            let previous = cursor.connections[c.id]
            var flows = c.connectionCount - (previous?.flows ?? 0)
            var bytesOut = sent - (previous?.bytesOut ?? 0)
            var bytesIn = received - (previous?.bytesIn ?? 0)
            if flows < 0 || bytesOut < 0 || bytesIn < 0 {
                // Window rolled for this record: re-seed the cursor and observe
                // nothing. A rolling window does not produce negative flows.
                flows = 0; bytesOut = 0; bytesIn = 0
            }
            cursor.connections[c.id] = ConnectionCursor(flows: c.connectionCount, bytesOut: sent,
                                                        bytesIn: received, lastSeen: c.lastSeen)
            guard flows > 0 || bytesOut > 0 || bytesIn > 0 else { continue }
            total += flows
            out.append(FlowDelta(flows: flows, bytesOut: bytesOut, bytesIn: bytesIn,
                                 destination: c.endpoint.displayHost, firstSeen: c.firstSeen,
                                 lastSeen: c.lastSeen, previousLastSeen: previous?.lastSeen))
        }
        cursor.flows += total
        cursors[key] = cursor
        return out
    }

    struct FlowDelta {
        var flows: Int
        var bytesOut: Int64
        var bytesIn: Int64
        var destination: String
        var firstSeen: Date
        var lastSeen: Date
        var previousLastSeen: Date?

        func add(to metabolism: inout FlowMetabolism, now: Date) {
            metabolism.addWindow(flows: flows, bytesOut: bytesOut, bytesIn: bytesIn,
                                 destination: destination, firstSeen: firstSeen,
                                 lastSeen: lastSeen, previousLastSeen: previousLastSeen)
        }
    }

    // MARK: control

    /// Wiretap `rebaseline`: move the baseline to the window learned so far —
    /// the "legit update, my bad" button. Also clears a dismissal.
    public func rebaseline(process: String) -> Bool {
        lock.withLock {
            let key = Self.key(process)
            guard let window = baselineWindows[key] else { return false }
            baselines[key] = window.profile()
            liveWindows.removeValue(forKey: key)
            dismissed.remove(key)
            return true
        }
    }

    /// Wiretap `dismiss`: stop scoring this process until it is re-baselined.
    public func dismiss(process: String) {
        _ = lock.withLock { dismissed.insert(Self.key(process)) }
    }

    public func isDismissed(process: String) -> Bool {
        lock.withLock { dismissed.contains(Self.key(process)) }
    }

    /// Forget everything about one process: baseline, windows, cursors, cooldown.
    public func reset(process: String) {
        let key = Self.key(process)
        lock.withLock {
            baselines.removeValue(forKey: key)
            baselineWindows.removeValue(forKey: key)
            liveWindows.removeValue(forKey: key)
            lastAlert.removeValue(forKey: key)
            cursors.removeValue(forKey: key)
            dismissed.remove(key)
        }
    }

    public func resetAll() {
        lock.withLock {
            baselines.removeAll(); baselineWindows.removeAll(); liveWindows.removeAll()
            lastAlert.removeAll(); cursors.removeAll(); dismissed.removeAll()
        }
    }

    public func baseline(for process: String) -> FlowDNA? {
        lock.withLock { baselines[Self.key(process)] }
    }

    /// Wiretap `status()`.
    public struct Status: Sendable, Hashable {
        public let baselined: Int
        /// Processes still under their flow floor (learning silently).
        public let learning: Int
        /// Processes whose live window is accumulating against a baseline.
        public let tracking: Int
    }

    public var status: Status {
        lock.withLock {
            Status(baselined: baselines.count,
                   learning: baselineWindows.count - baselines.count,
                   tracking: liveWindows.count)
        }
    }

    static func key(_ processName: String) -> String { processName.lowercased() }
}
