import Foundation

/// Per-flow feature vector for anomaly detection.
///
/// Eight dimensions computable from the flow metadata Egron actually has —
/// richer than the four dimensions Wiretap's isolation forest uses, in the
/// spirit of the NeuroWall/qaegis feature sets, but every dimension derives
/// from recorded connection aggregates, never from packet payloads.
public struct FlowFeatures: Sendable, Hashable {
    public var uploadBytes: Double
    public var downloadBytes: Double
    public var connections: Double
    public var meanInterval: Double
    public var span: Double
    public var port: Double
    public var bytesPerConnection: Double
    public var uploadShare: Double

    /// Human-readable dimension names — the deviation evidence in an alert
    /// names the feature that moved, in plain words.
    public static let names = ["upload bytes", "download bytes", "connection count",
                               "mean interval", "active span", "port",
                               "bytes per connection", "upload share"]

    public var vector: [Double] {
        [uploadBytes, downloadBytes, connections, meanInterval, span, port, bytesPerConnection, uploadShare]
    }

    public init(uploadBytes: Double, downloadBytes: Double, connections: Double, meanInterval: Double,
                span: Double, port: Double, bytesPerConnection: Double, uploadShare: Double) {
        self.uploadBytes = uploadBytes; self.downloadBytes = downloadBytes; self.connections = connections
        self.meanInterval = meanInterval; self.span = span; self.port = port
        self.bytesPerConnection = bytesPerConnection; self.uploadShare = uploadShare
    }

    public static func extract(from c: Connection) -> FlowFeatures {
        let span = max(0, c.lastSeen.timeIntervalSince(c.firstSeen))
        let meanInterval = span / Double(max(1, c.connectionCount - 1))
        let total = Double(c.bytesSent &+ c.bytesReceived)
        let perConnection = total / Double(max(1, c.connectionCount))
        let share = total > 0 ? Double(c.bytesSent) / total : 0
        return FlowFeatures(uploadBytes: log1p(Double(c.bytesSent)),
                            downloadBytes: log1p(Double(c.bytesReceived)),
                            connections: log1p(Double(c.connectionCount)),
                            meanInterval: log1p(meanInterval),
                            span: log1p(span),
                            port: Double(c.endpoint.port) / 65_535,
                            bytesPerConnection: log1p(perConnection),
                            uploadShare: share)
    }
}

/// Robust population statistics over flow feature vectors — the no-ML half of
/// the first step of anomaly detection (z-score and EWMA). Median + MAD (Iglewicz &
/// Hoaglin's modified z-score) resists the outliers it is meant to find, so
/// one huge flow cannot drag the baseline toward itself the way mean/std would.
public struct AnomalyPopulation: Sendable {
    /// Modified-z cutoff; 3.5 is the Iglewicz–Hoaglin recommendation.
    public static let zThreshold = 3.5

    private let medians: [Double]
    private let scales: [Double]

    /// `vectors` is the whole window's feature population (every remote flow).
    public init(vectors: [[Double]]) {
        let width = vectors.first?.count ?? 0
        medians = (0..<width).map { f in Self.median(vectors.map { $0[f] }) }
        scales = (0..<width).map { f in
            let col = vectors.map { $0[f] }
            let med = Self.median(col)
            let mad = Self.median(col.map { abs($0 - med) })
            // MAD collapses to zero on lumpy populations (most flows identical);
            // fall back to the mean absolute deviation, then to "no scale".
            return mad > 0 ? mad : Self.mean(col.map { abs($0 - med) })
        }
    }

    /// The strongest single-feature deviation of `v` from the population, in
    /// modified-z units; nil when nothing crosses `threshold`. The caller
    /// decides the population floor — a handful of samples makes the median
    /// meaningless, and the engine gates on its own minimum flow count.
    public func worstDeviation(of v: [Double], threshold: Double = AnomalyPopulation.zThreshold) -> (feature: Int, score: Double)? {
        guard medians.count == v.count, !v.isEmpty else { return nil }
        var best: (Int, Double)?
        for f in v.indices {
            guard scales[f] > 1e-9 else { continue }
            let z = 0.6745 * (v[f] - medians[f]) / scales[f]
            if abs(z) >= threshold, best == nil || abs(z) > abs(best!.1) { best = (f, z) }
        }
        return best
    }

    static func median(_ xs: [Double]) -> Double {
        guard !xs.isEmpty else { return 0 }
        let s = xs.sorted()
        let m = s.count / 2
        return s.count % 2 == 1 ? s[m] : (s[m - 1] + s[m]) / 2
    }

    static func mean(_ xs: [Double]) -> Double {
        xs.isEmpty ? 0 : xs.reduce(0, +) / Double(xs.count)
    }
}

/// Per-app exponentially weighted baseline of traffic volume — the learned
/// "normal" half of the volume detector. West's (1992) incremental formulas fold the mean
/// and variance in one pass per completed minute bucket, so maintaining the
/// baseline costs nothing and never stores raw history.
///
/// Limits, stated honestly: the baseline exists only after `minSamples`
/// completed minutes of history for that app; it scores upward deviations
/// only (a volume collapse is not the threat this watches); and it learns from
/// this machine's own ledger, so a fresh install starts blind.
public struct TrafficBaseline: Sendable, Codable {
    public static let alpha = 0.15
    public static let minSamples = 12
    public static let zLimit = 4.0
    /// Per-minute decay of the peak envelope: a half-life of about 11.5 hours, so
    /// a burst the app makes every few minutes or hours stays part of its normal.
    public static let peakDecay = 0.999
    /// A minute must exceed the decayed peak by this factor to count as a deviation.
    public static let peakMargin = 1.5

    /// EWMA of bytes per minute bucket.
    public var mean: Double = 0
    /// EWMA variance (West), kept for the robust sigma in `zScore`.
    public var spread: Double = 0
    public var samples: Int = 0
    /// Slowly decaying maximum of the observed minutes. The EWMA mean of a
    /// bursty app sinks toward zero between bursts, so the z-score alone would
    /// flag every periodic sync; the envelope remembers how large its bursts are.
    public var peak: Double = 0

    public init(mean: Double = 0, spread: Double = 0, samples: Int = 0, peak: Double = 0) {
        self.mean = mean; self.spread = spread; self.samples = samples; self.peak = peak
    }

    /// Tolerant decoding: fields added in later versions fall back to defaults.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        mean = try c.decodeIfPresent(Double.self, forKey: .mean) ?? 0
        spread = try c.decodeIfPresent(Double.self, forKey: .spread) ?? 0
        samples = try c.decodeIfPresent(Int.self, forKey: .samples) ?? 0
        peak = try c.decodeIfPresent(Double.self, forKey: .peak) ?? 0
    }

    private enum CodingKeys: String, CodingKey { case mean, spread, samples, peak }

    /// One completed minute of traffic folded into the baseline.
    public mutating func observe(bytes: Double) {
        let d = bytes - mean
        mean += Self.alpha * d
        spread = (1 - Self.alpha) * (spread + Self.alpha * d * d)
        peak = max(peak * Self.peakDecay, bytes)
        samples += 1
    }

    /// How far `bytes` sits above the learned normal, in robust sigma units.
    /// Nil while the baseline is untrusted (too few samples) or the app has
    /// never been seen moving data — a zero-mean baseline cannot be exceeded
    /// in a meaningful sense, and dormancy waking up is other detectors' job.
    public func zScore(bytes: Double) -> Double? {
        guard samples >= Self.minSamples, mean > 0, bytes >= mean else { return nil }
        // The relative floor keeps a tight baseline from dividing by ~0 jitter;
        // 10% of the mean is still clearly-above-normal territory.
        let sigma = max(sqrt(spread), mean * 0.1)
        return (bytes - mean) / sigma
    }

    /// The z-score of a minute that counts as a deviation: at least `zLimit`
    /// sigma above the mean and clearly above the largest recent minute, so a
    /// burst of the size the app makes regularly is never a finding. Nil otherwise.
    public func deviation(bytes: Double) -> Double? {
        guard let z = zScore(bytes: bytes), z >= Self.zLimit, bytes > peak * Self.peakMargin else { return nil }
        return z
    }
}

/// Persistence envelope for the volume baselines: app id → baseline plus the
/// last minute bucket already folded in, so a restart resumes where it left off.
public struct VolumeBaselineState: Sendable, Codable {
    public var baselines: [String: TrafficBaseline]
    public var lastBucket: Int

    public init(baselines: [String: TrafficBaseline] = [:], lastBucket: Int = 0) {
        self.baselines = baselines; self.lastBucket = lastBucket
    }

    /// Tolerant decoding: keys added in later versions fall back to defaults.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        baselines = try c.decodeIfPresent([String: TrafficBaseline].self, forKey: .baselines) ?? [:]
        lastBucket = try c.decodeIfPresent(Int.self, forKey: .lastBucket) ?? 0
    }

    private enum CodingKeys: String, CodingKey { case baselines, lastBucket }
}