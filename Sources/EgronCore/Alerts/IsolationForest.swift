import Foundation

/// SplitMix64: a 64-bit counter-based PRNG (Steele/Dwyer/Laarman). Chosen over
/// `SystemRandom`/`GKMersenneTwister` so a fit is byte-for-byte reproducible across runs,
/// machines and Swift versions — anomaly scores feed alerts the user sees twice, and a
/// non-deterministic forest would rewrite them on every recompute.
struct SplitMix64: Sendable {
    var state: UInt64

    init(seed: UInt64) { state = seed }

    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }

    /// Uniform in [0, 1) with the full 53 bits of the mantissa.
    mutating func nextUnitDouble() -> Double { Double(next() >> 11) / Double(1 << 53) }

    /// Uniform integer in `0 ..< bound`, rejecting the wrap-around tail so the low values
    /// are not biased upward the way a bare `%` biases them.
    mutating func nextInt(below bound: Int) -> Int {
        precondition(bound > 0, "nextInt(below:) needs a positive bound")
        let limit = UInt64(bound)
        let ceiling = UInt64.max - (UInt64.max % limit)
        while true {
            let draw = next()
            if draw <= ceiling { return Int(draw % limit) }
        }
    }
}

/// Bounded isolation forest (Liu, Ting & Zhou 2008), ported from Wiretap
/// `backend/detection/iforest.py`: random trees split the training window on random
/// feature/value pairs; anomalies isolate in few splits, so the score is
/// `2 ^ (-E[h] / c(ψ))`, where `c(n)` is the expected path length of an unsuccessful BST
/// search on `n` points.
///
/// Scope, unchanged from the original: this is UNSUPERVISED outlier scoring over Egron's
/// own flow summaries. It complements the heuristic detectors, it carries no learned notion
/// of "malware" (there are no labels), and a high score only ever means "unusual compared
/// with this machine's recent traffic".
///
/// Everything is a value type, so the forest is `Sendable` and can cross the engine's
/// actor hops; trees are immutable once built, which is why scoring is non-mutating while
/// fitting is not.
public struct IsolationForest: Sendable {
    /// A tree node. `leaf(size:)` holds the number of training points that fell with it,
    /// which supplies the expected remaining path length when a query lands there.
    indirect enum Node: Sendable {
        case leaf(size: Int)
        case split(feature: Int, threshold: Double, left: Node, right: Node)
    }

    /// Below this many rows there is nothing honest to say about "usual", so `fit` refuses
    /// and `score` stays at 0 — mirroring the Python's floor rather than inventing a
    /// baseline from a handful of flows.
    public static let minTrainingRows = 16

    private let treeLimit: Int
    private let subsampleLimit: Int
    private let depthCap: Int
    private var rng: SplitMix64
    private var trees: [Node] = []
    /// `c(ψ)` captured at fit time; the normaliser must stay fixed between refits or the
    /// same flow would change score purely because the window grew.
    private var normalizer = 1.0
    private var featureCount = 0

    /// - Parameters:
    ///   - nTrees: trees per fit (Wiretap's 64: enough to flatten the variance, cheap enough
    ///     to refit on a timer inside a network extension).
    ///   - subsample: rows drawn per tree — the paper's ψ, memory-bounded regardless of uptime.
    ///   - maxDepth: hard depth cap, so a forest on near-duplicate flows cannot build a
    ///     degenerate deep spine.
    ///   - seed: fixed by default; tests and reproducible alerts depend on it.
    public init(nTrees: Int = 64, subsample: Int = 256, maxDepth: Int = 8, seed: UInt64 = 0x5EED) {
        treeLimit = max(0, nTrees)
        subsampleLimit = max(2, subsample)
        depthCap = max(1, maxDepth)
        rng = SplitMix64(seed: seed)
    }

    public var treeCount: Int { trees.count }
    public var isFitted: Bool { !trees.isEmpty }

    /// Builds the forest on `data` and returns the number of trees fitted (0 when the
    /// window is too small, or when no row is usable). Replaces any previous forest.
    @discardableResult
    public mutating func fit(_ data: [[Double]]) -> Int {
        trees = []
        // NaN/Inf compare false against every threshold, which would silently funnel whole
        // subtrees down one branch; rows with a ragged width would mis-index features.
        let finite = data.filter { row in row.allSatisfy(\.isFinite) }
        guard finite.count >= Self.minTrainingRows, let width = finite.first?.count, width > 0 else { return 0 }
        let rows = finite.filter { $0.count == width }
        guard rows.count >= Self.minTrainingRows else { return 0 }

        featureCount = width
        // The Python normalises by the configured ψ; that is only right when the window is
        // always full. Normalise by the sample actually used so scores stay centred near 0.5
        // for a young history instead of drifting toward 1.
        normalizer = Self.expectedPathLength(min(subsampleLimit, rows.count))

        for _ in 0 ..< treeLimit {
            // A fresh subsample per tree (paper-standard): sharing one subsample correlates
            // every tree and throws away the diversity the ensemble exists to provide.
            let sample = rows.count <= subsampleLimit ? rows : subsample(rows, count: subsampleLimit)
            trees.append(build(sample, depth: 0))
        }
        return trees.count
    }

    /// Anomaly score in `0...1`: ~0.5 is an average point of the training window, →1 is
    /// isolated, →0 is deep inside the bulk. Returns 0 when there is nothing to compare
    /// against (unfitted forest, non-finite or too-narrow vector) — same convention as the
    /// Python, where an empty forest scores 0.
    public func score(_ x: [Double]) -> Double {
        guard !trees.isEmpty, x.count >= featureCount, x.allSatisfy(\.isFinite) else { return 0 }
        let meanPath = trees.reduce(0.0) { $0 + Self.pathLength(of: x, in: $1) } / Double(trees.count)
        return pow(2.0, -meanPath / normalizer)
    }

    /// Expected path length of an unsuccessful BST search on `n` points:
    /// `c(n) = 2H(n-1) − 2(n−1)/n`, with `H` approximated by `ln(n−1) + γ`.
    static func expectedPathLength(_ n: Int) -> Double {
        guard n > 1 else { return 1 }
        let harmonic = log(Double(n - 1)) + 0.577_215_664_9   // Euler–Mascheroni
        return 2 * harmonic - 2 * Double(n - 1) / Double(n)
    }

    // MARK: - Building

    private mutating func subsample(_ rows: [[Double]], count: Int) -> [[Double]] {
        var pool = rows
        // Partial Fisher–Yates: only the first `count` slots need to be settled.
        for index in 0 ..< count {
            let pick = index + rng.nextInt(below: pool.count - index)
            pool.swapAt(index, pick)
        }
        return Array(pool.prefix(count))
    }

    private mutating func build(_ points: [[Double]], depth: Int) -> Node {
        if points.count <= 1 || depth >= depthCap { return .leaf(size: points.count) }

        let width = points[0].count
        var lows = [Double](repeating: 0, count: width)
        var highs = [Double](repeating: 0, count: width)
        var candidates: [Int] = []
        for feature in 0 ..< width {
            var lo = points[0][feature], hi = points[0][feature]
            for point in points {
                if point[feature] < lo { lo = point[feature] }
                if point[feature] > hi { hi = point[feature] }
            }
            lows[feature] = lo; highs[feature] = hi
            // Split only on features with real variance in this subset. Constant columns
            // (a direction placeholder, a fixed hour) separate nothing, and picking them
            // built degenerate fat leaves that compressed every score toward 0.5.
            if lo != hi { candidates.append(feature) }
        }
        guard !candidates.isEmpty else { return .leaf(size: points.count) }

        let feature = candidates[rng.nextInt(below: candidates.count)]
        let threshold = lows[feature] + (highs[feature] - lows[feature]) * rng.nextUnitDouble()
        var left: [[Double]] = []
        var right: [[Double]] = []
        left.reserveCapacity(points.count)
        right.reserveCapacity(points.count)
        for point in points {
            if point[feature] < threshold { left.append(point) } else { right.append(point) }
        }
        // A threshold that separates nothing (possible with duplicates at both extremes)
        // would recurse forever; make it a leaf instead.
        if left.isEmpty || right.isEmpty { return .leaf(size: points.count) }
        return .split(feature: feature, threshold: threshold,
                      left: build(left, depth: depth + 1),
                      right: build(right, depth: depth + 1))
    }

    // MARK: - Scoring

    /// Path length of `x` in one tree plus the expected remainder `c(size)` at the leaf it
    /// lands on — the unbiased estimate of the depth an infinite-data tree would have given.
    static func pathLength(of x: [Double], in tree: Node) -> Double {
        var node = tree
        var depth = 0.0
        while true {
            switch node {
            case .leaf(let size):
                return depth + expectedPathLength(size)
            case .split(let feature, let threshold, let left, let right):
                node = x[feature] < threshold ? left : right
                depth += 1
            }
        }
    }
}
