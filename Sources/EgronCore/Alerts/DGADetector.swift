import Foundation

/// One DGA/suspicious-domain finding: the label that tripped, the host it was seen in,
/// the label's Shannon entropy in bits/char, and the human-readable reasons.
///
/// Ported from Wiretap `backend/detection/dga.py`. `DGAReport` is deliberately small and
/// `Hashable` so a recompute over the same history produces the identical value — the id
/// of a `SecurityAlert` is derived from its entity, and dedupe relies on reports comparing
/// equal across runs (hence the rounded `entropy`).
public struct DGAReport: Sendable, Hashable {
    /// The label that scored badly — usually the registrable part ("xkqzrtvplm").
    public let label: String
    /// The whole host the label came from, normalized.
    public let domain: String
    /// Shannon entropy of `label` in bits/char, rounded to 2 decimals for stable hashing.
    public let entropy: Double
    /// Why this label looks generated, most specific first.
    public let reasons: [String]

    public init(label: String, domain: String, entropy: Double, reasons: [String]) {
        self.label = label; self.domain = domain; self.entropy = entropy; self.reasons = reasons
    }
}

/// Domain-generation-algorithm heuristics over hostnames, with no lookup of any kind.
///
/// Ported from Wiretap `backend/detection/dga.py`: dictionary words sit around 2.3–3.1
/// bits/char while random strings sit 3.8+, so the score combines entropy with shape
/// (vowel ratio, longest consonant run, digit noise, nesting depth). A host only flags
/// when entropy AND shape agree, so `duckduckgo`, `akamaihd` and `amazonaws` stay quiet.
///
/// Honest limits, unchanged from the original: this is a lexical heuristic. No WHOIS, no
/// registration age, no reputation feed — Egron only ever sees flow metadata, so a fresh
/// domain cannot be dated locally and a short label cannot be judged at all.
public enum DGADetector {
    /// Labels shorter than this are not judged. In practice entropy itself is the bound:
    /// 3.4 bits/char needs at least 11 distinct positions (log2 n ≥ 3.4), so this only
    /// keeps obviously unjudgeable fragments out of the loop.
    public static let minLabelLength = 6
    /// Entropy that flags when at least one shape anomaly agrees.
    public static let entropyThreshold = 3.4
    /// Entropy that flags on its own.
    public static let highEntropyThreshold = 4.0
    /// Lower entropy floor for the one shape signal that does not need the full
    /// entropy budget: a label with zero repeated characters and almost no vowels.
    /// A 10-character dictionary word always repeats at least one letter, so
    /// `xkqzrtvplm` (log2 10 = 3.32 bits/char) reads as generated even though it sits
    /// just under `entropyThreshold`.
    public static let unrepeatingEntropyFloor = 3.2

    private static let vowels: Set<Character> = ["a", "e", "i", "o", "u"]

    /// Parents whose left-hand labels are legitimately random (CDN buckets, cloud tenants).
    /// Copied from `dga.py::_SKIP_LEFT`; scoring `d1f2h3j5k7q9.cloudfront.net` would only
    /// teach the user to ignore the detector.
    static let knownGoodParents: Set<String> = [
        "amazonaws", "azure", "cloudfront", "akamaized", "akamai", "akamaihd", "fastly",
        "cloudflare", "googleusercontent", "fbcdn", "edgesuite", "edgekey", "azurewebsites",
    ]

    /// Scores one host. `nil` means "clean or unscorable" (IP literal, single label,
    /// non-ASCII noise, or a label too short to judge lexically).
    public static func score(host: String) -> DGAReport? {
        let name = DomainName.normalize(host)
        guard name.contains("."), !name.contains(":"), IPAddress(name) == nil else { return nil }
        let labels = name.split(separator: ".", omittingEmptySubsequences: true).map(String.init)
        guard labels.count >= 2 else { return nil }
        // A host of only numeric labels is a mangled IP literal, not a name.
        if labels.allSatisfy({ !$0.isEmpty && $0.allSatisfy(\.isNumber) }) { return nil }

        var best: (report: DGAReport, confidence: Double)?
        // The final label is the public suffix — never the interesting one, matching the
        // Python, which only ever scores `labels[-2]` (or deeper below a CDN parent).
        for index in 0 ..< labels.count - 1 {
            let label = labels[index]
            guard label.count >= minLabelLength, !knownGoodParents.contains(label) else { continue }
            // Generalises the Python's CDN carve-out: any label directly under a
            // known-good parent is provider-generated and must not score.
            if knownGoodParents.contains(labels[index + 1]) { continue }
            guard isScorable(label) else { continue }

            let entropy = shannonEntropy(of: label)
            let vowelRatio = Double(label.filter { vowels.contains($0) }.count) / Double(label.count)
            let digitRatio = Double(label.filter(\.isNumber).count) / Double(label.count)
            let run = longestConsonantRun(of: label)
            let unrepeating = Set(label).count == label.count

            var reasons: [String] = []
            if vowelRatio < 0.15 { reasons.append("almost no vowels") }
            if run >= 5 { reasons.append("\(run)-consonant run") }
            if digitRatio > 0.2 { reasons.append("digit-heavy") }
            if labels.count >= 4 { reasons.append("deeply nested") }

            var confidence = 0.0
            if entropy >= highEntropyThreshold {
                confidence = 1.0
            } else if entropy >= entropyThreshold, !reasons.isEmpty {
                confidence = 0.7
            } else if entropy >= unrepeatingEntropyFloor, unrepeating, vowelRatio < 0.15 {
                confidence = 0.7
                reasons.append("no repeated characters")
            } else {
                continue
            }
            // Long and deeply nested is the classic C2 fingerprint.
            if label.count >= 20 { confidence = min(1.0, confidence + 0.1) }
            reasons.insert(String(format: "entropy %.1f bits/char", entropy), at: 0)

            let rounded = (entropy * 100).rounded() / 100
            let report = DGAReport(label: label, domain: name, entropy: rounded, reasons: reasons)
            if best == nil || confidence > best!.confidence
                || (confidence == best!.confidence && rounded > best!.report.entropy) {
                best = (report, confidence)
            }
        }
        return best?.report
    }

    /// ASCII letters/digits/hyphens only. IDNA (`xn--…`) labels are skipped on purpose:
    /// punycode is base36 by construction, so it always looks generated and never is.
    static func isScorable(_ label: String) -> Bool {
        guard !label.hasPrefix("xn--") else { return false }
        return label.unicodeScalars.allSatisfy { scalar in
            (CharacterSet.alphanumerics.contains(scalar) && scalar.isASCII) || scalar == "-"
        }
    }

    /// Shannon entropy in bits/char over the label's own alphabet.
    static func shannonEntropy(of label: String) -> Double {
        guard !label.isEmpty else { return 0 }
        var counts: [Character: Int] = [:]
        for ch in label { counts[ch, default: 0] += 1 }
        let n = Double(label.count)
        return counts.values.reduce(0) { total, count in
            let p = Double(count) / n
            return total - p * log2(p)
        }
    }

    /// Longest run of non-vowels. Digits and hyphens count as consonants, as in the Python:
    /// the point is "this is not pronounceable", not strict phonetics.
    static func longestConsonantRun(of label: String) -> Int {
        var best = 0, run = 0
        for ch in label {
            if vowels.contains(ch) { run = 0 } else { run += 1; best = max(best, run) }
        }
        return best
    }
}
