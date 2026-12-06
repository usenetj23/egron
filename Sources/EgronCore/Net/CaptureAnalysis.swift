import Foundation

/// Everything Egron can say about a saved capture: what it holds and the payload signals in it.
public struct CaptureAnalysis: Sendable {
    /// Larger files are not read into memory.
    public static let maximumBytes = 256 * 1_048_576

    public enum Failure: Error, Equatable, Sendable {
        case unreadable
        case tooLarge

        public var message: String {
            switch self {
            case .unreadable: "The file could not be read."
            case .tooLarge: "The file is too large to analyze here. Open it in a pcap analyzer."
            }
        }
    }

    public let summary: PcapReader.CaptureSummary
    public let report: PcapSignalReport

    /// The imported packet rules, when there are any, and what they found here.
    public let rules: PacketRuleSet?
    public let ruleMatches: [PacketRuleSet.Match]

    public init(data: Data, rules: PacketRuleSet? = nil) {
        summary = PcapReader.summarize(data, maxFlows: 200)
        report = PcapSignals.scan(data)
        self.rules = rules
        ruleMatches = rules?.matches(in: data) ?? []
    }

    public static func load(_ url: URL, rulesAt: URL? = nil) throws(Failure) -> CaptureAnalysis {
        let size = (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize
        guard let size else { throw .unreadable }
        guard size <= maximumBytes else { throw .tooLarge }
        guard let data = try? Data(contentsOf: url) else { throw .unreadable }
        let rules = rulesAt.flatMap { try? String(contentsOf: $0, encoding: .utf8) }.map(PacketRuleSet.init(text:))
        return CaptureAnalysis(data: data, rules: rules)
    }

    /// The signals as text lines.
    public var signalLines: [String] {
        report.signals.map { signal in
            var line = "\(signal.kind.title): \(signal.srcIP) → \(signal.dstIP):\(signal.dstPort): \(signal.detail)"
            if let sni = signal.sni { line += ", sni=\(sni)" }
            return line
        }
    }

    /// What the local model is given.
    public var digest: String {
        var text = PcapReader.digestText(summary)
        text += "\n\nPayload signals:\n" + (report.signals.isEmpty ? "None found in this capture." : signalLines.joined(separator: "\n"))
        if !ruleMatches.isEmpty {
            text += "\n\nRule matches:\n" + ruleMatches.map(\.line).joined(separator: "\n")
        }
        if report.truncated { text += "\n(scan capped at \(PcapSignals.maxPacketCount) packets)" }
        return text
    }
}
