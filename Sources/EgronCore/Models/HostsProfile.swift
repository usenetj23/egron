import Foundation

/// One version of the system hosts file. At most one profile is on; applying writes its text to /etc/hosts.
public struct HostsProfile: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var name: String
    public var content: String
    public var isEnabled: Bool

    public init(id: UUID = UUID(), name: String, content: String = "", isEnabled: Bool = false) {
        self.id = id; self.name = name; self.content = content; self.isEnabled = isEnabled
    }

    public static let maxProfiles = 100
}

/// Reading and checking the text of a hosts file.
public enum HostsFile {
    public static let maxBytes = 1_000_000

    public struct Line: Sendable, Hashable {
        public var number: Int
        public var address: String
        public var names: [String]
    }

    public struct Problem: Sendable, Hashable {
        public var line: Int
        public var text: String
    }

    public struct Report: Sendable, Hashable {
        public var lines: [Line] = []
        public var problems: [Problem] = []
        /// Public addresses, when the file also holds private or loopback ones.
        public var mixedPublic: [String] = []
        /// Whether the text may be written at all.
        public var isWritable = true
    }

    public static func analyze(_ content: String) -> Report {
        var report = Report()
        if content.utf8.count > maxBytes {
            report.isWritable = false
            report.problems.append(Problem(line: 0, text: "The file is larger than \(maxBytes / 1000) KB."))
        }
        if content.contains("\0") {
            report.isWritable = false
            report.problems.append(Problem(line: 0, text: "The text holds a null character."))
        }
        guard report.isWritable else { return report }
        for (index, raw) in content.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).enumerated() {
            let number = index + 1
            let text = raw.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
            let tokens = text.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard let first = tokens.first else { continue }
            let bare = first.split(separator: "%").first.map(String.init) ?? first
            guard IPAddress(bare) != nil else {
                report.problems.append(Problem(line: number, text: "“\(first)” is not an IP address."))
                continue
            }
            let names = Array(tokens.dropFirst())
            if names.isEmpty { report.problems.append(Problem(line: number, text: "No host name after \(first).")) }
            for name in names where !isHostName(name) {
                report.problems.append(Problem(line: number, text: "“\(name)” is not a host name."))
            }
            report.lines.append(Line(number: number, address: first, names: names))
        }
        let addresses = report.lines.compactMap { IPAddress($0.address.split(separator: "%").first.map(String.init) ?? $0.address) }
        let hasLocal = addresses.contains { $0.isLocalNetwork || $0.isLoopback }
        let publicOnes = addresses.filter { !($0.isLocalNetwork || $0.isLoopback) }
        if hasLocal, !publicOnes.isEmpty { report.mixedPublic = Array(Set(publicOnes.map(\.description))).sorted() }
        return report
    }

    /// Letters, digits, hyphens, dots and underscores in labels, 253 characters at most. "localhost" and the like count.
    static func isHostName(_ name: String) -> Bool {
        guard !name.isEmpty, name.utf8.count <= 253 else { return false }
        return name.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
            !label.isEmpty && label.utf8.count <= 63 && label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
        }
    }

    /// Profiles from a HostSwitch `profiles.json`: id and name are kept for new ones, text is checked like any other.
    public static func profiles(fromHostSwitch data: Data) throws -> [HostsProfile] {
        struct File: Decodable {
            struct Item: Decodable { var name: String; var content: String }
            var profiles: [Item]
        }
        guard data.count <= 20_000_000 else { throw CocoaError(.fileReadTooLarge) }
        let file = try JSONDecoder().decode(File.self, from: data)
        return file.profiles.prefix(HostsProfile.maxProfiles).compactMap { item in
            let name = item.name.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !name.isEmpty, analyze(item.content).isWritable else { return nil }
            return HostsProfile(name: name, content: item.content)
        }
    }
}
