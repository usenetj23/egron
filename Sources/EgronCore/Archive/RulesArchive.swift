import Foundation

/// JSON format for exporting and importing rules. Import only decodes and validates data; nothing in the file is executed, fetched or resolved.
public struct RulesArchive: Codable, Sendable, Equatable {
    /// Version 2 marks a file whose meaning depends on its order or a switched off separator, so that a reader which
    /// would ignore those refuses it instead. Everything else is still written as version 1.
    public static let currentVersion = 2
    public static let maxBytes = 20 * 1024 * 1024

    public var version: Int
    public var exportedAt: Date
    public var groups: [RuleGroup]
    public var rules: [Rule]
    public var appGroups: [AppGroup]
    /// Absent in files from before host groups.
    public var hostGroups: [HostGroup]?
    /// Absent in files from before port groups.
    public var portGroups: [PortGroup]?
    /// Sections of the rule list. Absent in files from before they were exported.
    public var separators: [Separator]?
    /// Rule and blocklist ids, first to last, when rules are read top to bottom; nil while precedence decides.
    public var order: [UUID]?
    /// Names of the blocklists in `order`, by id, to find them where their ids differ.
    public var listNames: [String: String]?

    public struct Separator: Codable, Sendable, Equatable {
        public var id: UUID
        public var name: String
        public var color: GroupColor
        public var members: [UUID]
        public var groups: [UUID]
        public var excluded: [UUID]
        public var isBelow: Bool
        public var isOff: Bool
        public var automatic: String?

        public init(id: UUID, name: String, color: GroupColor, members: [UUID], groups: [UUID], excluded: [UUID],
                    isBelow: Bool, isOff: Bool, automatic: String?) {
            self.id = id; self.name = name; self.color = color; self.members = members; self.groups = groups
            self.excluded = excluded; self.isBelow = isBelow; self.isOff = isOff; self.automatic = automatic
        }
    }

    public init(exportedAt: Date = Date(), groups: [RuleGroup], rules: [Rule], appGroups: [AppGroup] = [], hostGroups: [HostGroup]? = nil, portGroups: [PortGroup]? = nil,
                separators: [Separator]? = nil, order: [UUID]? = nil, listNames: [String: String]? = nil) {
        self.version = order != nil || separators?.contains(where: \.isOff) == true ? Self.currentVersion : 1
        self.exportedAt = exportedAt; self.groups = groups; self.rules = rules; self.appGroups = appGroups; self.hostGroups = hostGroups
        self.portGroups = portGroups
        self.separators = separators; self.order = order; self.listNames = listNames
    }

    public enum ImportError: Error, Equatable, LocalizedError {
        case tooLarge, unsupportedVersion(Int), invalid(String)
        public var errorDescription: String? {
            switch self {
            case .tooLarge: "The file is too large to be a rules export."
            case .unsupportedVersion(let v): "This rules file uses format version \(v), which this version of Egron does not understand."
            case .invalid(let m): "The rules file is not valid: \(m)"
            }
        }
    }

    public func encoded() throws -> Data {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .iso8601
        e.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try e.encode(self)
    }

    /// Decodes and validates. Throws `ImportError` for anything malformed; never partially imports.
    public static func decode(_ data: Data) throws -> RulesArchive {
        guard data.count <= maxBytes else { throw ImportError.tooLarge }
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        let archive: RulesArchive
        do { archive = try d.decode(RulesArchive.self, from: data) }
        catch { throw ImportError.invalid(String(describing: error)) }
        guard archive.version <= currentVersion else { throw ImportError.unsupportedVersion(archive.version) }
        for group in archive.hostGroups ?? [] {
            if group.entries.count > HostGroup.maxEntries || group.entries.contains(where: { !HostGroup.isValid($0) }) {
                throw ImportError.invalid("host group “\(group.name)” has too many or unreadable entries")
            }
        }
        for group in archive.portGroups ?? [] {
            if group.entries.count > PortGroup.maxEntries || group.entries.contains(where: { !PortGroup.isValid($0) }) {
                throw ImportError.invalid("port group “\(group.name)” has too many or unreadable entries")
            }
        }
        let groupIDs = Set(archive.groups.map(\.id))
        for rule in archive.rules {
            if let issue = RuleValidator.validate(rule).first { throw ImportError.invalid("rule “\(rule.displayName())”: \(issue)") }
            if !groupIDs.contains(rule.groupID) { throw ImportError.invalid("rule “\(rule.displayName())” refers to a missing group") }
        }
        return archive
    }
}

public enum RuleValidator {
    /// Problems that make a rule unusable. Empty means valid.
    public static func validate(_ rule: Rule) -> [String] {
        var issues: [String] = []
        switch rule.condition.server {
        case .host(let h): if !DomainName.isValid(h) { issues.append("“\(h)” is not a valid host name") }
        case .domain(let d): if !DomainName.isValid(d) { issues.append("“\(d)” is not a valid domain") }
        case .any, .cidr, .group: break
        }
        if rule.action == .pass, rule.extras?.isEmpty != false { issues.append("a rule that only continues needs something to do") }
        if case .range(let lo, let hi) = rule.condition.port, lo > hi { issues.append("port range \(lo) to \(hi) is reversed") }
        if case .single(let p) = rule.condition.port, p == 0 { issues.append("port 0 is not valid") }
        return issues
    }
}

/// Reads a blocklist as data: one entry per line, in any of the common formats. Plain domains (`ads.example`),
/// wildcard domains (`*.example`), hosts files (`0.0.0.0 ads.example`, also with several names on a line), adblock
/// domain rules (`||example^`, which cover the domain and its subdomains), IP addresses and CIDR ranges. `!` starts a
/// comment line, and so does `#` at the start of a line or after a space. Anything else is counted in
/// `rejectedLines` and skipped: adblock rules with options or exceptions, and cosmetic rules (`example.com##.ad`),
/// which hide part of a page and name no server to block.
public enum BlocklistParser {
    public struct Result: Sendable, Equatable {
        public var entries: [BlocklistEntry]
        public var rejectedLines: Int
        public var duplicates: Int
        /// The text holds more than `maxEntries` entries. `entries` stops at the limit and the list must not be used.
        public var isOverLimit = false
        /// The refresh interval the list's own header asks for (`# Expires: 12 hours`), set for downloaded lists.
        public var refreshInterval: TimeInterval? = nil
    }
    public static let maxBytes = 64 * 1024 * 1024
    /// The most entries one list may hold. The app and the filter extension each keep every entry in memory, and the
    /// largest lists in common use stay under half of this.
    public static let maxEntries = 1_000_000

    /// Names every hosts file maps to the Mac itself; they are not servers to block.
    static let hostsFileLocalNames: Set<String> = ["localhost", "localhost.localdomain", "local", "broadcasthost",
                                                   "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix",
                                                   "ip6-allnodes", "ip6-allrouters", "ip6-allhosts", "0.0.0.0"]
    static let hostsFileTargets: Set<String> = ["0.0.0.0", "127.0.0.1", "::1", "::", "255.255.255.255", "fe80::1%lo0", "ff00::0",
                                                "ff02::1", "ff02::2", "ff02::3"]

    public static func parse(_ text: String, maxEntries: Int = BlocklistParser.maxEntries, csvColumn: Int? = nil) -> Result {
        var seen = Set<String>(), entries: [BlocklistEntry] = [], rejected = 0, dupes = 0
        for rawLine in text.split(whereSeparator: \.isNewline) {
            if let column = csvColumn {
                // CSV feed: the indicator sits in a known column (TweetFeed keeps it in column 3, NetAPI in
                // column 0). A naive comma split is used; quoted fields with embedded commas are not
                // reassembled. Header words ("domain", "url") carry neither a dot nor a scheme, so they are
                // rejected like any other non-indicator.
                let csvFields = rawLine.split(separator: ",", omittingEmptySubsequences: false)
                guard column < csvFields.count else { rejected += 1; continue }
                var value = csvFields[column].trimmingCharacters(in: .whitespaces)
                value = value.trimmingCharacters(in: CharacterSet(charactersIn: "\""))
                guard !value.isEmpty else { continue }
                if value.hasPrefix("#") { continue }
                guard value.contains(".") || value.contains("://") else { rejected += 1; continue }
                guard let entry = BlocklistEntry(value) else { rejected += 1; continue }
                guard seen.insert(entry.value).inserted else { dupes += 1; continue }
                if entries.count == maxEntries {
                    return Result(entries: entries, rejectedLines: rejected, duplicates: dupes, isOverLimit: true)
                }
                entries.append(entry)
                continue
            }
            var fields = rawLine.split(whereSeparator: { $0 == " " || $0 == "\t" })
            if let first = fields.first?.first, first == "!" || first == "[" { continue }
            if let comment = fields.firstIndex(where: { $0.hasPrefix("#") }) { fields.removeSubrange(comment...) }
            guard !fields.isEmpty else { continue }
            // A `#` inside a field is an adblock cosmetic rule (`example.com##.ad`), not a comment after a domain.
            if fields.contains(where: { $0.contains("#") }) { rejected += 1; continue }
            let candidates: [String]
            if fields.count >= 2, hostsFileTargets.contains(String(fields[0])) {
                candidates = fields.dropFirst().filter { !hostsFileLocalNames.contains($0.lowercased()) }.map { String($0) }
                if candidates.isEmpty { continue }
            } else if fields.count == 1 {
                candidates = [adblockDomain(fields[0]).map { "*." + $0 } ?? String(fields[0])]
            } else { rejected += 1; continue }
            var invalid = false
            for candidate in candidates {
                guard let entry = BlocklistEntry(candidate) else { invalid = true; continue }
                guard seen.insert(entry.value).inserted else { dupes += 1; continue }
                if entries.count == maxEntries {
                    return Result(entries: entries, rejectedLines: rejected, duplicates: dupes, isOverLimit: true)
                }
                entries.append(entry)
            }
            if invalid { rejected += 1 }
        }
        return Result(entries: entries, rejectedLines: rejected, duplicates: dupes)
    }

    /// The domain of `||example.com^`, or `nil` for a rule with options or a path.
    private static func adblockDomain(_ field: Substring) -> String? {
        guard field.hasPrefix("||"), field.hasSuffix("^") else { return nil }
        let domain = field.dropFirst(2).dropLast()
        return domain.isEmpty || domain.contains(where: { "/^$*|".contains($0) }) ? nil : String(domain)
    }
}
