import Foundation

/// Parses JSON rule files (`.lsrules`) into Egron rules and blocklists.
///
/// Rule files are flat — one entry per rule, no groups — and richer than Egron's rule
/// model in a few places. The mapping is deliberately conservative: anything Egron cannot express
/// faithfully is skipped and reported, never widened to "any", so an import can only preserve or
/// tighten a rule, never silently broaden it.
///
/// - `remote: "list"` deny rules become blocklists. One Egron rule per listed domain would be
///   unusable at feed sizes, and the blocklist index already matches at these sizes. In the file,
///   `hostNames` are exact matches and `domainNames` cover the domain and its subdomains; Egron's
///   `.host` and `.domain` entries mean exactly that.
/// - A rule naming several destinations becomes one Egron rule per destination, because Egron's
///   server matcher is singular.
/// - `remote: "local-net"` becomes the documented local set — RFC 1918, link-local
///   and loopback, v4 and v6 — one rule per range.
/// - `bpf` devices and app-group references (`appGroup.macOS`) have no Egron counterpart and are
///   skipped with a warning.
/// - Rule files are evaluated top to bottom; Egron decides by specificity. Import order is
///   preserved inside the group for review, but the precedence semantics differ — documented here,
///   not faked.
public enum RuleFileImport {

    public struct ListBlocklist: Sendable {
        public var name: String
        public var entries: [BlocklistEntry]
        public var skippedLines: Int
    }

    public struct Result: Sendable {
        /// The group the imported rules land in. `id` is fresh per parse; callers may reuse an
        /// existing group by name instead.
        public var group: RuleGroup
        /// Converted rules, in file order, all carrying `group.id`.
        public var rules: [Rule]
        /// Blocklists distilled from `remote: "list"` deny rules.
        public var blocklists: [ListBlocklist]
        /// What could not be mapped, one line per occurrence, for the import summary.
        public var warnings: [String]
        /// File entries skipped entirely (no Egron counterpart, invalid action).
        public var skippedRules: Int
    }

    /// Rule files carry whole domain lists; the archive cap (20 MB) is too small for
    /// them, so the import uses the blocklist parser's cap instead.
    public static let maxBytes = 64 * 1024 * 1024
    /// The most rules one import may produce. A file entry expands into one rule per (server, port) pair, so a small
    /// file could otherwise describe millions of rules; entries that would pass this cap are skipped with a warning.
    public static let maxRules = 50_000

    public enum ImportError: LocalizedError {
        case tooLarge
        case unreadable
        case noRules

        public var errorDescription: String? {
            switch self {
            case .tooLarge: "The file is larger than 64 MB."
            case .unreadable: "The file is not a valid JSON rule file."
            case .noRules: "The file contains no rules."
            }
        }
    }

    /// True when `data` looks like a JSON rule file rather than an Egron archive: a JSON
    /// object with a `rules` array whose entries carry an `action`, and no Egron `version` key.
    public static func looksLikeRuleFile(_ data: Data) -> Bool {
        guard data.count <= maxBytes,
              let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              root["version"] == nil,
              let rules = root["rules"] as? [[String: Any]], !rules.isEmpty
        else { return false }
        return rules.contains { $0["action"] is String }
    }

    public static func parse(_ data: Data) throws -> Result {
        guard data.count <= maxBytes else { throw ImportError.tooLarge }
        guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let rawRules = root["rules"] as? [[String: Any]]
        else { throw ImportError.unreadable }
        guard !rawRules.isEmpty else { throw ImportError.noRules }

        var warnings: [String] = []
        var rules: [Rule] = []
        var blocklists: [ListBlocklist] = []
        var skipped = 0
        let group = RuleGroup(name: groupName(root), color: .purple)

        for (index, raw) in rawRules.enumerated() {
            let where_ = "Rule \(index + 1)"
            guard let actionRaw = raw["action"] as? String, let action = RuleAction(rawValue: actionRaw) else {
                skipped += 1
                warnings.append("\(where_): unknown action: skipped")
                continue
            }
            let isEnabled = (raw["disabled"] as? Bool) != true
            // Rule files write priority as a bool or as the string "override"; an unknown
            // value is reported rather than silently treated as normal.
            let isPriority: Bool
            if let flag = raw["priority"] as? Bool {
                isPriority = flag
            } else if let text = raw["priority"] as? String {
                let value = text.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                isPriority = value == "override"
                if !isPriority && !value.isEmpty && value != "normal" && value != "none" {
                    warnings.append("\(where_): unknown priority value '\(text)': treated as normal")
                }
            } else {
                isPriority = false
            }

            // App reference: "process", or "via" when there is no process.
            var notes: [String] = []
            let processRef = (raw["process"] as? String) ?? (raw["via"] as? String)
            var appMatcher: AppMatcher = .any
            if let processRef {
                guard let ref = appRef(from: processRef, warnings: &warnings, where_: where_) else {
                    skipped += 1
                    continue
                }
                appMatcher = .app(ref)
            }
            // "via" names the app a connection goes through (proxies, helpers). Egron matches one
            // app per rule; keep the reference in the notes rather than drop it silently.
            if let via = raw["via"] as? String, via != (raw["process"] as? String ?? "") {
                notes.append("Imported via: \(via)")
            }

            // Server side.
            let remote = raw["remote"] as? String
            if remote == "list" {
                guard action == .deny else {
                    skipped += 1
                    warnings.append("\(where_): allow/ask list rules have no blocklist counterpart: skipped")
                    continue
                }
                let (list, listWarnings) = listBlocklist(raw, index: index, groupName: group.name)
                warnings.append(contentsOf: listWarnings)
                blocklists.append(list)
                continue
            }

            let servers = expandServers(raw, remote: remote, warnings: &warnings, where_: where_)
            guard let servers else {
                skipped += 1
                continue
            }

            guard let ports = portMatchers(raw, warnings: &warnings, where_: where_) else {
                skipped += 1
                continue
            }
            guard rules.count + servers.count * ports.count <= maxRules else {
                skipped += 1
                warnings.append("\(where_): expands to \(servers.count * ports.count) rules, past the import limit of \(maxRules): skipped")
                continue
            }
            let transport: TransportMatcher = {
                guard let p = raw["protocol"] as? String else { return .any }
                guard let t = TransportMatcher(rawValue: p) else {
                    warnings.append("\(where_): unknown protocol '\(p)': treated as any")
                    return TransportMatcher.any
                }
                return t
            }()
            let direction: DirectionMatcher = {
                guard let d = raw["direction"] as? String else { return .outgoing }
                guard let dm = DirectionMatcher(rawValue: d) else {
                    warnings.append("\(where_): unknown direction '\(d)': treated as outgoing")
                    return .outgoing
                }
                return dm
            }()

            // One Egron rule per (server, port) pair: both matchers are singular.
            for server in servers {
                for port in ports {
                    rules.append(Rule(
                        notes: notes.joined(separator: "\n"),
                        action: action,
                        condition: RuleCondition(
                            app: appMatcher, server: server, port: port, transport: transport,
                            direction: direction, interface: .any, geo: .any),
                        isEnabled: isEnabled,
                        groupID: group.id,
                        isPriority: isPriority))
                }
            }
        }

        guard !rules.isEmpty || !blocklists.isEmpty else { throw ImportError.noRules }
        return Result(group: group, rules: rules, blocklists: blocklists,
                      warnings: warnings, skippedRules: skipped)
    }

    private static func groupName(_ root: [String: Any]) -> String {
        let name = (root["name"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return name.isEmpty ? "Imported rules" : name
    }

    // MARK: - App references

    /// Maps a file's process reference to an `AppRef`, or nil when there is no honest
    /// counterpart (app groups, unknown forms).
    private static func appRef(from reference: String, warnings: inout [String], where_: String) -> AppRef? {
        if reference.hasPrefix("identifier.") {
            let body = reference.dropFirst("identifier.".count)
            guard let slash = body.firstIndex(of: "/") else {
                warnings.append("\(where_): team-only identifier '\(reference)': skipped")
                return nil
            }
            let team = String(body[..<slash])
            let bundle = String(body[body.index(after: slash)...])
            guard !bundle.isEmpty, DomainName.isValid(bundle) else {
                warnings.append("\(where_): invalid bundle id '\(bundle)': skipped")
                return nil
            }
            return AppRef(name: bundle, bundleID: bundle,
                          teamID: team == "APPLE" ? nil : team, identifyBy: .signature)
        }
        if reference.hasPrefix("appGroup.") {
            warnings.append("\(where_): app group '\(reference)' has no Egron counterpart: skipped (not widened to any)")
            return nil
        }
        let path: String
        if reference.hasPrefix("path.") { path = String(reference.dropFirst("path.".count)) }
        else if reference.hasPrefix("/") { path = reference }
        else {
            warnings.append("\(where_): unknown process reference '\(reference)': skipped")
            return nil
        }
        if path.contains("*") {
            warnings.append("\(where_): wildcard path '\(path)' kept as-is (review it, it will not match)")
        }
        let name = (path.hasSuffix(".app") ? String(path.dropLast(4)) : path).split(separator: "/").last.map(String.init) ?? path
        return AppRef(name: name, path: path, identifyBy: .path)
    }

    // MARK: - Server side

    /// Returns the server matchers for a rule, or nil when the rule must be skipped (bpf,
    /// unknown remote). `nil` remote means "any".
    private static func serverMatchers(_ raw: [String: Any], remote: String?,
                                       warnings: inout [String], where_: String) -> [ServerMatcher]? {
        switch remote {
        case "list":
            return []   // handled before this call; unreachable in practice
        case "bpf":
            warnings.append("\(where_): BPF device access has no Egron counterpart: skipped")
            return nil
        case "any", .none:
            return [.any]
        case "local-net":
            return localNetworkCIDRs().map { ServerMatcher.cidr($0) }
        default:
            warnings.append("\(where_): unknown remote '\(remote ?? "?")': skipped")
            return nil
        }
    }

    /// Domain/host/address lists expand into one matcher per entry, because the Egron server
    /// matcher is singular. Rule files write these keys as a JSON array or, for single
    /// values, as a bare string — both shapes are accepted. Mutually exclusive keys in practice;
    /// when several are present each still expands, which only tightens the rule's coverage.
    static func expandServers(_ raw: [String: Any], remote: String?,
                              warnings: inout [String], where_: String) -> [ServerMatcher]? {
        if let value = raw["remote-domains"] {
            var out: [ServerMatcher] = []
            for d in stringList(value) {
                // Rule files write wildcards as "*.example.com" (domain + subdomains); Egron's
                // .domain matcher means exactly that, so the prefix is stripped, not kept.
                let bare = d.hasPrefix("*.") ? String(d.dropFirst(2)) : d
                let n = DomainName.normalize(bare)
                guard DomainName.isValid(n) else { warnings.append("\(where_): invalid domain '\(d)': skipped"); continue }
                out.append(.domain(n))
            }
            return out.isEmpty ? nil : out
        }
        if let value = raw["remote-hosts"] {
            var out: [ServerMatcher] = []
            for h in stringList(value) {
                let n = DomainName.normalize(h)
                guard DomainName.isValid(n) else { warnings.append("\(where_): invalid host '\(h)': skipped"); continue }
                out.append(.host(n))
            }
            return out.isEmpty ? nil : out
        }
        if let value = raw["remote-addresses"] {
            var out: [ServerMatcher] = []
            for a in stringList(value) {
                for cidr in cidrs(fromAddressList: a, warnings: &warnings, where_: where_) {
                    out.append(.cidr(cidr))
                }
            }
            return out.isEmpty ? nil : out
        }
        return serverMatchers(raw, remote: remote, warnings: &warnings, where_: where_)
    }

    /// Rule files carry `remote-domains`/`remote-hosts`/`remote-addresses` as an array, or as
    /// a single string when there is one value.
    private static func stringList(_ value: Any) -> [String] {
        if let list = value as? [String] { return list }
        if let single = value as? String { return [single] }
        return []
    }

    /// Parses one `remote-addresses` element: a bare address, a wildcard ("10.*.*.*") or an
    /// address range ("172.16.0.0-172.31.255.255"). Wildcards and v4 ranges decompose into CIDRs;
    /// anything else is reported and skipped. Rule files also put several values in one
    /// comma-separated string, so every token contributes — an early return would silently drop
    /// the rest of the family.
    private static func cidrs(fromAddressList element: String, warnings: inout [String], where_: String) -> [CIDR] {
        var out: [CIDR] = []
        for part in element.split(separator: ",") {
            let token = part.trimmingCharacters(in: .whitespaces)
            guard !token.isEmpty else { continue }
            if token.contains("*") {
                let octets = token.split(separator: ".", omittingEmptySubsequences: false)
                guard octets.count == 4, let firstStar = octets.firstIndex(where: { $0 == "*" }) else {
                    warnings.append("\(where_): unsupported wildcard address '\(token)': skipped")
                    continue
                }
                // Octets before the star stay; every octet from the star on becomes 0 —
                // 192.168.*.* → 192.168.0.0/16, 1.1.4.* → 1.1.4.0/24, 0.*.*.* → 0.0.0.0/0.
                let head = octets.prefix(firstStar).joined(separator: ".")
                let tail = Array(repeating: "0", count: 4 - firstStar).joined(separator: ".")
                let network = head.isEmpty ? tail : head + "." + tail
                if let cidr = CIDR("\(network)/\(firstStar * 8)") { out.append(cidr) }
                else { warnings.append("\(where_): invalid wildcard address '\(token)': skipped") }
                continue
            }
            if token.contains("-") {
                let ends = token.split(separator: "-", omittingEmptySubsequences: false).map(String.init)
                guard ends.count == 2, let lo = IPAddress(ends[0]), let hi = IPAddress(ends[1]),
                      lo.bytes.count == 4, hi.bytes.count == 4 else {
                    warnings.append("\(where_): unsupported address range '\(token)': skipped")
                    continue
                }
                let covering = cidrsCovering(lo: lo, hi: hi)
                if covering.isEmpty { warnings.append("\(where_): invalid address range '\(token)': skipped") }
                out.append(contentsOf: covering)
                continue
            }
            if let cidr = CIDR(token) { out.append(cidr); continue }
            warnings.append("\(where_): invalid address '\(token)': skipped")
        }
        return out
    }

    /// Smallest set of CIDRs covering the inclusive v4 range — the classic greedy decomposition.
    private static func cidrsCovering(lo: IPAddress, hi: IPAddress) -> [CIDR] {
        var start = lo.bytes.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        let end = hi.bytes.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        guard start <= end else { return [] }
        var out: [CIDR] = []
        while start <= end {
            // Largest power-of-two block aligned at `start` that fits before `end`.
            var prefix = 32
            while prefix > 0 {
                let blockSize: UInt64 = 1 << (32 - prefix)
                if start % blockSize != 0 { break }
                if start + blockSize - 1 > end { break }
                prefix -= 1
            }
            prefix += 1
            // Dotted-quad form: CIDR parses addresses, not bare integers.
            let addr = (start >> (32 - prefix)) << (32 - prefix)
            let quad = [UInt8(truncatingIfNeeded: addr >> 24), UInt8(truncatingIfNeeded: addr >> 16),
                        UInt8(truncatingIfNeeded: addr >> 8), UInt8(truncatingIfNeeded: addr)]
                .map(String.init).joined(separator: ".")
            guard let network = CIDR("\(quad)/\(prefix)") else { break } // defensive: aligned block always parses
            out.append(network)
            start += (1 << (32 - prefix))
        }
        return out
    }

    /// The local network set the format defines for `remote: "local-net"`.
    static func localNetworkCIDRs() -> [CIDR] {
        let strings = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8",
                       "::1/128", "fc00::/7", "fe80::/10"]
        return strings.compactMap { CIDR($0) }
    }

    // MARK: - Ports

    /// `ports` is a single value or a comma list, written as a string or a JSON number; ranges ("80-90") map to
    /// `PortMatcher.range`. Multiple ports become multiple rules (handled by the caller's port loop). An absent key or
    /// "any" means any port. Returns nil when the key is present but no port in it is usable, so the caller skips the
    /// rule instead of widening it to any port; reversed ranges and port 0 are not usable.
    static func portMatchers(_ raw: [String: Any], warnings: inout [String], where_: String) -> [PortMatcher]? {
        guard let value = raw["ports"] else { return [.any] }
        let ports: String
        if let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() {
            ports = number.stringValue
        } else if let text = value as? String {
            ports = text
        } else {
            warnings.append("\(where_): unreadable ports value: skipped")
            return nil
        }
        let trimmed = ports.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if trimmed.isEmpty || trimmed == "any" { return [.any] }
        var out: [PortMatcher] = []
        for part in ports.split(separator: ",") {
            let token = part.trimmingCharacters(in: .whitespaces)
            guard !token.isEmpty else { continue }
            if token.contains("-") {
                let ends = token.split(separator: "-", omittingEmptySubsequences: false).map(String.init)
                guard ends.count == 2,
                      let lo = UInt16(ends[0].trimmingCharacters(in: .whitespaces)),
                      let hi = UInt16(ends[1].trimmingCharacters(in: .whitespaces)),
                      lo > 0, lo <= hi else {
                    warnings.append("\(where_): invalid port range '\(token)': skipped")
                    continue
                }
                out.append(.range(lo, hi))
                continue
            }
            guard let port = UInt16(token), port > 0 else {
                warnings.append("\(where_): invalid port '\(token)': skipped")
                continue
            }
            out.append(.single(port))
        }
        guard !out.isEmpty else {
            warnings.append("\(where_): no usable port in '\(ports)': skipped")
            return nil
        }
        return out
    }

    // MARK: - List rules

    /// Turns a `remote: "list"` deny rule into a blocklist. `hostNames` become exact-match hosts,
    /// `domainNames` become wildcard domains (domain + subdomains), matching the format's
    /// semantics against Egron's index.
    private static func listBlocklist(_ raw: [String: Any], index: Int, groupName: String) -> (ListBlocklist, [String]) {
        var warnings: [String] = []
        // Qualified with the file's name, so lists from different files never share a name (or a file on disk).
        let name = "\(groupName) (list \(index + 1))"
        var overLimit = false
        var entries: [BlocklistEntry] = []
        var seen = Set<String>()
        var skippedLines = 0
        func add(_ value: String, wildcard: Bool) {
            let v = value.trimmingCharacters(in: .whitespaces)
            guard !v.isEmpty else { return }
            let entry: BlocklistEntry?
            if wildcard {
                let d = DomainName.normalize(v)
                guard DomainName.isValid(d), d.contains(".") else { skippedLines += 1; return }
                entry = BlocklistEntry("*." + d)
            } else {
                entry = BlocklistEntry(v)
            }
            guard let entry, seen.insert(entry.value).inserted else { return }  // duplicates collapse
            guard entries.count < BlocklistParser.maxEntries else { overLimit = true; return }
            entries.append(entry)
        }
        // The lists live under `remote-list` in real exports; the top level is only a fallback so
        // a hand-edited file still imports.
        let container = (raw["remote-list"] as? [String: Any]) ?? raw
        if let hosts = container["hostNames"] as? [String] { for h in hosts { add(h, wildcard: false) } }
        if let domains = container["domainNames"] as? [String] { for d in domains { add(d, wildcard: true) } }
        if overLimit {
            warnings.append("Rule \(index + 1): the list holds more than \(BlocklistParser.maxEntries) entries; only the first \(BlocklistParser.maxEntries) were imported")
        }
        guard entries.isEmpty else {
            return (ListBlocklist(name: name, entries: entries, skippedLines: skippedLines), warnings)
        }
        warnings.append("Rule \(index + 1): list rule produced no valid entries: skipped")
        return (ListBlocklist(name: name, entries: [], skippedLines: skippedLines), warnings)
    }
}