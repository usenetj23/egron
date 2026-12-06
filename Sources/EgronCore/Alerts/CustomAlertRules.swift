import Foundation

// MARK: - Provenance
//
// Detection semantics ported from Wiretap's `backend/detection/customrules.py`
// (Wiretap is AGPL-3.0-or-later, https://github.com/hakaim/wiretap — attribution required by
// the porting agreement). Three deliberate divergences, all documented where they bite:
//
//   * No `regex` operator. Wiretap's regex path needs a ReDoS guard (pattern length
//     cap, nested-quantifier rejection, bounded compile cache) because a bad pattern
//     runs in the packet path. Egron evaluates rules on aggregated flow records, so
//     regex buys little and the footgun stays; Sigma's `|re` is reported as skipped.
//   * OR inside one field is a value list (`clause.values`), not a regex alternation
//     like Wiretap builds. Same expressiveness, no engine.
//   * Fields are Egron's flow metadata, not packet fields: no cmdline/parent/asn/country,
//     and `sizeBytes` is the flow total (bytesSent + bytesReceived), not one packet.

// MARK: - Field and operator vocabulary

/// Which property of a flow a user rule looks at. Raw values are the JSON keys.
public enum CustomRuleField: String, Sendable, Codable, CaseIterable, Hashable, Identifiable {
    case remoteIP
    case remotePort
    case processName
    /// TLS SNI when the flow has it, otherwise the DNS-resolved name of the endpoint.
    case domainOrSNI
    case `protocol`
    case direction
    case sizeBytes
    /// TLS JA3 fingerprint. Flow metadata never carries it — it arrives only through
    /// the `extras` bag a caller passes in (a TLS-inspecting helper, an import, a test).
    case ja3

    public var id: String { rawValue }
    public var title: String {
        switch self {
        case .remoteIP: "Remote IP"; case .remotePort: "Remote port"; case .processName: "Process"
        case .domainOrSNI: "Domain / SNI"; case .protocol: "Protocol"; case .direction: "Direction"
        case .sizeBytes: "Size"; case .ja3: "JA3"
        }
    }
    public var isNumeric: Bool { self == .remotePort || self == .sizeBytes }
}

/// The whole operator set — small on purpose, mirroring Wiretap's stance that this is
/// a matcher, not a signature language.
public enum CustomRuleOperator: String, Sendable, Codable, CaseIterable, Hashable {
    case equals, notEquals, contains, startsWith, endsWith, domainSuffix
    case cidr, greaterThan, lessThan, between

    public var title: String {
        switch self {
        case .equals: "="; case .notEquals: "≠"; case .contains: "contains"; case .startsWith: "starts with"
        case .endsWith: "ends with"; case .domainSuffix: "in domain"; case .cidr: "in CIDR"
        case .greaterThan: ">"; case .lessThan: "<"; case .between: "between"
        }
    }
    /// `.between` reads its upper bound from `CustomRuleClause.upperValues`.
    public var takesUpperBound: Bool { self == .between }

    /// Operators that mean something for a field. Wiretap rejects nonsense combinations
    /// (a CIDR on a process name) at validation time rather than at match time.
    public static func supported(for field: CustomRuleField) -> [CustomRuleOperator] {
        switch field {
        case .remoteIP: [.equals, .notEquals, .contains, .cidr]
        case .remotePort: [.equals, .notEquals, .greaterThan, .lessThan, .between]
        case .processName: [.equals, .notEquals, .contains, .startsWith, .endsWith]
        case .domainOrSNI: [.equals, .notEquals, .contains, .startsWith, .endsWith, .domainSuffix]
        case .protocol: [.equals, .notEquals]
        case .direction: [.equals, .notEquals]
        case .sizeBytes: [.equals, .greaterThan, .lessThan, .between]
        case .ja3: [.equals, .notEquals, .contains, .startsWith, .endsWith]
        }
    }
}

/// Why a rule cannot be used. Wiretap validates at creation and drops broken entries at
/// load; the reason string is meant to be shown to the user verbatim.
public struct CustomRuleProblem: Error, Sendable, Hashable, CustomStringConvertible {
    public let reason: String
    public init(_ reason: String) { self.reason = reason }
    public var description: String { reason }
}

// MARK: - Clause

/// One field test. Several values on one clause are OR (any of them), which is how Sigma
/// writes `Image|contains: [a, b]`; Wiretap compiles that into a regex alternation, this
/// port keeps it as a list. Clauses inside a rule are ANDed or ORed by `CustomAlertRule.matchMode`.
public struct CustomRuleClause: Sendable, Hashable, Codable {
    public var field: CustomRuleField
    public var op: CustomRuleOperator
    /// Values stay as text and are parsed when the rule runs, so a rule imported from
    /// Sigma or typed by hand has one representation on disk (Wiretap does the same).
    public var values: [String]
    /// Upper bounds for `.between`, positionally paired with `values`. Ignored otherwise.
    public var upperValues: [String]

    public init(field: CustomRuleField, op: CustomRuleOperator, values: [String], upperValues: [String] = []) {
        self.field = field; self.op = op
        self.values = values.map { $0.trimmingCharacters(in: .whitespaces) }
        self.upperValues = upperValues.map { $0.trimmingCharacters(in: .whitespaces) }
    }

    /// Wiretap `_MAX_VALUE`: a clause value this long is a paste accident, not a rule.
    public static let maxValueLength = 200

    public func validationProblem() -> String? {
        guard !values.isEmpty else { return "\(field.title): no value" }
        if !CustomRuleOperator.supported(for: field).contains(op) {
            return "\(field.title) cannot use “\(op.title)”"
        }
        for v in values where v.isEmpty { return "\(field.title): empty value" }
        for v in values where v.count > Self.maxValueLength { return "\(field.title): value longer than \(Self.maxValueLength) characters" }
        if op.takesUpperBound {
            guard upperValues.count == values.count else { return "\(field.title): “between” needs one upper bound per lower bound" }
            for v in upperValues where v.isEmpty { return "\(field.title): empty upper bound" }
        }
        for v in values + (op.takesUpperBound ? upperValues : []) {
            if field.isNumeric, Int64(v) == nil { return "\(field.title): “\(v)” is not a number" }
            if op == .cidr, CIDR(v) == nil { return "\(field.title): “\(v)” is not a valid CIDR" }
        }
        return nil
    }

    // Written out rather than synthesised: `upperValues` only matters for `.between`, and a
    // hand-written or older file that leaves it out must still load (same tolerance as
    // `CustomAlertRule.init(from:)`).
    private enum CodingKeys: String, CodingKey { case field, op, values, upperValues }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(field: try c.decode(CustomRuleField.self, forKey: .field),
                  op: try c.decode(CustomRuleOperator.self, forKey: .op),
                  values: try c.decodeIfPresent([String].self, forKey: .values) ?? [],
                  upperValues: try c.decodeIfPresent([String].self, forKey: .upperValues) ?? [])
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(field, forKey: .field); try c.encode(op, forKey: .op); try c.encode(values, forKey: .values)
        try c.encodeIfPresent(upperValues.isEmpty ? nil : upperValues, forKey: .upperValues)
    }
}

// MARK: - Rule

/// A user-defined alert rule. It never blocks: Egron's blocking language is `Rule`
/// (Rules.swift); this is the detection layer, so its only action is "raise an alert".
public struct CustomAlertRule: Sendable, Codable, Hashable, Identifiable {
    /// How the clauses combine. `.all` is Wiretap's Sigma-style AND; `.any` is the
    /// plain "match any of these tests" a user reaches for in the UI.
    public enum MatchMode: String, Sendable, Codable, Hashable, CaseIterable {
        case all, any
        public var title: String { self == .all ? "All conditions" : "Any condition" }
    }

    public var id: UUID
    public var title: String
    public var notes: String
    public var isEnabled: Bool
    /// Wiretap's default severity for custom rules is `warning`; keep that, so an
    /// imported wall of rules does not read as a wall of criticals.
    public var severity: AlertSeverity
    public var matchMode: MatchMode
    public var clauses: [CustomRuleClause]
    /// Sigma provenance (Wiretap keeps `sigma_id` for traceability across re-imports).
    public var sigmaID: String?
    public var createdAt: Date
    public var hitCount: Int
    public var lastHitAt: Date?

    public init(id: UUID = UUID(), title: String, notes: String = "", isEnabled: Bool = true,
                severity: AlertSeverity = .warning, matchMode: CustomAlertRule.MatchMode = .all,
                clauses: [CustomRuleClause], sigmaID: String? = nil, createdAt: Date = Date(),
                hitCount: Int = 0, lastHitAt: Date? = nil) {
        self.id = id; self.title = title; self.notes = notes; self.isEnabled = isEnabled
        self.severity = severity; self.matchMode = matchMode; self.clauses = clauses
        self.sigmaID = sigmaID; self.createdAt = createdAt; self.hitCount = hitCount; self.lastHitAt = lastHitAt
    }

    /// Wiretap's `_MAX_RULES` and clause bounds.
    public static let maxClauses = 16
    public static let maxTitleLength = 120

    public func validationProblem() -> String? {
        let trimmed = title.trimmingCharacters(in: .whitespaces)
        if trimmed.isEmpty { return "Rule needs a title" }
        if clauses.isEmpty { return "Rule needs at least one condition" }
        if clauses.count > Self.maxClauses { return "More than \(Self.maxClauses) conditions" }
        for clause in clauses { if let problem = clause.validationProblem() { return problem } }
        return nil
    }

    public func validate() throws {
        if let problem = validationProblem() { throw CustomRuleProblem(problem) }
    }

    /// Human-readable one-liner for the rules list and for alert messages.
    public var phrase: String {
        let joiner = matchMode == .all ? " and " : " or "
        return clauses.map { "\($0.field.title) \($0.op.title) \($0.values.joined(separator: "/"))" }
            .joined(separator: joiner)
    }

    // Tolerant decoding, like `Rule`: a file written before a field existed still loads.
    private enum CodingKeys: String, CodingKey {
        case id, title, notes, isEnabled, severity, matchMode, clauses, sigmaID, createdAt, hitCount, lastHitAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(id: try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID(),
                  title: try c.decode(String.self, forKey: .title),
                  notes: try c.decodeIfPresent(String.self, forKey: .notes) ?? "",
                  isEnabled: try c.decodeIfPresent(Bool.self, forKey: .isEnabled) ?? true,
                  severity: try c.decodeIfPresent(AlertSeverity.self, forKey: .severity) ?? .warning,
                  matchMode: try c.decodeIfPresent(MatchMode.self, forKey: .matchMode) ?? .all,
                  clauses: try c.decode([CustomRuleClause].self, forKey: .clauses),
                  sigmaID: try c.decodeIfPresent(String.self, forKey: .sigmaID),
                  createdAt: try c.decodeIfPresent(Date.self, forKey: .createdAt) ?? Date(timeIntervalSince1970: 0),
                  hitCount: try c.decodeIfPresent(Int.self, forKey: .hitCount) ?? 0,
                  lastHitAt: try c.decodeIfPresent(Date.self, forKey: .lastHitAt))
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id); try c.encode(title, forKey: .title); try c.encode(notes, forKey: .notes)
        try c.encode(isEnabled, forKey: .isEnabled); try c.encode(severity, forKey: .severity)
        try c.encode(matchMode, forKey: .matchMode); try c.encode(clauses, forKey: .clauses)
        try c.encodeIfPresent(sigmaID, forKey: .sigmaID); try c.encode(createdAt, forKey: .createdAt)
        try c.encode(hitCount, forKey: .hitCount); try c.encodeIfPresent(lastHitAt, forKey: .lastHitAt)
    }
}

// MARK: - Alert

/// What a matching rule raises. It mirrors `SecurityAlert` but is its own type:
/// `SecurityAlertKind` has no `customRule` case and `SecurityAlert.id` is
/// `kind|entity`, which would collide between two different user rules about the same host.
public struct CustomAlert: Sendable, Codable, Hashable, Identifiable {
    public var id: String { "custom|\(ruleID.uuidString)|\(entity)" }
    public var ruleID: UUID
    public var ruleTitle: String
    public var severity: AlertSeverity
    public var message: String
    /// The remote host or IP the alert is about — the handle Block/Ignore use.
    public var entity: String
    public var appNames: [String]
    public var occurredAt: Date

    public init(rule: CustomAlertRule, entity: String, appNames: [String], message: String, occurredAt: Date) {
        self.ruleID = rule.id; self.ruleTitle = rule.title; self.severity = rule.severity
        self.entity = entity; self.appNames = appNames; self.message = message; self.occurredAt = occurredAt
    }
}

// MARK: - Matching

/// The values a field has for one connection, plus anything the caller supplied in
/// `extras` (keyed by `CustomRuleField.rawValue`). An empty array means "this flow has
/// no value for that field", which is not the same as "the value differs".
public enum CustomRuleValue {
    public static func values(for field: CustomRuleField, connection: Connection, extras: [String: String] = [:]) -> [String] {
        var out: [String] = []
        switch field {
        case .remoteIP: out.append(connection.endpoint.ip)
        case .remotePort: out.append(String(connection.endpoint.port))
        case .processName: out.append(connection.app.name)
        case .domainOrSNI: if let host = connection.endpoint.host, !host.isEmpty { out.append(host) }
        // QUIC runs over UDP, the same reduction TransportMatcher and `TransportProtocol.wireProtocol` use.
        case .protocol: out.append(connection.endpoint.transport.wireProtocol.rawValue)
        case .direction: out.append(connection.direction == .outgoing ? "out" : "in")
        // Flow total, not one packet: Egron aggregates, Wiretap does not.
        case .sizeBytes: out.append(String(connection.bytesSent &+ connection.bytesReceived))
        case .ja3: break
        }
        if let extra = extras[field.rawValue], !extra.isEmpty { out.append(extra) }
        return out
    }

    /// "outgoing"/"out"/"in"/"incoming" all name the same two directions.
    static func normalizeDirection(_ value: String) -> String {
        let v = value.lowercased()
        if v.hasPrefix("out") { return "out" }
        if v.hasPrefix("in") { return "in" }
        return v
    }
}

extension CustomRuleClause {
    /// True when this connection satisfies the clause. A field the flow does not carry
    /// never matches — including under `notEquals`, exactly like Wiretap skipping `None`.
    public func matches(_ connection: Connection, extras: [String: String] = [:]) -> Bool {
        let candidates = CustomRuleValue.values(for: field, connection: connection, extras: extras)
        guard !candidates.isEmpty else { return false }
        // "≠ a, b" means none of the listed values: it fails as soon as one of them is equal.
        if op == .notEquals {
            return !values.contains { want in Self.equalOperator(field: field).matchesOne(want, upper: nil, candidates: candidates) }
        }
        for (index, want) in values.enumerated() {
            if matchesOne(want, upper: index < upperValues.count ? upperValues[index] : nil, candidates: candidates) { return true }
        }
        return false
    }

    /// An `.equals` clause on `field`, used to evaluate `.notEquals` as "not any equal".
    private static func equalOperator(field: CustomRuleField) -> CustomRuleClause {
        CustomRuleClause(field: field, op: .equals, values: [])
    }

    private func matchesOne(_ want: String, upper: String?, candidates: [String]) -> Bool {
        for raw in candidates {
            let candidate = raw.trimmingCharacters(in: .whitespaces)
            switch op {
            case .equals, .notEquals:
                let a = field == .direction ? CustomRuleValue.normalizeDirection(candidate) : candidate.lowercased()
                let b = field == .direction ? CustomRuleValue.normalizeDirection(want) : want.lowercased()
                if op == .equals ? a == b : a != b { return true }
            case .contains:
                if candidate.lowercased().contains(want.lowercased()) { return true }
            case .startsWith:
                if candidate.lowercased().hasPrefix(want.lowercased()) { return true }
            case .endsWith:
                if candidate.lowercased().hasSuffix(want.lowercased()) { return true }
            case .domainSuffix:
                if DomainName.matches(host: candidate, domain: want) { return true }
            case .cidr:
                guard let address = IPAddress(candidate), let range = CIDR(want) else { continue }
                if range.contains(address) { return true }
            case .greaterThan, .lessThan, .between:
                guard let actual = Int64(candidate), let low = Int64(want) else { continue }
                switch op {
                case .greaterThan: if actual > low { return true }
                case .lessThan: if actual < low { return true }
                case .between:
                    guard let high = upper.flatMap(Int64.init) else { return false }
                    if actual >= min(low, high) && actual <= max(low, high) { return true }
                default: continue
                }
            }
        }
        return false
    }
}

extension CustomAlertRule {
    /// Wiretap's rule-level test: every clause for `.all`, any clause for `.any`.
    public func matches(_ connection: Connection, extras: [String: String] = [:]) -> Bool {
        guard !clauses.isEmpty else { return false }
        switch matchMode {
        case .all: return clauses.allSatisfy { $0.matches(connection, extras: extras) }
        case .any: return clauses.contains { $0.matches(connection, extras: extras) }
        }
    }
}

// MARK: - Rule set

/// Ordered user rules with Wiretap's first-match-per-connection accounting: a connection
/// raises at most one custom alert, from the first enabled rule that matches, and that
/// rule's hit counter and `lastHitAt` move.
public struct CustomAlertRuleSet: Sendable {
    /// Wiretap `_MAX_RULES`.
    public static let maxRules = 256

    public private(set) var rules: [CustomAlertRule]
    /// Rules the loader refused, with the reason — Wiretap's `load` drops broken
    /// persisted rules instead of killing startup, and says which it dropped.
    public private(set) var rejected: [String] = []

    public init(_ rules: [CustomAlertRule] = []) {
        var kept: [CustomAlertRule] = [], dropped: [String] = []
        for rule in rules {
            if kept.count >= Self.maxRules { dropped.append("\(rule.title): rule limit (\(Self.maxRules)) reached"); continue }
            if let problem = rule.validationProblem() { dropped.append("\(rule.title): \(problem)"); continue }
            kept.append(rule)
        }
        self.rules = kept; self.rejected = dropped
    }

    @discardableResult public mutating func add(_ rule: CustomAlertRule) throws -> CustomAlertRule {
        if rules.count >= Self.maxRules { throw CustomRuleProblem("rule limit (\(Self.maxRules)) reached") }
        try rule.validate()
        rules.append(rule)
        return rule
    }

    /// Replaces the definition of the rule with the same id where it stands. Its list
    /// position (which decides first-match order), enabled state, hit counters and
    /// creation date are kept; title, notes, severity, match mode and conditions change.
    public mutating func replace(_ rule: CustomAlertRule) throws {
        guard let index = rules.firstIndex(where: { $0.id == rule.id }) else {
            throw CustomRuleProblem("rule not found")
        }
        try rule.validate()
        var edited = rules[index]
        edited.title = rule.title; edited.notes = rule.notes; edited.severity = rule.severity
        edited.matchMode = rule.matchMode; edited.clauses = rule.clauses; edited.sigmaID = rule.sigmaID
        rules[index] = edited
    }

    /// True when the set already holds this rule: the same id, or a Sigma import with
    /// the same Sigma id and conditions. Imports skip such rules instead of duplicating them.
    public func containsEquivalent(of rule: CustomAlertRule) -> Bool {
        rules.contains { existing in
            existing.id == rule.id
                || (existing.sigmaID != nil && existing.sigmaID == rule.sigmaID && existing.clauses == rule.clauses)
        }
    }

    @discardableResult public mutating func remove(id: UUID) -> Bool {
        guard let index = rules.firstIndex(where: { $0.id == id }) else { return false }
        rules.remove(at: index); return true
    }

    @discardableResult public mutating func setEnabled(_ id: UUID, _ enabled: Bool) -> Bool {
        guard let index = rules.firstIndex(where: { $0.id == id }) else { return false }
        rules[index].isEnabled = enabled; return true
    }

    /// The first enabled matching rule, in list order. Order is meaningful here (unlike
    /// the firewall `Rule` precedence, which is specificity-based): first match wins.
    public func firstMatch(for connection: Connection, extras: [String: String] = [:]) -> CustomAlertRule? {
        rules.first { $0.isEnabled && $0.matches(connection, extras: extras) }
    }

    /// Alerts for a batch of connections, hit counters advanced. One alert per connection;
    /// alerts sharing an id collapse to the latest one, because `CustomAlert.id` keys on
    /// rule+entity and the UI shows one card per pair.
    public mutating func alerts(for connections: [Connection], extras: [String: String] = [:]) -> [CustomAlert] {
        var byID: [String: CustomAlert] = [:]
        for connection in connections {
            guard let rule = firstMatch(for: connection, extras: extras) else { continue }
            recordHit(ruleID: rule.id, at: connection.lastSeen)
            let alert = CustomAlert(rule: rule, entity: connection.endpoint.displayHost, appNames: [connection.app.name],
                                    message: "\(rule.title): \(connection.app.name) → \(connection.endpoint.displayHost) (\(rule.phrase))",
                                    occurredAt: connection.lastSeen)
            if let existing = byID[alert.id], existing.occurredAt > alert.occurredAt { continue }
            byID[alert.id] = alert
        }
        return byID.values.sorted { ($0.severity, $0.occurredAt, $0.id) > ($1.severity, $1.occurredAt, $1.id) }
    }

    /// Bump counters. Public so a caller that already picked the rule (a UI test, an
    /// incremental packet-at-a-time path) can record it without re-matching.
    public mutating func recordHit(ruleID: UUID, at date: Date) {
        guard let index = rules.firstIndex(where: { $0.id == ruleID }) else { return }
        rules[index].hitCount += 1
        rules[index].lastHitAt = max(rules[index].lastHitAt ?? date, date)
    }
}

// MARK: - JSON import / export

/// Import/export format. Export writes a versioned envelope; import also accepts a bare
/// array, because users paste those out of other tools.
public enum CustomAlertRuleJSON {
    public static let formatName = "egron.customAlertRules"
    public static let version = 1

    private static func makeEncoder() -> JSONEncoder {
        let e = JSONEncoder(); e.outputFormatting = [.prettyPrinted, .sortedKeys]; e.dateEncodingStrategy = .iso8601
        return e
    }
    private static func makeDecoder() -> JSONDecoder {
        let d = JSONDecoder(); d.dateDecodingStrategy = .iso8601; return d
    }

    private struct Envelope: Codable { let format: String; let version: Int; let rules: [CustomAlertRule] }

    public static func exportRules(_ rules: [CustomAlertRule]) throws -> String {
        let data = try makeEncoder().encode(Envelope(format: formatName, version: version, rules: rules))
        return String(decoding: data, as: UTF8.self)
    }

    /// Never throws for content problems: a file with three good rules and one broken one
    /// imports the three and reports the reason for the fourth (Wiretap's load semantics).
    public static func importRules(_ text: String) -> (rules: [CustomAlertRule], dropped: [String]) {
        let trimmed = text.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return ([], ["empty file"]) }
        let decoder = makeDecoder()
        do {
            if trimmed.hasPrefix("[") {
                return (try decoder.decode([CustomAlertRule].self, from: Data(trimmed.utf8)), [])
            }
            let envelope = try decoder.decode(Envelope.self, from: Data(trimmed.utf8))
            if envelope.format != formatName { return ([], ["not a \(formatName) file"]) }
            if envelope.version > version { return ([], ["unsupported format version \(envelope.version)"]) }
            return (envelope.rules, [])
        } catch {
            return ([], ["unreadable JSON: \(error)"])
        }
    }
}
