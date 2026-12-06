import Foundation

// MARK: - Provenance
//
// Bounded Sigma import ported from Wiretap's `backend/detection/sigma.py`
// (Wiretap is AGPL-3.0-or-later — see that file for the original). The supported subset, the
// field map and the honest-skip policy are Wiretap's:
//
//   supported — `detection` selections that are field→value maps (implicit AND),
//               `field|modifier` operators (contains, startswith, endswith, cidr, gt,
//               lt, all), list values (OR inside one field), list selections (OR → one
//               rule per selection) and the conditions `selection`, `1 of them`,
//               `all of them`
//   mapped    — level: critical→critical, high/medium→warning, low/informational→info;
//               title→rule title, Sigma `id` kept for traceability
//   not handled — count/near/aggregation conditions, timeframe, `|re` (Egron has no
//               regex operator), negated conditions, taxonomies outside the mapped
//               field list. Every one of these is reported in `warnings`; a selection
//               is skipped whole rather than half-translated into something broader.
//
// One encoding difference from Wiretap: OR inside a field is a value list on one clause,
// not a regex alternation — Egron has no regex operator, so the list is the honest form.
// Sigma is a SIEM log language; the field vocabulary below is what Egron's flow metadata
// can actually see. A rule keyed on `CommandLine`, `EventID` or `ImageHash` maps to
// nothing and is reported, never guessed at.

// MARK: - YAML subset reader
//
// Sigma files are YAML, and the package has no YAML dependency (and must not link one).
// `SigmaMiniYAML` reads the slice of YAML Sigma rules actually use: block mappings, block
// sequences, `- item` lists (including `- key: value` items), scalars with single or
// double quotes, inline `[a, b]` sequences and `|`/`>` block scalars. Anything else —
// anchors, aliases, flow mappings, tags — fails loudly with a line number rather than
// parsing into something plausible.

internal struct SigmaYAMLTag: Hashable { let key: String; let value: SigmaYAMLNode }

internal indirect enum SigmaYAMLNode: Hashable {
    case scalar(String)
    case sequence([SigmaYAMLNode])
    case mapping([SigmaYAMLTag])

    var scalarValue: String? { if case let .scalar(s) = self { return s }; return nil }
    var sequenceValue: [SigmaYAMLNode]? { if case let .sequence(items) = self { return items }; return nil }
    var mappingValue: [SigmaYAMLTag]? { if case let .mapping(pairs) = self { return pairs }; return nil }
    var isMapping: Bool { mappingValue != nil }

    subscript(key: String) -> SigmaYAMLNode? {
        mappingValue?.first { $0.key == key }?.value
    }
    var keys: [String] { mappingValue?.map(\.key) ?? [] }

    /// All scalar values of a node: a scalar is itself, a sequence contributes its items.
    var scalars: [String] {
        switch self {
        case let .scalar(s): [s]
        case let .sequence(items): items.flatMap(\.scalars)
        case .mapping: []
        }
    }
}

internal struct SigmaYAMLError: Error, CustomStringConvertible, Hashable {
    let line: Int
    let reason: String
    var description: String { "line \(line): \(reason)" }
}

internal enum SigmaMiniYAML {
    private struct Line { let indent: Int; let text: String; let number: Int; let isItem: Bool }

    /// Split into documents on `---` and read each one.
    static func parseDocuments(_ text: String) throws -> [SigmaYAMLNode] {
        var documents: [[Line]] = [[]]
        var number = 0
        for raw in text.components(separatedBy: "\n") {
            number += 1
            var line = raw.replacingOccurrences(of: "\t", with: "    ")
            line = stripComment(line)
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty { continue }
            if trimmed == "---" { documents.append([]); continue }
            if trimmed == "..." { continue }
            if trimmed.hasPrefix("&") || trimmed.hasPrefix("*") || trimmed.hasPrefix("!") {
                throw SigmaYAMLError(line: number, reason: "anchors, aliases and tags are not supported")
            }
            let indent = line.prefix(while: { $0 == " " }).count
            if line.dropFirst(indent).first == "-" {
                // Re-anchor a `- x` item at the column its content starts in, so a
                // `- key: value` item parses as a mapping at that column.
                let afterDash = line.dropFirst(indent + 1)
                let spaces = afterDash.prefix(while: { $0 == " " }).count
                documents[documents.count - 1].append(
                    Line(indent: indent + 1 + spaces, text: String(afterDash.dropFirst(spaces)), number: number, isItem: true))
                continue
            }
            documents[documents.count - 1].append(Line(indent: indent, text: String(line.dropFirst(indent)), number: number, isItem: false))
        }
        var out: [SigmaYAMLNode] = []
        for doc in documents where !doc.isEmpty {
            var index = 0
            let node = try parseNode(doc, &index, minIndent: 0)
            // Anything left over means indentation the reader could not follow — say so
            // with the offending line rather than returning a half-parsed document.
            if index < doc.count {
                throw SigmaYAMLError(line: doc[index].number, reason: "unexpected indentation around “\(doc[index].text)”")
            }
            out.append(node)
        }
        return out
    }

    /// Remove a trailing `# comment` that is not inside quotes.
    private static func stripComment(_ line: String) -> String {
        var quote: Character?
        var previousIsSpace = true
        for (offset, ch) in line.enumerated() {
            if let q = quote { if ch == q { quote = nil }; previousIsSpace = false; continue }
            if ch == "'" || ch == "\"" { quote = ch; previousIsSpace = false; continue }
            if ch == "#" && previousIsSpace { return String(line[..<line.index(line.startIndex, offsetBy: offset)]) }
            previousIsSpace = ch == " "
        }
        return line
    }

    private static func parseNode(_ lines: [Line], _ i: inout Int, minIndent: Int) throws -> SigmaYAMLNode {
        guard i < lines.count else { return .scalar("") }
        let line = lines[i]
        if line.indent < minIndent { return .scalar("") }
        if line.isItem { return try parseSequence(lines, &i, indent: line.indent) }
        return try parseMapping(lines, &i, indent: line.indent)
    }

    private static func parseSequence(_ lines: [Line], _ i: inout Int, indent: Int) throws -> SigmaYAMLNode {
        var items: [SigmaYAMLNode] = []
        while i < lines.count, lines[i].isItem, lines[i].indent >= indent {
            if lines[i].indent > indent {
                // A deeper dash than the one we opened on: the parent mapping owns it.
                break
            }
            let item = lines[i]
            guard keyAndRest(item.text) != nil else {
                items.append(.scalar(unquote(item.text)))
                i += 1
                continue
            }
            // `- key: value` was re-anchored at the column its content starts in, so the
            // dash line itself is the mapping's first pair and its siblings follow at that
            // same indent. Consuming it here is what keeps the index moving.
            var pairs: [SigmaYAMLTag] = [try mappingPair(lines, &i, indent: item.indent)]
            while i < lines.count, lines[i].indent == item.indent, !lines[i].isItem {
                pairs.append(try mappingPair(lines, &i, indent: item.indent))
            }
            items.append(.mapping(pairs))
        }
        return .sequence(items)
    }

    private static func parseMapping(_ lines: [Line], _ i: inout Int, indent: Int) throws -> SigmaYAMLNode {
        var pairs: [SigmaYAMLTag] = []
        while i < lines.count, lines[i].indent == indent, !lines[i].isItem {
            pairs.append(try mappingPair(lines, &i, indent: indent))
        }
        return .mapping(pairs)
    }

    /// One `key:` line plus whatever value follows it (nested block, block scalar, inline).
    private static func mappingPair(_ lines: [Line], _ i: inout Int, indent: Int) throws -> SigmaYAMLTag {
        let line = lines[i]
        guard let (key, rest) = keyAndRest(line.text) else {
            throw SigmaYAMLError(line: line.number, reason: "expected “key: value”, found “\(line.text)”")
        }
        i += 1
        let value: SigmaYAMLNode
        if rest.isEmpty {
            value = try parseNode(lines, &i, minIndent: indent + 1)
        } else if rest.hasPrefix("|") || rest.hasPrefix(">") {
            value = blockScalar(lines, &i, parentIndent: indent, fold: rest.hasPrefix(">"))
        } else {
            value = try inlineValue(rest, line: line.number)
        }
        return SigmaYAMLTag(key: unquote(key), value: value)
    }

    /// `|` / `>` block scalars: Sigma uses them for descriptions, never for detection.
    private static func blockScalar(_ lines: [Line], _ i: inout Int, parentIndent: Int, fold: Bool) -> SigmaYAMLNode {
        var parts: [String] = []
        while i < lines.count, lines[i].indent > parentIndent {
            parts.append(lines[i].text)
            i += 1
        }
        return .scalar(parts.joined(separator: fold ? " " : "\n"))
    }

    private static func inlineValue(_ rest: String, line: Int) throws -> SigmaYAMLNode {
        if rest.hasPrefix("&") || rest.hasPrefix("*") || rest.hasPrefix("!") {
            throw SigmaYAMLError(line: line, reason: "anchors, aliases and tags are not supported")
        }
        if rest.hasPrefix("[") && rest.hasSuffix("]") {
            let inner = String(rest.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces)
            if inner.isEmpty { return .sequence([]) }
            return .sequence(splitFlow(inner).map { .scalar(unquote($0)) })
        }
        if rest.hasPrefix("{") { throw SigmaYAMLError(line: line, reason: "flow mappings ({a: b}) are not supported") }
        return .scalar(unquote(rest))
    }

    /// `key: value` with the value possibly empty. Keys keep their `|modifier` suffix.
    private static func keyAndRest(_ text: String) -> (key: String, rest: String)? {
        var quote: Character?
        for (offset, ch) in text.enumerated() {
            if let q = quote { if ch == q { quote = nil }; continue }
            if ch == "'" || ch == "\"" { quote = ch; continue }
            guard ch == ":" else { continue }
            let after = text.index(text.startIndex, offsetBy: offset + 1)
            guard after == text.endIndex || text[after] == " " else { continue }
            let key = String(text[..<text.index(text.startIndex, offsetBy: offset)]).trimmingCharacters(in: .whitespaces)
            let rest = String(text[after...]).trimmingCharacters(in: .whitespaces)
            return key.isEmpty ? nil : (key, rest)
        }
        return nil
    }

    /// Split a flow sequence on commas that are not inside quotes or brackets.
    private static func splitFlow(_ inner: String) -> [String] {
        var parts: [String] = [], current = "", depth = 0
        var quote: Character?
        for ch in inner {
            if let q = quote { current.append(ch); if ch == q { quote = nil }; continue }
            if ch == "'" || ch == "\"" { quote = ch; current.append(ch); continue }
            if ch == "[" { depth += 1 }
            if ch == "]" { depth -= 1 }
            if ch == "," && depth == 0 { parts.append(current.trimmingCharacters(in: .whitespaces)); current = ""; continue }
            current.append(ch)
        }
        if !current.trimmingCharacters(in: .whitespaces).isEmpty { parts.append(current.trimmingCharacters(in: .whitespaces)) }
        return parts
    }

    private static func unquote(_ s: String) -> String {
        let t = s.trimmingCharacters(in: .whitespaces)
        guard t.count >= 2 else { return t }
        if t.hasPrefix("'") && t.hasSuffix("'") { return String(t.dropFirst().dropLast()) }
        if t.hasPrefix("\"") && t.hasSuffix("\"") {
            return String(t.dropFirst().dropLast())
                .replacingOccurrences(of: "\\\"", with: "\"")
                .replacingOccurrences(of: "\\\\", with: "\\")
        }
        return t
    }
}

// MARK: - Import

public struct SigmaImportResult: Sendable, Hashable {
    public var rules: [CustomAlertRule]
    /// Why each construct was left out, in the order it was found. Wiretap's `skipped`
    /// list: a rule that imported at 70 % coverage is worse than one that did not import.
    public var warnings: [String]
    public init(rules: [CustomAlertRule] = [], warnings: [String] = []) {
        self.rules = rules; self.warnings = warnings
    }
}

public enum SigmaImportError: Error, CustomStringConvertible, Hashable {
    case notARule(String)
    case malformed(line: Int, reason: String)

    public var description: String {
        switch self {
        case let .notARule(why): "not a Sigma rule: \(why)"
        case let .malformed(line, reason): "malformed YAML at line \(line): \(reason)"
        }
    }
}

/// Sigma YAML → `CustomAlertRule`s.
public enum SigmaImport {
    /// Wiretap's per-import and per-value bounds.
    public static let maxRulesPerImport = 64
    public static let maxValueLength = 200

    /// Sigma (log) field names, normalised (lowercased, everything but letters and digits
    /// removed — Wiretap's `_norm`), mapped to the Egron flow fields. Deliberately narrow:
    /// bare `ip` (source or destination?), `url` (a URL is not a SNI name) and `ja4` (no
    /// matching field here) are left out so they surface as warnings instead of guesses.
    static let fieldMap: [String: CustomRuleField] = [
        "destinationip": .remoteIP, "destinationipaddress": .remoteIP, "dstip": .remoteIP,
        "sourceip": .remoteIP, "srcip": .remoteIP, "remoteip": .remoteIP,
        "destinationport": .remotePort, "dstport": .remotePort, "port": .remotePort,
        "image": .processName, "processname": .processName, "originalfilename": .processName,
        "filename": .processName,
        "destinationhostname": .domainOrSNI, "destinationhost": .domainOrSNI, "domain": .domainOrSNI,
        "hostname": .domainOrSNI, "host": .domainOrSNI, "queryname": .domainOrSNI, "sni": .domainOrSNI,
        "tlsservername": .domainOrSNI, "dnsquery": .domainOrSNI,
        "protocol": .protocol, "ipprotocol": .protocol, "networkprotocol": .protocol,
        "ja3": .ja3, "tlsja3": .ja3,
    ]

    /// `|modifier` → operator. `startswith`/`endswith` are first-class operators here,
    /// where Wiretap anchors them into regexes. Encoding modifiers (`base64`, `wide`) and
    /// `re` are unsupported and reported.
    static let modifierMap: [String: CustomRuleOperator] = [
        "contains": .contains, "startswith": .startsWith, "endswith": .endsWith,
        "cidr": .cidr, "gt": .greaterThan, "lt": .lessThan,
    ]

    static let levelMap: [String: AlertSeverity] = [
        "critical": .critical, "high": .warning, "medium": .warning, "low": .info, "informational": .info,
    ]

    static func normalize(_ name: String) -> String {
        var out = ""
        for ch in name.lowercased() where ch.isLetter || ch.isNumber { out.append(ch) }
        return out
    }

    /// Convert one Sigma document.
    public static func convert(_ text: String) throws -> SigmaImportResult {
        let documents = try parseAll(text)
        guard let doc = documents.first else { throw SigmaImportError.notARule("empty document") }
        return convertDocument(doc)
    }

    /// Convert every `---` separated document in a file, keeping each rule's own warnings.
    public static func convertFile(_ text: String) throws -> [SigmaImportResult] {
        try parseAll(text).map { convertDocument($0) }
    }

    private static func parseAll(_ text: String) throws -> [SigmaYAMLNode] {
        do { return try SigmaMiniYAML.parseDocuments(text) }
        catch let error as SigmaYAMLError { throw SigmaImportError.malformed(line: error.line, reason: error.reason) }
    }

    static func convertDocument(_ doc: SigmaYAMLNode) -> SigmaImportResult {
        var result = SigmaImportResult()
        guard let detection = doc["detection"], detection.isMapping else {
            result.warnings.append("no detection block: nothing to import")
            return result
        }
        guard let condition = detection["condition"]?.scalarValue, !condition.isEmpty else {
            result.warnings.append("no detection.condition: nothing to import")
            return result
        }
        let title = String((doc["title"]?.scalarValue ?? "Sigma rule").prefix(CustomAlertRule.maxTitleLength))
        let sigmaID = doc["id"]?.scalarValue
        let severity = levelMap[(doc["level"]?.scalarValue ?? "").lowercased()] ?? .warning

        if detection["timeframe"] != nil { result.warnings.append("timeframe is not evaluated, the rule matches flows, not a time window") }
        let lowerCondition = condition.lowercased()
        if lowerCondition.hasPrefix("count") || lowerCondition.contains("count(") || lowerCondition.contains(" near ") {
            result.warnings.append("condition “\(condition)”: aggregation (count/near) is not supported")
            return result
        }
        let words = Set(identifiers(in: condition).map { $0.lowercased() })
        let hasAnd = words.contains("and"), hasOr = words.contains("or")
        if hasAnd && hasOr {
            result.warnings.append("condition “\(condition)”: mixing “and” with “or” is not supported, nothing was imported")
            return result
        }
        // `a and b` (and `all of …`) is one rule with every clause; anything else is one rule per selection.
        let combineAll = lowerCondition.hasPrefix("all of") || hasAnd

        let selectionKeys = detection.keys.filter { $0 != "condition" && $0 != "timeframe" }
        var names: [String] = []
        for term in conditionTerms(in: condition) {
            let matching: [String]
            if term.name.lowercased() == "them" {
                matching = selectionKeys
            } else if term.isPrefix {
                matching = selectionKeys.filter { $0.hasPrefix(term.name) }
            } else {
                matching = [term.name]
            }
            if term.negated {
                // An exclusion cannot be expressed as an alert rule. It is left out, never imported positively.
                result.warnings.append("condition “\(condition)”: negation is not applied, "
                    + "“\(term.name)” was left out, so the rule can match more than the original")
                continue
            }
            for name in matching where !names.contains(name) { names.append(name) }
        }
        if names.isEmpty, !words.contains("not") { names = selectionKeys }

        var merged: [CustomRuleClause] = []
        for name in names {
            guard let selection = detection[name] else {
                result.warnings.append("\(name): named by the condition but missing from detection")
                continue
            }
            let selections = selection.sequenceValue ?? [selection]
            for (index, item) in selections.enumerated() {
                guard let pairs = item.mappingValue, !pairs.isEmpty else {
                    result.warnings.append("\(name)[\(index)]: not a field→value map")
                    continue
                }
                guard let clauses = clauses(for: pairs, name: "\(name)[\(index)]", warnings: &result.warnings) else { continue }
                if combineAll { merged += clauses }
                else {
                    if result.rules.count >= maxRulesPerImport {
                        result.warnings.append("\(name)[\(index)]: import limit of \(maxRulesPerImport) rules reached, the rest were skipped")
                        continue
                    }
                    result.rules.append(makeRule(title: title, sigmaID: sigmaID, severity: severity, clauses: clauses))
                }
            }
        }
        if combineAll, !merged.isEmpty {
            if merged.count > CustomAlertRule.maxClauses {
                result.warnings.append("“all of them” produced \(merged.count) conditions, over the limit of \(CustomAlertRule.maxClauses), skipped")
            } else {
                result.rules.insert(makeRule(title: title, sigmaID: sigmaID, severity: severity, clauses: merged), at: 0)
            }
        }
        if result.rules.isEmpty, result.warnings.isEmpty { result.warnings.append("no selection matched the condition") }
        return result
    }

    private static func makeRule(title: String, sigmaID: String?, severity: AlertSeverity, clauses: [CustomRuleClause]) -> CustomAlertRule {
        CustomAlertRule(title: title, notes: "Imported from Sigma", severity: severity, matchMode: .all,
                        clauses: clauses, sigmaID: sigmaID)
    }

    /// One selection map → AND clauses, or nil when any entry is outside the subset.
    /// Half-translating a selection would silently widen what it matches, so the whole
    /// selection goes to `warnings` instead (Wiretap does the same).
    static func clauses(for pairs: [SigmaYAMLTag], name: String, warnings: inout [String]) -> [CustomRuleClause]? {
        var clauses: [CustomRuleClause] = []
        for pair in pairs {
            let components = pair.key.split(separator: "|", omittingEmptySubsequences: false).map(String.init)
            let rawField = components.first ?? pair.key
            let modifiers = components.dropFirst().map { $0.lowercased() }
            guard let field = fieldMap[normalize(rawField)] else {
                warnings.append("\(name): field “\(rawField)” has no Egron flow equivalent")
                return nil
            }
            let isAll = modifiers.contains("all")
            let others = modifiers.filter { $0 != "all" }
            if !others.allSatisfy({ modifierMap[$0] != nil }) {
                let bad = others.first { modifierMap[$0] == nil } ?? ""
                warnings.append("\(name): modifier “|\(bad)” on “\(rawField)” is not supported (no regex engine in this subset)")
                return nil
            }
            let op = others.isEmpty ? CustomRuleOperator.equals : (modifierMap[others[0]] ?? .equals)
            var values = pair.value.scalars
            if values.isEmpty {
                warnings.append("\(name): “\(pair.key)” carries no value")
                return nil
            }
            values = values.map { String($0.prefix(maxValueLength)) }
            if isAll {
                // `field|all: [a, b]` — every value must match: AND, one clause per value.
                for value in values { clauses.append(CustomRuleClause(field: field, op: op, values: [value])) }
            } else {
                // A list on one field is OR — kept as a value list, not a regex alternation.
                clauses.append(CustomRuleClause(field: field, op: op, values: values))
            }
        }
        // Anything the clause itself rejects is reported rather than imported broken.
        for clause in clauses {
            if let problem = clause.validationProblem() {
                warnings.append("\(name): \(problem)")
                return nil
            }
        }
        return clauses.isEmpty ? nil : clauses
    }

    /// Bare words in a condition string: the selection names it references. A name must
    /// start with a letter or underscore, the way Sigma (and Wiretap's regex) requires,
    /// so the `1` in `1 of them` is not mistaken for a selection.
    /// The selections a condition names, in order: `name*` is a prefix pattern, `them`
    /// stands for every selection, and a name right after `not` (directly or through
    /// `not 1 of …`) is negated. Keywords and counts are not terms.
    static func conditionTerms(in condition: String) -> [(name: String, isPrefix: Bool, negated: Bool)] {
        var terms: [(name: String, isPrefix: Bool, negated: Bool)] = []
        var pendingNot = false
        var current = ""
        func flush(prefix: Bool) {
            defer { current = "" }
            guard !current.isEmpty else { return }
            let lower = current.lowercased()
            if lower == "not" { pendingNot = true; return }
            if ["and", "or", "of", "all"].contains(lower) || current.first?.isNumber == true { return }
            terms.append((current, prefix, pendingNot))
            pendingNot = false
        }
        for ch in condition {
            if ch.isLetter || ch.isNumber || ch == "_" { current.append(ch) }
            else { flush(prefix: ch == "*") }
        }
        flush(prefix: false)
        return terms
    }

    static func identifiers(in condition: String) -> [String] {
        var out: [String] = [], current = ""
        for ch in condition {
            if ch.isLetter || ch.isNumber || ch == "_" { current.append(ch) }
            else { if !current.isEmpty { out.append(current) }; current = "" }
        }
        if !current.isEmpty { out.append(current) }
        return out.filter { $0.first.map { $0.isLetter || $0 == "_" } ?? false }
    }
}
