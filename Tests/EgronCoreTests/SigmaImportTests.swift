import Foundation
import Testing
@testable import EgronCore

@Suite("Sigma import")
struct SigmaImportTests {
    /// Helper: convert, expecting success, and hand back the result.
    private func converted(_ yaml: String) throws -> SigmaImportResult {
        let result = try SigmaImport.convert(yaml)
        #expect(!result.warnings.contains { $0.contains("malformed") })
        return result
    }

    private func clause(_ rules: [CustomAlertRule], _ field: CustomRuleField) -> CustomRuleClause? {
        rules.first?.clauses.first { $0.field == field }
    }

    @Test("A plain Sigma selection maps field by field, keeping Sigma's id and level")
    func plainSelection() throws {
        let result = try converted("""
        title: TLS on a non-standard port
        id: 9f1e0a2b-6c7d-4e8f-9a0b-1c2d3e4f5a6b
        status: experimental
        level: high
        description: |
          Two lines of prose
          that must not break the parser.
        logsource:
          category: proxy
        detection:
          selection:
            DestinationIp|cidr:
              - 10.0.0.0/8
              - 172.16.0.0/12
            DestinationPort: 8443
            Image|endswith: '\\curl.exe'
          condition: selection
        """)
        #expect(result.warnings.isEmpty)
        #expect(result.rules.count == 1)
        let imported = try #require(result.rules.first)
        #expect(imported.title == "TLS on a non-standard port")
        #expect(imported.severity == .warning)          // Sigma `high` → warning (Wiretap's map)
        #expect(imported.sigmaID == "9f1e0a2b-6c7d-4e8f-9a0b-1c2d3e4f5a6b")
        #expect(imported.clauses.count == 3)
        #expect(clause([imported], .remoteIP)?.op == .cidr)
        #expect(clause([imported], .remoteIP)?.values == ["10.0.0.0/8", "172.16.0.0/12"])
        #expect(clause([imported], .remotePort)?.values == ["8443"])
        #expect(clause([imported], .processName)?.op == .endsWith)
        #expect(clause([imported], .processName)?.values == ["\\curl.exe"])
        #expect(imported.validationProblem() == nil)
    }

    @Test("A list on one field is OR inside a single clause")
    func listIsOneAnyOfClause() throws {
        let result = try converted("""
        title: C2 domains
        level: critical
        detection:
          selection:
            QueryName|contains:
              - beacon
              - exfil
          condition: selection
        """)
        #expect(result.rules.count == 1)
        let clauses = try #require(result.rules.first?.clauses)
        #expect(clauses.count == 1)
        #expect(clauses[0].field == .domainOrSNI)
        #expect(clauses[0].op == .contains)
        #expect(clauses[0].values == ["beacon", "exfil"])
        #expect(result.rules[0].severity == .critical)
    }

    @Test("`field|contains|all` becomes one AND clause per value")
    func allModifierIsAnd() throws {
        let result = try converted("""
        title: Encoded PowerShell
        detection:
          selection:
            Image|contains|all:
              - powershell
              - -enc
          condition: selection
        """)
        let clauses = try #require(result.rules.first?.clauses)
        #expect(clauses.count == 2)
        #expect(clauses.allSatisfy { $0.field == .processName && $0.op == .contains })
        #expect(clauses.map(\.values) == [["powershell"], ["-enc"]])
    }

    @Test("startswith / endswith / gt / lt map to operators, not regexes")
    func modifiers() throws {
        let result = try converted("""
        title: Modifiers
        detection:
          selection:
            Image|startswith: cmd
            QueryName|endswith: .onion
            DestinationPort|gt: 1024
            DestinationPort|lt: 2000
          condition: selection
        """)
        let clauses = try #require(result.rules.first?.clauses)
        #expect(clauses.map(\.op) == [.startsWith, .endsWith, .greaterThan, .lessThan])
        #expect(clauses.map(\.field) == [.processName, .domainOrSNI, .remotePort, .remotePort])
    }

    @Test("An unmapped field skips the whole selection and says so")
    func unmappedField() throws {
        let result = try converted("""
        title: Mimikatz command line
        detection:
          selection:
            DestinationIp: 203.0.113.7
            CommandLine|contains: mimikatz
          condition: selection
        """)
        #expect(result.rules.isEmpty)
        #expect(result.warnings.contains { $0.contains("CommandLine") })
    }

    @Test("`|re` is reported, not translated into something else")
    func regexUnsupported() throws {
        let result = try converted("""
        title: Regex rule
        detection:
          selection:
            QueryName|re: ^[a-z]{8}\\.com$
          condition: selection
        """)
        #expect(result.rules.isEmpty)
        #expect(result.warnings.contains { $0.contains("|re") })
    }

    @Test("`all of them` merges every selection into one rule")
    func allOfThem() throws {
        let result = try converted("""
        title: Merged
        detection:
          sel_a:
            DestinationIp: 203.0.113.7
          sel_b:
            DestinationPort: 4444
          condition: all of them
        """)
        #expect(result.rules.count == 1)
        let clauses = try #require(result.rules.first?.clauses)
        #expect(clauses.map(\.field) == [.remoteIP, .remotePort])
    }

    @Test("`1 of them` and a list selection both give one rule per selection")
    func oneOfThem() throws {
        let result = try converted("""
        title: Backdoor ports
        detection:
          selection:
            - DestinationPort: 4444
            - DestinationPort: 31337
          condition: 1 of them
        """)
        #expect(result.warnings.isEmpty)
        #expect(result.rules.count == 2)
        #expect(result.rules.compactMap { $0.clauses.first?.values.first } == ["4444", "31337"])
    }

    @Test("Negation and timeframe are warned about, never applied silently")
    func negationAndTimeframe() throws {
        let result = try converted("""
        title: With a filter
        detection:
          selection:
            DestinationIp: 203.0.113.7
          filter:
            DestinationPort: 443
          condition: selection and not filter
          timeframe: 5m
        """)
        #expect(result.warnings.contains { $0.contains("timeframe") })
        #expect(result.warnings.contains { $0.contains("negation") })
        // The selection imports; the negated filter is left out (never imported positively),
        // and the warning above says the rule can match more than the original.
        #expect(result.rules.count == 1)
        #expect(result.rules[0].clauses.map(\.field) == [.remoteIP])
    }

    @Test("count/near aggregation is refused with a reason")
    func aggregation() throws {
        let result = try converted("""
        title: Beacon count
        detection:
          selection:
            DestinationIp: 203.0.113.7
          condition: count(selection) > 5
        """)
        #expect(result.rules.isEmpty)
        #expect(result.warnings.contains { $0.contains("aggregation") })
    }

    @Test("Level mapping: critical→critical, informational→info, absent→warning")
    func levels() throws {
        func severity(_ level: String) throws -> AlertSeverity {
            let yaml = """
            title: L
            \(level.isEmpty ? "" : "level: \(level)")
            detection:
              selection:
                DestinationIp: 203.0.113.7
              condition: selection
            """
            return try #require(try converted(yaml).rules.first?.severity)
        }
        #expect(try severity("critical") == .critical)
        #expect(try severity("medium") == .warning)
        #expect(try severity("informational") == .info)
        #expect(try severity("") == .warning)
    }

    @Test("An imported rule really matches the flow it describes")
    func endToEnd() throws {
        let result = try converted("""
        title: curl to a rare port
        level: high
        detection:
          selection:
            DestinationIp|cidr: 192.168.0.0/16
            ProcessName|contains: curl
            DestinationPort: 8443
          condition: selection
        """)
        var set = CustomAlertRuleSet(result.rules)
        let identity = AppIdentity(name: "curl", path: "/usr/bin/curl", signing: CodeSigning(kind: .unsigned))
        let connection = Connection(app: identity,
                                    endpoint: Endpoint(host: nil, ip: "192.168.1.50", port: 8443, transport: .tcp),
                                    firstSeen: Date(timeIntervalSince1970: 1_800_000_000),
                                    verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
        // swift-testing's macro freezes its receiver, so the mutating evaluation goes
        // through locals.
        let hits = set.alerts(for: [connection])
        #expect(hits.count == 1)
        #expect(hits.first?.ruleTitle == "curl to a rare port")
        #expect(hits.first?.entity == "192.168.1.50")

        let other = Connection(app: identity,
                               endpoint: Endpoint(host: nil, ip: "8.8.8.8", port: 8443, transport: .udp),
                               firstSeen: Date(timeIntervalSince1970: 1_800_000_000),
                               verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
        let misses = set.alerts(for: [other])
        #expect(misses.isEmpty)
        #expect(set.rules.first?.hitCount == 1)
    }

    @Test("Long values are cut at the shared 200-character bound")
    func valueTruncation() throws {
        let long = String(repeating: "a", count: 400)
        let result = try converted("""
        title: Long value
        detection:
          selection:
            QueryName|contains: \(long)
          condition: selection
        """)
        let value = try #require(result.rules.first?.clauses.first?.values.first)
        #expect(value.count == SigmaImport.maxValueLength)
    }

    @Test("Unsupported YAML shapes fail loudly with a line number")
    func malformed() {
        #expect(throws: SigmaImportError.self) {
            _ = try SigmaImport.convert("""
            title: Anchored
            x: &anchor
              a: 1
            detection:
              selection:
                DestinationIp: 1.2.3.4
              condition: selection
            """)
        }
        #expect(throws: SigmaImportError.self) {
            _ = try SigmaImport.convert("title: Flow\ndetection: { selection: { DestinationIp: 1.2.3.4 } }")
        }
        #expect(throws: SigmaImportError.self) {
            _ = try SigmaImport.convert("")
        }
    }

    @Test("A document without a detection block reports instead of inventing a rule")
    func noDetection() throws {
        let result = try SigmaImport.convert("""
        title: Just metadata
        status: test
        logsource:
          product: windows
        """)
        #expect(result.rules.isEmpty)
        #expect(result.warnings.contains { $0.contains("detection") })
    }

    @Test("A multi-document file converts each rule separately")
    func multiDocument() throws {
        let results = try SigmaImport.convertFile("""
        title: First
        detection:
          selection:
            DestinationIp: 203.0.113.1
          condition: selection
        ---
        title: Second
        detection:
          selection:
            DestinationPort: 4444
          condition: selection
        """)
        #expect(results.count == 2)
        #expect(results.map { $0.rules.first?.title } == ["First", "Second"])
    }

    @Test("Comments and blank lines do not become clauses")
    func comments() throws {
        let result = try converted("""
        # leading comment

        title: Commented   # trailing comment
        detection:
          # a selection
          selection:
            DestinationIp: 203.0.113.9   # inline
          condition: selection
        """)
        #expect(result.warnings.isEmpty)
        #expect(result.rules.first?.title == "Commented")
        #expect(result.rules.first?.clauses.first?.values == ["203.0.113.9"])
    }
}
