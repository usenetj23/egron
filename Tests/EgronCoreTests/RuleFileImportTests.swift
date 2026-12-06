import Foundation
import Testing
@testable import EgronCore

/// JSON rule files are the only third-party rule format Egron accepts; these tests pin the
/// mapping decisions (expansion, skipping, never widening) so a refactor cannot silently turn a
/// skipped construct into a permissive one.
@Suite("Rule file import") struct RuleFileImportTests {

    /// A fixture shaped like a real export: identifier/path processes, domain lists, address
    /// wildcards, ranges, local-net, ports, list rules, plus the unmappable constructs.
    static let fixture = #"""
    {"name":"test export","rules":[
      {"action":"allow","process":"identifier.APPLE/com.apple.icloud","remote-domains":["icloud.com","*.cdn.apple.com"],"ports":"443","protocol":"tcp"},
      {"action":"deny","process":"/Applications/LanScan.app","remote-addresses":["192.168.1.0/24","10.*.*.*","172.16.0.0-172.31.255.255"],"priority":true},
      {"action":"allow","process":"identifier.TEAMID/com.example.app","via":"path./opt/homebrew/bin/psql","remote-hosts":"ftp"},
      {"action":"allow","direction":"incoming","protocol":"icmp","remote":"local-net"},
      {"action":"allow","process":"identifier.APPLE/com.apple.airport.airportd","remote":"bpf"},
      {"action":"allow","process":"appGroup.macOS"},
      {"action":"ask","remote":"any"},
      {"action":"deny","remote":"list","remote-list":{"hostNames":["ads.example","track.example"],"domainNames":["spam.example"]}},
      {"action":"allow","remote":"list","remote-list":{"domainNames":["ok.example"]}},
      {"action":"allow","ports":"80,443","remote-domains":["example.com"]},
      {"action":"allow","process":"identifier.APPLE/com.apple.x","disabled":true,"remote":"any"}
    ]}
    """#.data(using: .utf8)!

    /// Collects the bundle id of an app-matcher rule, or nil for any other shape.
    static func bundleID(of rule: Rule) -> String? {
        guard case .app(let ref) = rule.condition.app else { return nil }
        return ref.bundleID
    }

    @Test func parsesIdentifierAndPathProcesses() throws {
        let result = try RuleFileImport.parse(Self.fixture)
        guard let apple = result.rules.first(where: { Self.bundleID(of: $0) == "com.apple.icloud" }) else {
            Issue.record("expected an icloud rule"); return
        }
        if case .app(let ref) = apple.condition.app {
            #expect(ref.bundleID == "com.apple.icloud")
            // APPLE is Apple's own team; Egron identifies Apple services by bundle id alone.
            #expect(ref.teamID == nil)
            #expect(ref.identifyBy == .signature)
        } else { Issue.record("expected an app matcher") }
        #expect(apple.condition.port == .single(443))
        #expect(apple.condition.transport == .tcp)
        #expect(apple.action == .allow)

        guard let lan = result.rules.first(where: { $0.action == .deny }),
              case .app(let ref) = lan.condition.app else { Issue.record("expected a LanScan rule"); return }
        #expect(ref.path == "/Applications/LanScan.app")
        #expect(ref.identifyBy == .path)
        #expect(lan.isPriority)
    }

    @Test func teamIDIsCarriedAndViaBecomesANote() throws {
        let result = try RuleFileImport.parse(Self.fixture)
        guard let rule = result.rules.first(where: {
            if case .app(let ref) = $0.condition.app, ref.teamID == "TEAMID" { return true }
            return false
        }) else { Issue.record("expected a TEAMID rule"); return }
        #expect(rule.condition.app == .app(AppRef(name: "com.example.app", bundleID: "com.example.app",
                                                  teamID: "TEAMID", identifyBy: .signature)))
        // The `via` helper has no Egron equivalent; it must survive as a note, not vanish.
        #expect(rule.notes.contains("Imported via: path./opt/homebrew/bin/psql"))
        // A single-value `remote-hosts` arrives as a bare string and must still expand.
        #expect(rule.condition.server == .host("ftp"))
    }

    @Test func domainListsExpandToOneRulePerDomainAndWildcardsLoseTheirPrefix() throws {
        let result = try RuleFileImport.parse(Self.fixture)
        let appleRules = result.rules.filter { Self.bundleID(of: $0) == "com.apple.icloud" }
        #expect(appleRules.count == 2)
        #expect(appleRules.contains { $0.condition.server == .domain("icloud.com") })
        // "*.cdn.apple.com" means domain + subdomains — exactly Egron's .domain semantics.
        #expect(appleRules.contains { $0.condition.server == .domain("cdn.apple.com") })
    }

    @Test func addressWildcardsAndRangesBecomeCIDRMatchers() throws {
        let result = try RuleFileImport.parse(Self.fixture)
        let denyRules = result.rules.filter { $0.action == .deny }
        #expect(denyRules.count == 3) // one rule per address family in the list
        var ranges: [CIDR] = []
        for rule in denyRules {
            guard case .cidr(let cidr) = rule.condition.server else { Issue.record("expected CIDR matchers"); return }
            ranges.append(cidr)
        }
        #expect(ranges.contains(CIDR("192.168.1.0/24")!))
        #expect(ranges.contains(CIDR("10.0.0.0/8")!))       // 10.*.*.* wildcard octet
        #expect(ranges.contains(CIDR("172.16.0.0/12")!))    // 172.16.0.0-172.31.255.255 range
        #expect(ranges.allSatisfy { !$0.contains(IPAddress("192.168.2.1")!) })
        #expect(ranges.allSatisfy { !$0.contains(IPAddress("172.32.0.1")!) })
    }

    @Test func everyWildcardPositionAndCommaJoinedFamilySurvives() throws {
        // Real exports pack several families into one comma-separated string, and the star is
        // not always in the second octet — both shapes used to lose matchers silently.
        let json = #"{"name":"t","rules":[{"action":"allow","process":"/usr/bin/probe","remote-addresses":"1.1.4.*, 10.22.*.*, 172.22.0.*, 192.168.0.0-192.168.1.255, 0.*.*.*, *.*.*.*"}]}"#.data(using: .utf8)!
        let result = try RuleFileImport.parse(json)
        var got: [CIDR] = []
        for rule in result.rules {
            guard case .cidr(let cidr) = rule.condition.server else { Issue.record("expected CIDR matchers"); return }
            got.append(cidr)
        }
        #expect(got.contains(CIDR("1.1.4.0/24")!))     // star in the last octet
        #expect(got.contains(CIDR("10.22.0.0/16")!))   // star in the third octet
        #expect(got.contains(CIDR("172.22.0.0/24")!))  // star in the fourth octet
        #expect(got.contains(CIDR("192.168.0.0/23")!)) // range in the same comma string
        #expect(got.contains(CIDR("0.0.0.0/8")!))      // literal first octet, rest wildcard
        #expect(got.contains(CIDR("0.0.0.0/0")!))      // every octet wildcard
        #expect(!result.warnings.contains { $0.contains("wildcard") || $0.contains("address") })
    }

    @Test func priorityOverrideStringAndUnknownValuesAreHandled() throws {
        // Rule files write priority as the string "override" (not a bool) — reading it as a
        // bool alone silently drops the flag. Unknown values are reported, never guessed.
        let json = #"{"name":"t","rules":[{"action":"deny","priority":"override","process":"/Applications/A.app","remote":"any"},{"action":"deny","priority":"strange","process":"/Applications/B.app","remote":"any"},{"action":"deny","priority":true,"process":"/Applications/C.app","remote":"any"}]}"#.data(using: .utf8)!
        let result = try RuleFileImport.parse(json)
        func path(of rule: Rule) -> String? {
            guard case .app(let ref) = rule.condition.app else { return nil }
            return ref.path
        }
        #expect(result.rules.first { path(of: $0) == "/Applications/A.app" }?.isPriority == true)
        #expect(result.rules.first { path(of: $0) == "/Applications/B.app" }?.isPriority == false)
        #expect(result.rules.first { path(of: $0) == "/Applications/C.app" }?.isPriority == true)
        #expect(result.warnings.contains { $0.contains("unknown priority value 'strange'") })
    }

    @Test func localNetExpandsToTheDocumentedRangeSet() throws {
        let result = try RuleFileImport.parse(Self.fixture)
        let icmpRules = result.rules.filter {
            $0.condition.transport == .icmp && $0.condition.direction == .incoming
        }
        #expect(icmpRules.count == RuleFileImport.localNetworkCIDRs().count)
        #expect(icmpRules.allSatisfy { $0.action == .allow })
        let cidrs = icmpRules.compactMap { rule -> CIDR? in
            guard case .cidr(let c) = rule.condition.server else { return nil }
            return c
        }
        #expect(cidrs.contains(CIDR("192.168.0.0/16")!))
        #expect(cidrs.contains(CIDR("fc00::/7")!))
    }

    @Test func bpfAndAppGroupRulesAreSkippedNotWidened() throws {
        let result = try RuleFileImport.parse(Self.fixture)
        // No allow rule may end up unrestricted: that would widen access beyond the export.
        #expect(!result.rules.contains {
            $0.action == .allow && $0.condition.app == .any && $0.condition.server == .any
        })
        // The ask rule IS faithful (Egron has .ask) and must survive; bpf, appGroup and the
        // allow/list rule have no counterpart and are skipped with warnings.
        #expect(result.rules.contains { $0.action == .ask })
        #expect(result.skippedRules == 3)
        #expect(result.warnings.contains { $0.lowercased().contains("bpf") })
        #expect(result.warnings.contains { $0.contains("app group") })
        #expect(result.warnings.contains { $0.contains("no blocklist counterpart") })
    }

    @Test func listRulesBecomeBlocklistsOnlyWhenDenying() throws {
        let result = try RuleFileImport.parse(Self.fixture)
        #expect(result.blocklists.count == 1)
        let list = result.blocklists[0]
        #expect(list.name == "test export (list 8)") // the file name plus rule 8 of the fixture, 1-based
        #expect(list.entries.contains { $0.kind == .host && $0.value == "ads.example" })
        #expect(list.entries.contains { $0.kind == .host && $0.value == "track.example" })
        // domainNames become wildcard entries: domain + subdomains.
        #expect(list.entries.contains { $0.kind == .domain && $0.value == "*.spam.example" })
        #expect(!list.entries.contains { $0.value.contains("ok.example") }) // the allow/list rule was skipped
    }

    @Test func commaPortsExpandPerPortAndDisabledIsPreserved() throws {
        let result = try RuleFileImport.parse(Self.fixture)
        let exampleRules = result.rules.filter {
            if case .domain("example.com") = $0.condition.server { return true }
            return false
        }
        #expect(exampleRules.count == 2) // ports 80 and 443 each get their own rule
        #expect(exampleRules.contains { $0.condition.port == .single(80) })
        #expect(exampleRules.contains { $0.condition.port == .single(443) })
        let disabled = result.rules.first { Self.bundleID(of: $0) == "com.apple.x" }
        #expect(disabled?.isEnabled == false)
    }

    @Test func groupIsNamedAfterTheFile() throws {
        let result = try RuleFileImport.parse(Self.fixture)
        #expect(result.group.name == "test export")
        #expect(result.group.color == .purple)
    }

    @Test func detectionRejectsEgronArchivesAndGarbage() throws {
        #expect(RuleFileImport.looksLikeRuleFile(Self.fixture))
        let archive = #"{"version":1,"groups":[],"rules":[]}"#.data(using: .utf8)!
        #expect(!RuleFileImport.looksLikeRuleFile(archive))
        #expect(!RuleFileImport.looksLikeRuleFile(Data("not json".utf8)))
        #expect(!RuleFileImport.looksLikeRuleFile(Data()))
    }

    @Test func emptyAndUnreadableFilesThrow() {
        #expect(throws: RuleFileImport.ImportError.self) {
            _ = try RuleFileImport.parse(Data())
        }
        #expect(throws: RuleFileImport.ImportError.self) {
            _ = try RuleFileImport.parse(#"{"name":"x","rules":[]}"#.data(using: .utf8)!)
        }
        #expect(throws: RuleFileImport.ImportError.self) {
            _ = try RuleFileImport.parse(Data("[]".utf8))
        }
    }

    @Test func sizeGuardMatchesBlocklistLimits() {
        #expect(RuleFileImport.maxBytes == BlocklistParser.maxBytes)
    }
}