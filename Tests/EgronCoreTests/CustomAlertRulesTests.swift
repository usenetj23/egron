import Foundation
import Testing
@testable import EgronCore

private func flow(app: String = "curl", host: String? = "cdn.example.com", ip: String = "93.184.216.34",
                  port: UInt16 = 443, transport: TransportProtocol = .tcp,
                  direction: TrafficDirection = .outgoing, sent: UInt64 = 1_000, received: UInt64 = 5_000,
                  at date: Date = Date(timeIntervalSince1970: 1_800_000_000)) -> Connection {
    let identity = AppIdentity(name: app, path: "/usr/bin/\(app)", signing: CodeSigning(kind: .unsigned))
    return Connection(app: identity, endpoint: Endpoint(host: host, ip: ip, port: port, transport: transport),
                      direction: direction, bytesSent: sent, bytesReceived: received,
                      firstSeen: date, lastSeen: date,
                      verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
}

private func rule(_ title: String, _ clauses: [CustomRuleClause], severity: AlertSeverity = .warning,
                  mode: CustomAlertRule.MatchMode = .all) -> CustomAlertRule {
    CustomAlertRule(title: title, severity: severity, matchMode: mode, clauses: clauses,
                    createdAt: Date(timeIntervalSince1970: 1_700_000_000))
}

@Suite("Custom alert rules")
struct CustomAlertRulesTests {
    @Test("Severity defaults to warning, and a matching rule raises one alert")
    func basicMatch() throws {
        let set = CustomAlertRuleSet([
            rule("Backdoor port", [CustomRuleClause(field: .remotePort, op: .equals, values: ["4444"])])
        ])
        #expect(set.rules.first?.severity == .warning)
        #expect(set.firstMatch(for: flow(port: 4444)) != nil)
        #expect(set.firstMatch(for: flow(port: 443)) == nil)
    }

    @Test("Every field in the vocabulary matches what a Connection carries")
    func fields() throws {
        let cases: [(CustomRuleClause, Connection, Bool)] = [
            (CustomRuleClause(field: .remoteIP, op: .cidr, values: ["93.184.216.0/24"]), flow(), true),
            (CustomRuleClause(field: .remoteIP, op: .cidr, values: ["10.0.0.0/8"]), flow(), false),
            (CustomRuleClause(field: .remoteIP, op: .contains, values: ["93.184"]), flow(), true),
            (CustomRuleClause(field: .remoteIP, op: .equals, values: ["93.184.216.34"]), flow(), true),
            (CustomRuleClause(field: .remotePort, op: .between, values: ["1024"], upperValues: ["2000"]), flow(port: 1500), true),
            (CustomRuleClause(field: .remotePort, op: .greaterThan, values: ["1024"]), flow(port: 443), false),
            (CustomRuleClause(field: .processName, op: .contains, values: ["cur"]), flow(app: "curl"), true),
            (CustomRuleClause(field: .processName, op: .equals, values: ["CURL"]), flow(app: "curl"), true),
            (CustomRuleClause(field: .domainOrSNI, op: .domainSuffix, values: ["example.com"]), flow(), true),
            (CustomRuleClause(field: .domainOrSNI, op: .domainSuffix, values: ["example.com"]),
             flow(host: "notexample.com"), false),
            (CustomRuleClause(field: .domainOrSNI, op: .endsWith, values: [".onion"]), flow(host: "abc.onion"), true),
            (CustomRuleClause(field: .domainOrSNI, op: .startsWith, values: ["cdn."]), flow(), true),
            (CustomRuleClause(field: .protocol, op: .equals, values: ["udp"]), flow(transport: .quic), true),
            (CustomRuleClause(field: .protocol, op: .equals, values: ["icmp"]), flow(transport: .icmp), true),
            (CustomRuleClause(field: .direction, op: .equals, values: ["in"]), flow(direction: .incoming), true),
            (CustomRuleClause(field: .direction, op: .equals, values: ["outgoing"]), flow(direction: .outgoing), true),
            (CustomRuleClause(field: .sizeBytes, op: .greaterThan, values: ["5000"]),
             flow(sent: 4_000, received: 2_000), true),
            // The table passes a ja3 value in `extras`, so the clause sees it; the
            // "no extras" case is `ja3FromExtras` below.
            (CustomRuleClause(field: .ja3, op: .equals, values: ["d92fe9bd"]), flow(), true),
        ]
        for (index, (clause, connection, expected)) in cases.enumerated() {
            let candidate = rule("case \(index)", [clause])
            #expect(candidate.matches(connection, extras: ["ja3": "d92fe9bd"]) == expected, "clause case \(index)")
        }
    }

    @Test("A field the flow does not carry never matches, notEquals included")
    func missingFieldIsNotADifference() {
        let notEquals = rule("not ssh", [CustomRuleClause(field: .domainOrSNI, op: .notEquals, values: ["ssh"])])
        #expect(notEquals.matches(flow(host: nil)) == false)
        #expect(notEquals.matches(flow(host: "example.com")) == true)
    }

    @Test("The ja3 clause reads the extras bag the caller passes in")
    func ja3FromExtras() {
        let candidate = rule("Known C2 fingerprint", [CustomRuleClause(field: .ja3, op: .startsWith, values: ["d92fe9bd"])])
        #expect(candidate.matches(flow(), extras: ["ja3": "d92fe9bd4e61a6b4f6481a0f9a1c"]) == true)
        #expect(candidate.matches(flow(), extras: [:]) == false)
    }

    @Test("First enabled rule wins: one alert per connection, counters on that rule only")
    func firstMatchPerConnection() {
        var set = CustomAlertRuleSet([
            rule("First", [CustomRuleClause(field: .remotePort, op: .greaterThan, values: ["1024"])]),
            rule("Second", [CustomRuleClause(field: .remotePort, op: .equals, values: ["8443"])]),
        ])
        let alerts = set.alerts(for: [flow(host: "c2.example", port: 8443)])
        #expect(alerts.count == 1)
        #expect(alerts.first?.ruleTitle == "First")
        #expect(alerts.first?.entity == "c2.example")
        #expect(set.rules[0].hitCount == 1)
        #expect(set.rules[1].hitCount == 0)
        #expect(set.rules[0].lastHitAt == Date(timeIntervalSince1970: 1_800_000_000))
        #expect(set.rules[1].lastHitAt == nil)
    }

    @Test("Disabled rules never match; toggling and removing work by id")
    func enabledToggle() {
        let candidate = rule("Off", [CustomRuleClause(field: .remotePort, op: .equals, values: ["4444"])])
        var set = CustomAlertRuleSet([candidate])
        // swift-testing's macro freezes its receiver, so mutating calls go through a local.
        let turnedOff = set.setEnabled(candidate.id, false)
        #expect(turnedOff)
        #expect(set.firstMatch(for: flow(port: 4444)) == nil)
        let turnedOn = set.setEnabled(candidate.id, true)
        #expect(turnedOn)
        #expect(set.firstMatch(for: flow(port: 4444)) != nil)
        let removed = set.remove(id: candidate.id)
        #expect(removed)
        #expect(set.rules.isEmpty)
    }

    @Test(".any mode matches when one clause does, .all needs every clause")
    func matchMode() {
        let clauses = [CustomRuleClause(field: .processName, op: .equals, values: ["curl"]),
                       CustomRuleClause(field: .remotePort, op: .equals, values: ["4444"])]
        let all = rule("AND", clauses, mode: .all)
        let any = rule("OR", clauses, mode: .any)
        let connection = flow(port: 8080)
        #expect(all.matches(connection) == false)
        #expect(any.matches(connection) == true)
    }

    @Test("Several values on one clause are OR")
    func anyOfValues() {
        let candidate = rule("Rare ports", [CustomRuleClause(field: .remotePort, op: .equals, values: ["4444", "8443", "31337"])])
        #expect(candidate.matches(flow(port: 8443)))
        #expect(candidate.matches(flow(port: 8080)) == false)
    }

    @Test("Nonsense combinations are refused with a reason, and the loader drops them")
    func validation() {
        let badCIDR = rule("Bad cidr", [CustomRuleClause(field: .remoteIP, op: .cidr, values: ["not-a-net"])])
        #expect(badCIDR.validationProblem()?.contains("CIDR") == true)
        let badNumber = rule("Bad number", [CustomRuleClause(field: .remotePort, op: .greaterThan, values: ["many"])])
        #expect(badNumber.validationProblem()?.contains("number") == true)
        let badCombo = rule("Bad combo", [CustomRuleClause(field: .processName, op: .cidr, values: ["10.0.0.0/8"])])
        #expect(badCombo.validationProblem() != nil)
        let between = rule("Between", [CustomRuleClause(field: .remotePort, op: .between, values: ["10", "20"])])
        #expect(between.validationProblem()?.contains("upper bound") == true)

        let set = CustomAlertRuleSet([rule("Good", [CustomRuleClause(field: .remotePort, op: .equals, values: ["1"])]), badCIDR])
        #expect(set.rules.count == 1)
        #expect(set.rejected.count == 1)
        #expect(set.rejected[0].contains("Bad cidr"))

        #expect(throws: CustomRuleProblem.self) { try Self.refuseToAccept(badNumber) }
    }

    /// `#expect(throws:)` runs its body in an immutable closure, so the mutation has to
    /// live in a function of its own.
    private static func refuseToAccept(_ rule: CustomAlertRule) throws {
        var set = CustomAlertRuleSet()
        try set.add(rule)
    }

    @Test("More than 16 clauses is refused (Wiretap's bound)")
    func clauseLimit() {
        let clauses = (0...CustomAlertRule.maxClauses).map { _ in
            CustomRuleClause(field: .remotePort, op: .equals, values: ["443"])
        }
        #expect(rule("Too many", clauses).validationProblem() != nil)
    }

    @Test("Export/import round-trips, and a bare array imports too")
    func jsonRoundTrip() throws {
        let original = CustomAlertRule(title: "SNI watch", notes: "from the UI", severity: .critical,
                                       clauses: [CustomRuleClause(field: .domainOrSNI, op: .domainSuffix, values: ["onion"]),
                                                 CustomRuleClause(field: .processName, op: .contains, values: ["Firefox"])],
                                       sigmaID: "abc-123", createdAt: Date(timeIntervalSince1970: 1_700_000_000),
                                       hitCount: 3, lastHitAt: Date(timeIntervalSince1970: 1_800_000_000))
        let text = try CustomAlertRuleJSON.exportRules([original])
        let loaded = CustomAlertRuleJSON.importRules(text)
        #expect(loaded.dropped.isEmpty)
        #expect(loaded.rules == [original])

        // Same file, wrong format tag: the rules must not come through under a foreign label.
        let renamed = text.replacingOccurrences(of: "\"egron.customAlertRules\"", with: "\"wiretap.customRules\"")
        let brokenEnvelope = CustomAlertRuleJSON.importRules(renamed)
        #expect(brokenEnvelope.rules.isEmpty)
        #expect(brokenEnvelope.dropped.first?.contains("egron.customAlertRules") == true)

        // A hand-written array: the missing optional fields take their defaults.
        let arrayJSON = """
        [{"id":"1F6C6B34-7F2B-4C97-9A6E-9E0E3A6B4E9E","title":"From array",
          "clauses":[{"field":"remotePort","op":"greaterThan","values":["1024"]}]}]
        """
        let fromArray = CustomAlertRuleJSON.importRules(arrayJSON)
        #expect(fromArray.rules.count == 1)
        #expect(fromArray.rules[0].severity == .warning)
        #expect(fromArray.rules[0].isEnabled)
        #expect(fromArray.rules[0].hitCount == 0)
    }

    @Test("An unusable JSON rule is reported, not imported broken")
    func jsonUnusable() {
        let missingClauses = CustomAlertRuleJSON.importRules(#"{"format":"egron.customAlertRules","version":1,"rules":[]}"#)
        #expect(missingClauses.rules.isEmpty)
        let wrongFormat = CustomAlertRuleJSON.importRules(#"{"format":"wiretap.customRules","version":1,"rules":[]}"#)
        #expect(!wrongFormat.dropped.isEmpty)
        let notJSON = CustomAlertRuleJSON.importRules("title: not json")
        #expect(notJSON.rules.isEmpty)
        #expect(notJSON.dropped.count == 1)
    }
}
