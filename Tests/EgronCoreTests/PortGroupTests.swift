import Foundation
import Testing
@testable import EgronCore

struct PortGroupTests {
    typealias F = Fx
    private let group = PortGroup(name: "Mail", entries: ["993", "8000-8100", "udp:5353", "submission", "not a port"])

    private func engine(_ rules: [Rule], groups: [PortGroup]? = nil) -> RuleEngine {
        RuleEngine(.init(rules: rules, groups: [F.group], portGroups: groups ?? [group]))
    }

    @Test func aRuleForAGroupMatchesEveryPortOfItsEntries() {
        let rule = F.rule(.deny, port: .group(group.id))
        let e = engine([rule])
        #expect(e.evaluate(F.req(port: 993)).matchedRuleID == rule.id)
        #expect(e.evaluate(F.req(port: 8050)).matchedRuleID == rule.id)
        #expect(e.evaluate(F.req(port: 587)).matchedRuleID == rule.id, "a service name stands for its ports")
        #expect(e.evaluate(F.req(port: 443)).matchedRuleID == nil)
        #expect(e.evaluate(F.req(port: 8101)).matchedRuleID == nil)
    }

    @Test func anEntryForOneProtocolOnlyMatchesThatProtocol() {
        let rule = F.rule(.deny, port: .group(group.id))
        let e = engine([rule])
        #expect(e.evaluate(F.req(port: 5353, transport: .udp)).matchedRuleID == rule.id)
        #expect(e.evaluate(F.req(port: 5353, transport: .tcp)).matchedRuleID == nil)
    }

    @Test func theRulesOwnProtocolNarrowsTheGroup() {
        let tcpOnly = F.rule(.deny, port: .group(group.id), transport: .tcp)
        let e = engine([tcpOnly])
        #expect(e.evaluate(F.req(port: 993, transport: .tcp)).matchedRuleID == tcpOnly.id)
        #expect(e.evaluate(F.req(port: 5353, transport: .udp)).matchedRuleID == nil, "the udp entry cannot meet a tcp rule")
    }

    @Test func aMissingGroupMatchesNothing() {
        let rule = F.rule(.deny, port: .group(UUID()))
        #expect(engine([rule]).evaluate(F.req()).matchedRuleID == nil)
    }

    @Test func aSinglePortRuleIsMoreSpecificThanTheGroupRange() {
        let allow = F.rule(.allow, port: .single(8050))
        let deny = F.rule(.deny, port: .group(group.id))
        #expect(engine([deny, allow]).evaluate(F.req(port: 8050)).matchedRuleID == allow.id)
    }

    @Test func entriesAreReadInTheAcceptedForms() {
        #expect(PortGroup.items(for: "443").map(\.low) == [443])
        #expect(PortGroup.items(for: "443/tcp").first?.transport == .tcp)
        #expect(PortGroup.items(for: "TCP:22").first?.transport == .tcp)
        #expect(PortGroup.items(for: "dhcp").map(\.low) == [67, 68])
        #expect(PortGroup.isValid("1-65535"))
        #expect(!PortGroup.isValid("0"))
        #expect(!PortGroup.isValid("90-80"))
        #expect(!PortGroup.isValid("70000"))
        #expect(!PortGroup.isValid("nonsense"))
        #expect(PortGroup.kind(of: "https") == .service)
        #expect(PortGroup.kind(of: "tcp:443") == .port)
        #expect(PortGroup.kind(of: "20-30") == .range)
    }

    @Test func theMatcherAndTheConfigurationSurviveEncoding() throws {
        let port = PortMatcher.group(group.id)
        #expect(try JSONDecoder().decode(PortMatcher.self, from: JSONEncoder().encode(port)) == port)
        let config = RuleEngine.Configuration(rules: [], groups: [F.group], portGroups: [group])
        let back = try JSONDecoder().decode(RuleEngine.Configuration.self, from: JSONEncoder().encode(config))
        #expect(back.portGroups == [group])
    }

    @Test func aConfigurationSavedBeforePortGroupsStillLoads() throws {
        let config = RuleEngine.Configuration(rules: [], groups: [F.group])
        var json = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(config)) as? [String: Any])
        json.removeValue(forKey: "portGroups")
        let back = try JSONDecoder().decode(RuleEngine.Configuration.self, from: JSONSerialization.data(withJSONObject: json))
        #expect(back.portGroups.isEmpty)
    }
}

struct PortIntelTests {
    @Test func readsTheCentersReply() throws {
        let json = Data(#"{"number":3389,"data":{"date":"2026-12-06","records":6406,"targets":220,"sources":443,"tcp":95,"udp":3,"datein":"2026-12-06","portin":3389},"services":{"udp":{"service":"ms-term-services","name":"MS Terminal Services"},"tcp":{"service":"ms-term-services","name":"MS Terminal Services"}}}"#.utf8)
        let intel = try #require(SANSPorts.parse(json, port: 3389))
        #expect(intel.records == 6406 && intel.sources == 443 && intel.targets == 220)
        #expect(intel.serviceName == "MS Terminal Services")
        #expect(intel.date == "2026-12-06")
    }

    @Test func aPortWithoutAServiceHasNoName() throws {
        let json = Data(#"{"number":8123,"data":{"date":"2026-12-06","records":156,"targets":101,"sources":64},"services":{"udp":{"service":0,"name":0},"tcp":{"service":"---","name":"---"}}}"#.utf8)
        let intel = try #require(SANSPorts.parse(json, port: 8123))
        #expect(intel.service == nil && intel.serviceName == nil)
        #expect(intel.records == 156)
    }

    @Test func refusesWhatIsNotTheDocumentedShape() {
        #expect(SANSPorts.parse(Data("<html>".utf8), port: 1) == nil)
        #expect(SANSPorts.parse(Data(#"{"number":1}"#.utf8), port: 1) == nil)
        #expect(SANSPorts.parse(Data(count: 70_000), port: 1) == nil)
    }

    @Test func theAddressIsFixedAndCarriesOnlyThePort() {
        #expect(SANSPorts.url(for: 443)?.absoluteString == "https://isc.sans.edu/api/port/443?json")
    }
}

struct VirusTotalLookupTests {
    typealias Target = VirusTotalReport.Target

    @Test func tellsAddressDomainAndUrlApart() {
        #expect(Target.detect("  203.0.113.9 ") == .address("203.0.113.9"))
        #expect(Target.detect("Example.COM") == .domain("example.com"))
        #expect(Target.detect("https://example.com/a?b=1") == .url("https://example.com/a?b=1"))
    }

    @Test func refusesWhatMustNotLeaveTheMac() {
        #expect(Target.detect("192.168.1.5") == nil, "a local address is never sent")
        #expect(Target.detect("127.0.0.1") == nil)
        #expect(Target.detect("file:///etc/hosts") == nil)
        #expect(Target.detect("localhost") == nil)
        #expect(Target.detect("two words.com") == nil)
        #expect(Target.detect("") == nil)
        #expect(Target.detect("12.34") == nil)
    }

    @Test func aUrlIsNamedByUnpaddedUrlSafeBase64() {
        #expect(Target.url("http://www.somedomain.com/this/is/my/url").path == "urls/aHR0cDovL3d3dy5zb21lZG9tYWluLmNvbS90aGlzL2lzL215L3VybA")
        #expect(Target.domain("example.com").path == "domains/example.com")
        #expect(Target.address("203.0.113.9").path == "ip_addresses/203.0.113.9")
        #expect(!Target.url("https://a.example/??>>").path.contains("="))
    }

    @Test func readsTheAnalysisOfADomain() throws {
        let json = Data(#"{"data":{"attributes":{"last_analysis_stats":{"malicious":4,"suspicious":1,"harmless":60,"undetected":20,"timeout":0},"reputation":-12,"categories":{"Forcepoint":"phishing","Sophos":"phishing","BitDefender":"malware"},"last_analysis_date":1796500000}}}"#.utf8)
        let report = try #require(ThreatIntelFetcher.virusTotalReport(json, target: .domain("bad.example")))
        #expect(report.malicious == 4 && report.suspicious == 1 && report.harmless == 60)
        #expect(report.reputation == -12)
        #expect(report.categories == ["malware", "phishing"])
        #expect(report.status == .malicious)
        #expect(report.lastAnalysis == Date(timeIntervalSince1970: 1_796_500_000))
    }

    @Test func aCleanAnswerAndAnUnreadableOne() {
        let clean = Data(#"{"data":{"attributes":{"last_analysis_stats":{"malicious":0,"suspicious":0,"harmless":70,"undetected":10}}}}"#.utf8)
        #expect(ThreatIntelFetcher.virusTotalReport(clean, target: .domain("ok.example"))?.status == .clean)
        #expect(ThreatIntelFetcher.virusTotalReport(Data("{}".utf8), target: .domain("x.example")) == nil)
        #expect(ThreatIntelFetcher.virusTotalReport(Data("nonsense".utf8), target: .domain("x.example")) == nil)
    }

    @Test func readsOwnerEnginesAndTagsForAnAddress() throws {
        let json = Data(#"{"data":{"attributes":{"last_analysis_stats":{"malicious":2,"suspicious":1,"harmless":50,"undetected":10},"as_owner":"Example Hosting","asn":64500,"country":"NL","network":"203.0.113.0/24","tags":["tor","scanner"],"total_votes":{"harmless":3,"malicious":7},"reputation":-4,"last_analysis_results":{"Zeta":{"category":"suspicious","result":"suspicious"},"Alpha":{"category":"malicious","result":"phishing"},"Beta":{"category":"harmless","result":"clean"}}}}}"#.utf8)
        let report = try #require(ThreatIntelFetcher.virusTotalReport(json, target: .address("203.0.113.9")))
        #expect(report.owner == "Example Hosting" && report.asn == 64500 && report.country == "NL")
        #expect(report.network == "203.0.113.0/24" && report.tags == ["tor", "scanner"])
        #expect(report.flaggedBy == ["Alpha: phishing", "Zeta: suspicious"], "worst first, harmless left out")
        #expect(report.communityMalicious == 7)
        #expect(report.summary.contains("Network owner: Example Hosting, AS64500"))
        #expect(report.summary.contains("Flagged by: Alpha: phishing; Zeta: suspicious"))
    }

    @Test func readsTheTitleAndFinalAddressOfAUrl() throws {
        let json = Data(#"{"data":{"attributes":{"last_analysis_stats":{"malicious":0,"suspicious":0,"harmless":5,"undetected":1},"title":"Sign in","last_final_url":"https://login.example/x"}}}"#.utf8)
        let report = try #require(ThreatIntelFetcher.virusTotalReport(json, target: .url("http://short.example/a")))
        #expect(report.title == "Sign in" && report.finalURL == "https://login.example/x")
        #expect(report.summary.contains("Ends at: https://login.example/x"))
    }

    @Test func aMissingRecordSaysSoInTheSummary() {
        #expect(VirusTotalReport(target: .domain("new.example"), found: false).summary.contains("no record"))
    }
}


struct ShodanLookupTests {
    @Test func readsPortsOwnerSoftwareAndFlaws() throws {
        let json = Data(#"{"ip_str":"203.0.113.9","ports":[443,22],"org":"Example Hosting","isp":"Example ISP","asn":"AS64500","hostnames":["a.example"],"tags":["cloud"],"last_update":"2026-12-01T10:00:00.000000","vulns":["CVE-2020-0001"],"data":[{"port":22,"product":"OpenSSH","version":"6.4","vulns":{"CVE-2014-2532":{"cvss":5.8}}},{"port":443,"product":"nginx","version":"1.18"}]}"#.utf8)
        let report = try #require(ThreatIntelFetcher.shodanReport(json, ip: "203.0.113.9"))
        #expect(report.ports == [22, 443])
        #expect(report.organization == "Example Hosting" && report.asn == "AS64500")
        #expect(report.vulnerabilities == ["CVE-2014-2532", "CVE-2020-0001"])
        #expect(report.products == ["OpenSSH 6.4", "nginx 1.18"])
        #expect(report.summary.contains("Open ports seen: 22, 443"))
        #expect(report.pageURL?.absoluteString == "https://www.shodan.io/host/203.0.113.9")
    }

    @Test func anUnreadableAnswerIsRefused() {
        #expect(ThreatIntelFetcher.shodanReport(Data("nonsense".utf8), ip: "203.0.113.9") == nil)
        #expect(ThreatIntelFetcher.shodanReport(Data("{}".utf8), ip: "203.0.113.9") == nil)
    }

    @Test func aMissingRecordSaysSo() {
        #expect(ShodanReport(ip: "203.0.113.9", found: false).summary.contains("no record"))
    }
}

struct TrancoLookupTests {
    @Test func readsTheRanksNewestFirst() throws {
        let json = Data(#"{"ranks":[{"date":"2026-12-04","rank":1500},{"date":"2026-12-05","rank":1234},{"date":"2026-12-03","rank":0}]}"#.utf8)
        let rank = try #require(ThreatIntelFetcher.trancoRank(json, domain: "example.com"))
        #expect(rank.latest == 1234 && rank.best == 1234 && rank.days.count == 2)
        #expect(rank.summary.contains("ranks 1234"))
    }

    @Test func anEmptyListMeansNotPopularAndABadAnswerIsRefused() {
        #expect(ThreatIntelFetcher.trancoRank(Data(#"{"ranks":[]}"#.utf8), domain: "x.example")?.isListed == false)
        #expect(ThreatIntelFetcher.trancoRank(Data("nonsense".utf8), domain: "x.example") == nil)
        #expect(ThreatIntelFetcher.trancoRank(Data("{}".utf8), domain: "x.example") == nil)
    }
}

struct CensysLookupTests {
    @Test func readsServicesNetworkAndFlawsFromThePlatformEnvelope() throws {
        let json = Data(#"{"result":{"resource":{"ip":"203.0.113.9","location":{"country":"Japan","city":"Tokyo"},"autonomous_system":{"asn":64500,"name":"Example AS","bgp_prefix":"203.0.113.0/24"},"labels":["remote-access"],"services":[{"port":443,"protocol":"HTTP","transport_protocol":"tcp","vulns":[{"id":"CVE-2020-0001"}]},{"port":22,"protocol":"SSH","transport_protocol":"tcp","threats":[{"name":"Cobalt Strike"}]}]}}}"#.utf8)
        let report = try #require(ThreatIntelFetcher.censysReport(json, ip: "203.0.113.9"))
        #expect(report.services.map(\.port) == [22, 443])
        #expect(report.asn == 64500 && report.asName == "Example AS" && report.country == "Japan")
        #expect(report.vulnerabilities == ["CVE-2020-0001"] && report.threats == ["Cobalt Strike"])
        #expect(report.labels == ["remote-access"])
        #expect(report.summary.contains("Services seen: 22 SSH, 443 HTTP"))
    }

    @Test func anUnreadableAnswerIsRefused() {
        #expect(ThreatIntelFetcher.censysReport(Data("nonsense".utf8), ip: "203.0.113.9") == nil)
        #expect(ThreatIntelFetcher.censysReport(Data(#"{"result":{}}"#.utf8), ip: "203.0.113.9") == nil)
    }
}
