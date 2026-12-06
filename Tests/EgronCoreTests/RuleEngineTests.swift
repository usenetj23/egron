import Foundation
import Testing
@testable import EgronCore

@Suite("RuleEngine precedence") struct RuleEnginePrecedenceTests {
    typealias F = Fx

    @Test func aNewRuleGoesAboveWhatWouldTakeEverythingItMatches() {
        let allowSSH = F.rule(.allow, port: .single(22))
        let blockAll = F.rule(.deny, created: F.t0)
        let web = F.rule(.allow, port: .single(443), created: F.t0.addingTimeInterval(1))
        let order = EvaluationOrder.reconciled([allowSSH.id, blockAll.id], rules: [allowSSH, blockAll, web], blocklists: [], section: { _ in nil })
        #expect(order == [allowSSH.id, web.id, blockAll.id])
    }

    @Test func aRuleJoiningASectionDoesNotMoveIt() {
        let (top, a, b, section) = (UUID(), UUID(), UUID(), UUID())
        let order = EvaluationOrder.joining([top, a, b], from: { $0 == top ? nil : section }, to: { _ in section })
        #expect(order == [a, b, top])
        #expect(EvaluationOrder.contiguous([top, a, b], section: { _ in section }) == [top, a, b])
        let stray = UUID()
        #expect(EvaluationOrder.contiguous([stray, top, a, b], section: { $0 == top ? nil : section }) == [top, stray, a, b])
    }

    @Test func whatCanNeverBeReachedIsReported() {
        let allowAll = F.rule(.allow)
        let denyHost = F.rule(.deny, server: .host("a.example"))
        let ids = [allowAll.id, denyHost.id]
        let found = RuleAnalyzer.unreachable(rules: [allowAll, denyHost], groups: [F.group], order: ids, now: F.t0)
        #expect(found == [denyHost.id: allowAll.id])
        #expect(RuleAnalyzer.unreachable(rules: [allowAll, denyHost], groups: [F.group], order: ids.reversed(), now: F.t0).isEmpty)
    }

    @Test func aContinuingRuleDecidesNothingAndItsExtrasRunAboveTheDecision() {
        var note = F.rule(.pass)
        note.extras = RuleExtras(alert: true)
        var deny = F.rule(.deny)
        deny.extras = RuleExtras(capture: true)
        let precedence = RuleEngine(.init(rules: [note, deny], groups: [F.group]))
        #expect(precedence.evaluate(F.req()).matchedRuleID == deny.id)
        #expect(Set(precedence.extraRules(for: F.req()).map(\.id)) == [note.id, deny.id])
        let below = RuleEngine(.init(rules: [note, deny], groups: [F.group], order: [deny.id, note.id]))
        #expect(below.extraRules(for: F.req()).map(\.id) == [deny.id])
        #expect(RuleEngine(.init(rules: [note], groups: [F.group])).evaluate(F.req()).matchedRuleID == nil)
        #expect(RuleAnalyzer.unreachable(rules: [note, deny], groups: [F.group], order: [note.id, deny.id], now: F.t0).isEmpty)
    }

    @Test func topToBottomTakesTheHighestMatchWhateverItsSpecificity() {
        let allowAll = F.rule(.allow)
        let denyHost = F.rule(.deny, server: .host("wss-primary.slack.com"))
        func engine(_ order: [Rule]) -> RuleEngine {
            RuleEngine(.init(rules: [allowAll, denyHost], groups: [F.group], order: order.map(\.id)))
        }
        #expect(engine([allowAll, denyHost]).evaluate(F.req()).matchedRuleID == allowAll.id)
        #expect(engine([denyHost, allowAll]).evaluate(F.req()).matchedRuleID == denyHost.id)
    }

    @Test func topToBottomPlacesBlocklistsAmongRules() {
        let list = F.blocklist(["wss-primary.slack.com"])
        let allow = F.rule(.allow)
        func verdict(_ order: [UUID]) -> Verdict {
            RuleEngine(.init(rules: [allow], groups: [F.group], blocklists: [list], order: order)).evaluate(F.req())
        }
        #expect(verdict([allow.id, list.id]).action == .allow)
        #expect(verdict([list.id, allow.id]).matchedBlocklistID == list.id)
    }

    @Test func thePrecedenceOrderDecidesAsPrecedenceDoes() {
        let rules = [F.rule(.allow), F.rule(.deny, server: .domain("slack.com")), F.rule(.allow, port: .single(443)),
                     F.rule(.allow, server: .host("wss-primary.slack.com")), F.rule(.deny)]
        let lists = [F.blocklist(["wss-primary.slack.com", "other.example"])]
        let order = RuleEngine.precedenceOrder(rules: rules, blocklists: lists)
        let precedence = RuleEngine(.init(rules: rules, groups: [F.group], blocklists: lists))
        let ordered = RuleEngine(.init(rules: rules, groups: [F.group], blocklists: lists, order: order))
        for request in [F.req(), F.req(host: "a.slack.com"), F.req(host: "other.example"), F.req(host: "x.example", port: 80),
                        F.req(host: "x.example")] {
            #expect(ordered.evaluate(request).source == precedence.evaluate(request).source)
        }
    }

    @Test func blocklistsStopIncomingConnectionsByAddressOnly() {
        let engine = F.engine([], blocklists: [F.blocklist(["203.0.113.0/24", "bad.example"])])
        let listed = F.req(host: nil, ip: "203.0.113.9", port: 51_234, direction: .incoming)
        #expect(engine.evaluate(listed).action == .deny)
        let named = F.req(host: "bad.example", ip: "198.51.100.9", port: 51_234, direction: .incoming)
        if case .blocklist = engine.evaluate(named).source { Issue.record("a caller's name must not match") }
    }

    @Test func anIncomingPortRuleIsAboutThisMacsPort() {
        let onSSH = F.rule(.deny, port: .single(22), direction: .incoming)
        var request = F.req(host: nil, ip: "203.0.113.9", port: 51_234, direction: .incoming)
        request.localPort = 22
        #expect(F.engine([onSSH]).evaluate(request).matchedRuleID == onSSH.id)
        // The caller's port never stands in for ours.
        request.port = 22
        request.localPort = 5_000
        #expect(F.engine([onSSH]).evaluate(request).matchedRuleID == nil)
        request.localPort = nil
        #expect(F.engine([onSSH]).evaluate(request).matchedRuleID == nil)
    }

    @Test func specificServerBeatsBroader() {
        let any = F.rule(.deny)
        let cidr = F.rule(.allow, server: .cidr(CIDR("203.0.113.0/24")!))
        let domain = F.rule(.deny, server: .domain("slack.com"))
        let host = F.rule(.allow, server: .host("wss-primary.slack.com"))
        #expect(F.engine([any, cidr]).evaluate(F.req()).action == .allow)
        #expect(F.engine([any, cidr, domain]).evaluate(F.req()).action == .deny)
        let v = F.engine([any, cidr, domain, host]).evaluate(F.req())
        #expect(v.action == .allow)
        #expect(v.matchedRuleID == host.id)
    }

    @Test func deeperDomainBeatsShallower() {
        let shallow = F.rule(.deny, server: .domain("slack.com"))
        let deep = F.rule(.allow, server: .domain("wss-primary.slack.com"))
        #expect(F.engine([shallow, deep]).evaluate(F.req()).action == .allow)
    }

    @Test func longerPrefixBeatsShorter() {
        let wide = F.rule(.deny, server: .cidr(CIDR("203.0.0.0/8")!))
        let narrow = F.rule(.allow, server: .cidr(CIDR("203.0.113.0/24")!))
        #expect(F.engine([wide, narrow]).evaluate(F.req()).action == .allow)
    }

    @Test func specificPortBeatsAnyPort() {
        let any = F.rule(.deny, server: .domain("slack.com"))
        let port = F.rule(.allow, server: .domain("slack.com"), port: .single(443))
        #expect(F.engine([any, port]).evaluate(F.req()).action == .allow)
        #expect(F.engine([any, port]).evaluate(F.req(port: 80)).action == .deny)
    }

    @Test func appSpecificBeatsGroupBeatsAnyApp() {
        let appGroup = AppGroup(name: "Chat", members: [F.slack.ref()])
        let anyApp = F.rule(.deny, server: .domain("slack.com"))
        let grp = F.rule(.allow, app: .group(appGroup.id), server: .domain("slack.com"))
        let app = F.rule(.deny, app: .app(F.slack.ref()), server: .domain("slack.com"))
        #expect(F.engine([anyApp, grp], appGroups: [appGroup]).evaluate(F.req()).action == .allow)
        #expect(F.engine([anyApp, grp, app], appGroups: [appGroup]).evaluate(F.req()).action == .deny)
    }

    @Test func crossDimensionOrderIsServerThenPortThenApp() {
        // Server is compared first: a domain rule for any app beats an app rule for any server.
        let allowSlackAnywhere = F.rule(.allow, app: .app(F.slack.ref()))
        let denyDomainForAll = F.rule(.deny, server: .domain("slack.com"))
        #expect(F.engine([allowSlackAnywhere, denyDomainForAll]).evaluate(F.req()).action == .deny)
        // Port is compared before app.
        let appOnly = F.rule(.allow, app: .app(F.slack.ref()), server: .domain("slack.com"))
        let portOnly = F.rule(.deny, server: .domain("slack.com"), port: .single(443))
        #expect(F.engine([appOnly, portOnly]).evaluate(F.req()).action == .deny)
    }

    @Test func denyBeatsAllowAtEqualSpecificity() {
        let allow = F.rule(.allow, server: .domain("slack.com"), created: F.t0.addingTimeInterval(100))
        let deny = F.rule(.deny, server: .domain("slack.com"))
        #expect(F.engine([allow, deny]).evaluate(F.req()).action == .deny)
        #expect(F.engine([deny, allow]).evaluate(F.req()).action == .deny)
    }

    @Test func newestBreaksRemainingTies() {
        let older = F.rule(.allow, server: .domain("slack.com"), created: F.t0)
        let newer = F.rule(.allow, server: .domain("slack.com"), created: F.t0.addingTimeInterval(60))
        #expect(F.engine([older, newer]).evaluate(F.req()).matchedRuleID == newer.id)
        #expect(F.engine([newer, older]).evaluate(F.req()).matchedRuleID == newer.id)
    }

    @Test func askRuleSitsBetweenDenyAndAllow() {
        let allow = F.rule(.allow, server: .domain("slack.com"))
        let ask = F.rule(.ask, server: .domain("slack.com"))
        let deny = F.rule(.deny, server: .domain("slack.com"))
        #expect(F.engine([allow, ask]).evaluate(F.req()).action == .ask)
        #expect(F.engine([allow, ask, deny]).evaluate(F.req()).action == .deny)
    }

    @Test func disabledRulesAndGroupsAreSkipped() {
        let off = F.rule(.deny, enabled: false)
        #expect(F.engine([off], mode: .silentAllow).evaluate(F.req()).action == .allow)
        var disabledGroup = F.group; disabledGroup.isEnabled = false
        let r = F.rule(.deny, group: disabledGroup)
        #expect(F.engine([r], groups: [disabledGroup], mode: .silentAllow).evaluate(F.req()).action == .allow)
    }

    @Test func groupsOutsideTheActiveProfileAreSkipped() {
        let privacy = RuleGroup(name: "Strict Privacy")
        let denyAll = F.rule(.deny, group: privacy)
        let homeProfile = Profile(name: "Home", enabledGroupIDs: [F.group.id])
        let strictProfile = Profile(name: "Strict", enabledGroupIDs: [F.group.id, privacy.id])
        let groups = [F.group, privacy]
        #expect(F.engine([denyAll], groups: groups, profile: homeProfile, mode: .silentAllow).evaluate(F.req()).action == .allow)
        #expect(F.engine([denyAll], groups: groups, profile: strictProfile, mode: .silentAllow).evaluate(F.req()).action == .deny)
        #expect(F.engine([denyAll], groups: groups, profile: nil, mode: .silentAllow).evaluate(F.req()).action == .deny)
    }

    @Test func expiredTemporaryRulesAreSkipped() {
        let past = F.rule(.deny, lifetime: .until(F.t0.addingTimeInterval(-1)))
        let future = F.rule(.deny, lifetime: .until(F.t0.addingTimeInterval(60)))
        let e1 = F.engine([past], mode: .silentAllow)
        #expect(e1.evaluate(F.req(), now: F.t0).action == .allow)
        let e2 = F.engine([future], mode: .silentAllow)
        #expect(e2.evaluate(F.req(), now: F.t0).action == .deny)
        #expect(e2.evaluate(F.req(), now: F.t0.addingTimeInterval(61)).action == .allow)   // expires while running
    }

    @Test func modeDefaultsApplyWhenNothingMatches() {
        let r = F.req()
        #expect(F.engine([], mode: .alert).evaluate(r).action == .ask)
        #expect(F.engine([], mode: .silentAllow).evaluate(r).action == .allow)
        #expect(F.engine([], mode: .silentDeny).evaluate(r).action == .deny)
        if case .modeDefault(let m) = F.engine([], mode: .silentDeny).evaluate(r).source { #expect(m == .silentDeny) } else { Issue.record("expected mode default") }
    }

    @Test func incomingDefaultComesFromTheProfile() {
        let incoming = F.req(direction: .incoming)
        var p = Profile(name: "Home", incomingDefault: .deny, enabledGroupIDs: [F.group.id])
        #expect(F.engine([], profile: p, mode: .silentAllow).evaluate(incoming).action == .deny)
        p.incomingDefault = .allow
        #expect(F.engine([], profile: p, mode: .silentDeny).evaluate(incoming).action == .allow)
    }

    @Test func systemDHCPRepliesAreAllowedOverIncomingDenyAndRules() {
        let configd = AppIdentity(name: "configd", path: "/usr/libexec/configd", signing: .apple)
        let p = Profile(name: "Home", incomingDefault: .deny, enabledGroupIDs: [F.group.id])
        let denyAll = F.rule(.deny, direction: .both)
        let e = F.engine([denyAll], profile: p, mode: .silentDeny)
        let offer = F.req(configd, host: nil, ip: "172.20.10.1", port: 67, transport: .udp, direction: .incoming)
        #expect(e.evaluate(offer).action == .allow)
        #expect(e.evaluate(offer).source == .systemEssential)
        #expect(e.evaluate(F.req(configd, host: nil, ip: "ff02::1:2", port: 547, transport: .udp)).action == .allow)
    }

    @Test func dhcpExemptionNeedsTheSignedSystemDaemon() {
        let p = Profile(name: "Home", incomingDefault: .deny, enabledGroupIDs: [F.group.id])
        let e = RuleEngine(groups: [F.group], profile: p, mode: .silentDeny, allowIncomingFromLocalNetwork: false)
        let impostor = AppIdentity(name: "configd", path: "/usr/libexec/configd", signing: .adHoc)
        #expect(e.evaluate(F.req(impostor, host: nil, ip: "172.20.10.1", port: 67, transport: .udp, direction: .incoming)).action == .deny)
        #expect(e.evaluate(F.req(F.node, host: nil, ip: "172.20.10.1", port: 67, transport: .udp, direction: .incoming)).action == .deny)
        let configd = AppIdentity(name: "configd", path: "/usr/libexec/configd", signing: .apple)
        #expect(e.evaluate(F.req(configd, host: nil, ip: "172.20.10.1", port: 53, transport: .udp)).action == .deny)
        #expect(e.evaluate(F.req(configd, host: nil, ip: "172.20.10.1", port: 67, transport: .tcp)).action == .deny)
    }

    @Test func directionConditionIsRespected() {
        let denyIncoming = Profile(name: "Home", incomingDefault: .deny, enabledGroupIDs: [F.group.id])
        let outOnly = F.rule(.allow, direction: .outgoing)
        #expect(F.engine([outOnly], profile: denyIncoming, mode: .silentDeny).evaluate(F.req(direction: .incoming)).action == .deny)
        let both = F.rule(.allow, direction: .both)
        #expect(F.engine([both], profile: denyIncoming, mode: .silentDeny).evaluate(F.req(direction: .incoming)).action == .allow)
    }

    @Test func incomingIsAllowedUnlessTheUserChoosesDeny() {
        let incoming = F.req(direction: .incoming)
        #expect(F.engine([], mode: .silentDeny).evaluate(incoming).action == .allow)
        #expect(Profile(name: "New").incomingDefault == .allow)
        #expect(F.engine([], profile: Profile(name: "New", enabledGroupIDs: [F.group.id]), mode: .silentDeny).evaluate(incoming).action == .allow)
    }

    @Test func quicMatchesUDPRules() {
        let udp = F.rule(.allow, transport: .udp)
        #expect(F.engine([udp], mode: .silentDeny).evaluate(F.req(transport: .quic)).action == .allow)
        #expect(F.engine([udp], mode: .silentDeny).evaluate(F.req(transport: .tcp)).action == .deny)
    }

    @Test func reasonStringNamesTheRule() {
        let r = F.rule(.allow, app: .app(F.slack.ref()), server: .domain("slack.com"))
        #expect(F.engine([r]).evaluate(F.req()).reason == "Allow Slack → any server in slack.com")
        let d = F.rule(.deny, server: .domain("tracker-network.example"))
        #expect(F.engine([d]).evaluate(F.req(host: "ads.tracker-network.example")).reason == "Deny all → any server in tracker-network.example")
    }

    @Test func filterOffAllowsEverything() {
        let e = RuleEngine(rules: [F.rule(.deny)], groups: [F.group], mode: .silentDeny, filterEnabled: false)
        let v = e.evaluate(F.req())
        #expect(v.action == .allow)
        #expect(v.source == .filterDisabled)
    }

    @Test func appIdentificationBySignatureAndPath() {
        let bySig = F.rule(.allow, app: .app(F.slack.ref(by: .signature)))
        #expect(F.engine([bySig], mode: .silentDeny).evaluate(F.req()).action == .allow)
        #expect(F.engine([bySig], mode: .silentDeny).evaluate(F.req(F.safari)).action == .deny)
        let nodeRule = F.rule(.allow, app: .app(F.node.ref()))
        #expect(F.engine([nodeRule], mode: .silentDeny).evaluate(F.req(F.node)).action == .allow)
        var moved = F.node; moved.path = "/usr/local/bin/node"; moved.id = moved.path
        #expect(F.engine([nodeRule], mode: .silentDeny).evaluate(F.req(moved)).action == .deny)
    }
}

@Suite("Blocklists in the engine") struct BlocklistEngineTests {
    typealias F = Fx

    @Test func blocklistDeniesAndNamesTheEntry() {
        let bl = F.blocklist(["*.tracker-network.example"], name: "Trackers & ads")
        let e = F.engine([], blocklists: [bl], mode: .silentAllow)
        let v = e.evaluate(F.req(F.safari, host: "ads.tracker-network.example", ip: "198.51.100.201"))
        #expect(v.action == .deny)
        #expect(v.matchedBlocklistID == bl.id)
        #expect(v.reason.contains("Trackers & ads") && v.reason.contains("*.tracker-network.example"))
        #expect(e.evaluate(F.req(F.safari, host: "www.apple.com", ip: "192.0.2.80")).action == .allow)
    }

    @Test func browsersOnlyListBlocksBrowsersAndIgnoresOtherApps() {
        let bl = F.blocklist(["*.ads.example"], scope: .browsersOnly)
        let e = F.engine([], blocklists: [bl], mode: .silentAllow)
        // Safari is a known browser: the list blocks it.
        #expect(e.evaluate(F.req(F.safari, host: "ads.ads.example")).action == .deny)
        // Slack and node are not: the same list leaves them alone (“ads in browsers” semantics).
        #expect(e.evaluate(F.req(F.slack, host: "ads.ads.example")).action == .allow)
        #expect(e.evaluate(F.req(F.node, host: "ads.ads.example")).action == .allow)
    }

    @Test func aBrowsersOnlyEntryDoesNotHideAnAllAppsEntryForAnotherApp() {
        // The narrower entry sits in a list that does not apply to Slack, so the broader one in the other list decides.
        let browsers = F.blocklist(["host.ads.example"], name: "Browsers", scope: .browsersOnly)
        let everyone = F.blocklist(["*.ads.example"], name: "Everyone", scope: .allApps)
        for order in [[browsers, everyone], [everyone, browsers]] {
            let e = F.engine([], blocklists: order, mode: .silentAllow)
            #expect(e.evaluate(F.req(F.slack, host: "host.ads.example")).matchedBlocklistID == everyone.id)
            #expect(e.evaluate(F.req(F.safari, host: "host.ads.example")).matchedBlocklistID == browsers.id)
        }
    }

    @Test func allAppsListStillBlocksEveryApp() {
        let bl = F.blocklist(["*.ads.example"], scope: .allApps)
        let e = F.engine([], blocklists: [bl], mode: .silentAllow)
        #expect(e.evaluate(F.req(F.safari, host: "ads.ads.example")).action == .deny)
        #expect(e.evaluate(F.req(F.slack, host: "ads.ads.example")).action == .deny)
        #expect(e.evaluate(F.req(F.node, host: "ads.ads.example")).action == .deny)
    }

    /// 198.18.x resolves to CN, 203.0.113.x to US, anything else is unknown.
    static let geoLookup: @Sendable (String) -> String? = { ip in
        ip.hasPrefix("198.18.") ? "CN" : (ip.hasPrefix("203.0.113.") ? "US" : nil)
    }

    @Test func geoCountriesRuleMatchesOnlyListedCountries() {
        var rule = F.rule(.deny)
        rule.condition.geo = .countries(["CN"])
        let e = F.engine([rule], mode: .silentAllow, countryLookup: Self.geoLookup)
        #expect(e.evaluate(F.req(host: nil, ip: "198.18.0.5")).action == .deny)
        #expect(e.evaluate(F.req(host: nil, ip: "203.0.113.24")).action == .allow)
        // Unknown location does not match a geo rule — it stays inert rather than guessing.
        #expect(e.evaluate(F.req(host: nil, ip: "10.1.1.1")).action == .allow)
    }

    @Test func geoExceptRuleMatchesEveryCountryExceptListed() {
        var rule = F.rule(.deny)
        rule.condition.geo = .except(["CN"])
        let e = F.engine([rule], mode: .silentAllow, countryLookup: Self.geoLookup)
        #expect(e.evaluate(F.req(host: nil, ip: "198.18.0.5")).action == .allow)
        #expect(e.evaluate(F.req(host: nil, ip: "203.0.113.24")).action == .deny)
        #expect(e.evaluate(F.req(host: nil, ip: "10.1.1.1")).action == .allow)
    }

    @Test func geoRuleStaysInertWithoutCountryLookup() {
        var rule = F.rule(.deny)
        rule.condition.geo = .countries(["CN"])
        // The filter extension ships no geo database: its engine has no lookup, so the
        // rule never matches instead of blocking or allowing on a guess.
        let e = F.engine([rule], mode: .silentAllow)
        #expect(e.evaluate(F.req(host: nil, ip: "198.18.0.5")).action == .allow)
    }

    @Test func wildcardCoversBareDomainButNotLookalikes() {
        let e = F.engine([], blocklists: [F.blocklist(["*.tracker.example"])], mode: .silentAllow)
        #expect(e.evaluate(F.req(host: "tracker.example")).action == .deny)
        #expect(e.evaluate(F.req(host: "a.b.tracker.example")).action == .deny)
        #expect(e.evaluate(F.req(host: "nottracker.example")).action == .allow)
    }

    @Test func userAllowOfEqualSpecificityBeatsBlocklist() {
        let bl = F.blocklist(["*.adserver.example"])
        let exception = F.rule(.allow, server: .domain("adserver.example"))
        let e = F.engine([exception], blocklists: [bl], mode: .silentAllow)
        let v = e.evaluate(F.req(host: "cdn.adserver.example"))
        #expect(v.action == .allow)
        #expect(v.matchedRuleID == exception.id)
    }

    @Test func narrowerUserAllowBeatsBlocklist() {
        let bl = F.blocklist(["*.adserver.example"])
        let exception = F.rule(.allow, server: .host("cdn.adserver.example"))
        let e = F.engine([exception], blocklists: [bl], mode: .silentAllow)
        #expect(e.evaluate(F.req(host: "cdn.adserver.example")).action == .allow)
        #expect(e.evaluate(F.req(host: "x.adserver.example")).action == .deny)
    }

    @Test func broaderUserAllowLosesToBlocklist() {
        let bl = F.blocklist(["*.tracker.example"])
        let broad = F.rule(.allow, app: .app(F.safari.ref()))
        let e = F.engine([broad], blocklists: [bl], mode: .silentAllow)
        let v = e.evaluate(F.req(F.safari, host: "ads.tracker.example"))
        #expect(v.action == .deny)
        #expect(v.matchedBlocklistID == bl.id)
    }

    @Test func blocklistIPAndCIDREntries() {
        let bl = F.blocklist(["198.51.100.0/24", "203.0.113.66"])
        let e = F.engine([], blocklists: [bl], mode: .silentAllow)
        #expect(e.evaluate(F.req(host: nil, ip: "198.51.100.7")).action == .deny)
        #expect(e.evaluate(F.req(host: nil, ip: "203.0.113.66")).action == .deny)
        #expect(e.evaluate(F.req(host: nil, ip: "203.0.113.67")).action == .allow)
    }

    @Test func disabledBlocklistAndProfileScopingAreHonoured() {
        let off = F.blocklist(["*.x.example"], enabled: false)
        #expect(F.engine([], blocklists: [off], mode: .silentAllow).evaluate(F.req(host: "a.x.example")).action == .allow)
        let on = F.blocklist(["*.x.example"])
        let withList = Profile(name: "Office", enabledGroupIDs: [F.group.id], enabledBlocklistIDs: [on.id])
        let without = Profile(name: "Home", enabledGroupIDs: [F.group.id], enabledBlocklistIDs: [])
        #expect(F.engine([], blocklists: [on], profile: withList, mode: .silentAllow).evaluate(F.req(host: "a.x.example")).action == .deny)
        #expect(F.engine([], blocklists: [on], profile: without, mode: .silentAllow).evaluate(F.req(host: "a.x.example")).action == .allow)
    }

    @Test func blocklistsOnlyApplyToOutgoing() {
        let e = F.engine([], blocklists: [F.blocklist(["*.x.example"])], mode: .silentAllow)
        #expect(e.evaluate(F.req(host: "a.x.example", direction: .incoming)).source == .incomingDefault)
    }
}
