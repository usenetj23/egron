import Foundation
import Testing
import EgronCore
@testable import EgronUI

/// Test inputs only: these helpers build events the way a backend would. No product code ships this data.
@MainActor
enum T {
    static let slack = AppIdentity(name: "Slack", bundleID: "com.example.chat", path: "/Applications/Chat.app/Contents/MacOS/Chat", signing: .developer("Example Inc", team: "TEAM123"))
    static let browser = AppIdentity(name: "Browser", bundleID: "com.example.browser", path: "/Applications/Browser.app/Contents/MacOS/Browser", signing: .apple)

    static func flow(_ app: AppIdentity, host: String, ip: String, cc: String = "US", country: String = "United States", city: String = "Testville",
                     port: UInt16 = 443, action: RuleAction = .allow, count: Int = 1, sent: UInt64 = 0, recv: UInt64 = 0, ago: TimeInterval = 5) -> Connection {
        let geo = GeoLocation(city: city, country: country, countryCode: cc, latitude: 10, longitude: 20)
        let ep = Endpoint(host: host, ip: ip, port: port, transport: .tcp, geo: geo)
        let v = Verdict(action: action, source: .modeDefault(.alert), reason: "test")
        return Connection(app: app, endpoint: ep, state: action == .deny ? .blocked : .established, bytesSent: sent, bytesReceived: recv,
                          connectionCount: count, firstSeen: Date().addingTimeInterval(-ago), lastSeen: Date().addingTimeInterval(-ago), isLive: action == .allow, verdict: v)
    }

    static func model() -> AppModel {
        let m = AppModel.preview
        m.handle(.opened(flow(slack, host: "wss.chat.example", ip: "203.0.113.1", city: "Ashburn", count: 3, sent: 10, recv: 20)))
        m.handle(.opened(flow(slack, host: "files.chat.example", ip: "203.0.113.2", city: "Ashburn")))
        m.handle(.opened(flow(browser, host: "www.site.example", ip: "203.0.113.3", cc: "DE", country: "Germany", city: "Frankfurt")))
        m.handle(.opened(flow(browser, host: "ads.tracker.example", ip: "203.0.113.4", cc: "IE", country: "Ireland", city: "Dublin", action: .deny)))
        m.refreshConnections()
        return m
    }
}

struct NoLoginItem: LoginItemControlling {
    var status: LoginItemStatus { .disabled }
    func setEnabled(_ enabled: Bool) throws {}
    func openSystemSettings() {}
}

@MainActor
@Suite("AppModel") struct AppModelTests {
    @Test func previewIsEmptyAndHonest() {
        let m = AppModel.preview
        #expect(m.isLoaded && m.connections.isEmpty && m.rules.isEmpty && m.blocklists.isEmpty && m.pendingAlerts.isEmpty)
        #expect(m.groups.map(\.name) == ["My Rules"] && m.profiles.map(\.name) == ["Default"] && m.activeProfile?.isFallback == true)
        #expect(m.status == .unavailable(reason: "Filter extension not installed"))
        #expect(m.statusText.contains("not installed") && !m.status.isFiltering && !m.status.isLive)
        #expect(m.statusSubtitle == "Alert Mode, Profile “Default”")
        #expect(m.trafficReport(range: .h24).totals.bytesIn == 0 && m.applications().isEmpty && m.mapPins().isEmpty)
        #expect(m.evaluate(ConnectionRequest(app: T.slack, host: "x.example", ip: nil, port: 443)) == nil)
    }

    @Test func eventsBuildFlowsAndGroups() {
        let m = T.model()
        m.monitorRange = .h24
        let apps = m.connectionGroups(by: .apps)
        #expect(apps.count == 2)
        let chat = apps.first { $0.title == "Slack" }
        #expect(chat?.connections.count == 2 && chat?.verdict == .allowed && chat?.totalConnections == 4)
        #expect(apps.first { $0.title == "Browser" }?.verdict == .mixed)
        #expect(m.connectionGroups(by: .domains).contains { $0.title == "chat.example" })
        #expect(m.connectionGroups(by: .countries).compactMap(\.countryCode).sorted() == ["DE", "IE", "US"])
        #expect(m.applications().count == 2 && m.mapPins().count == 3 && m.countryStats().first?.countryCode == "US")
        let c = m.connections.first { $0.endpoint.host == "wss.chat.example" }!
        m.handle(.opened(T.flow(T.slack, host: "wss.chat.example", ip: "203.0.113.1", city: "Ashburn")))
        #expect(m.connection(id: c.id)?.connectionCount == 4)
        m.handle(.traffic(id: c.id, bytesSent: 5, bytesReceived: 7, at: Date()))
        #expect(m.connection(id: c.id)?.bytesReceived == 27)
        m.handle(.closed(id: c.id, at: Date()))
        #expect(m.connection(id: c.id)?.isLive == false && m.connection(id: c.id)?.state == .closed)
    }

    @Test func searchFiltersConnections() {
        let m = T.model()
        m.monitorRange = .h24
        m.searchText = "frankfurt"
        #expect(m.filteredConnections.compactMap(\.endpoint.host) == ["www.site.example"])
        m.searchText = "https"
        #expect(m.filteredConnections.count == 4)
        m.searchText = "zzzz"
        #expect(m.filteredConnections.isEmpty)
    }

    @Test func trafficSamplesFeedLedgerAndRates() {
        let m = T.model()
        m.handle(TrafficSampleEvent(app: T.slack, at: Date(), bytesIn: 4000, bytesOut: 100))
        m.secondTick(1)
        #expect(m.liveInRate > 0 && m.liveOutRate > 0 && m.appRates[T.slack.id] ?? 0 > 0)
        let report = m.trafficReport(range: .h24)
        #expect(report.totals.bytesIn == 4000 && report.topApps.first?.app.name == "Slack")
        #expect(m.mostActive().first?.app.name == "Slack")
        #expect(report.totals.denied == 1 && report.topDestinations.first { $0.host == "ads.tracker.example" }?.denied == true)
    }

    @Test func resolvingAnAlertCreatesTheRule() async {
        let m = AppModel.preview
        let alert = PendingAlert(app: T.slack, endpoint: Endpoint(host: "wss.chat.example", ip: "203.0.113.1", port: 443, transport: .tcp))
        await m.resolveAlert(alert, decision: AlertDecision.quick(.deny))
        #expect(m.rules.count == 1 && m.rules[0].action == .deny && m.rules[0].condition.server == .domain("chat.example"))
        await m.resolveAlert(alert, decision: AlertDecision(action: .allow, remember: .once))
        #expect(m.rules.count == 1)
    }

    @Test func ruleLifecycleAndPersistence() async throws {
        let m = AppModel.preview
        let group = m.defaultGroup!
        var rule = Rule(action: .allow, condition: RuleCondition(app: .any, server: .domain("example.org")), groupID: group.id)
        rule = m.addRule(rule)!
        m.toggleRule(rule.id)
        #expect(m.rule(id: rule.id)?.isEnabled == false)
        let copy = m.duplicateRule(rule.id)
        #expect(copy != nil && copy!.id != rule.id && copy!.matchCount == 0)
        m.setRuleAction(rule.id, .deny)
        #expect(m.rule(id: rule.id)?.action == .deny)
        #expect(m.addRule(Rule(action: .allow, condition: RuleCondition(server: .host("not valid")), groupID: group.id)) == nil)
        #expect(m.lastError != nil)
        #expect(m.deleteRule(rule.id))
        await m.flushPersistence()
        let snap = try await m.store.loadSnapshot()
        #expect(snap.rules.map(\.id) == [copy!.id] && snap.groups.count == 1 && snap.profiles.count == 1)
    }

    @Test func groupsProfilesAndModes() {
        let m = AppModel.preview
        let g = m.addGroup(name: "Dev", color: .purple)
        #expect(m.activeProfile!.enabledGroupIDs.contains(g.id))
        let p = m.addProfile(name: "Strict")
        m.updateProfile({ var x = p; x.mode = .silentDeny; return x }())
        m.switchProfile(p.id)
        #expect(m.mode == .silentDeny && m.engineConfiguration.profile?.name == "Strict")
        #expect(!m.deleteProfile(p.id))
        m.setGroup(g.id, enabled: false, in: p.id)
        #expect(m.profiles.first { $0.id == p.id }!.enabledGroupIDs.contains(g.id) == false)
        m.setMode(.silentAllow)
        #expect(m.engineConfiguration.mode == .silentAllow)
        m.setFilterEnabled(false)
        #expect(!m.filterEnabled && !m.engineConfiguration.filterEnabled)
        #expect(m.deleteGroup(g.id) && m.groups.count == 1)
    }

    @Test func networkChangeSwitchesProfiles() {
        let m = AppModel.preview
        var home = m.addProfile(name: "Home")
        home.wifiNetworks = ["Home-5G"]; home.autoSwitch = true; home.mode = .silentAllow
        m.updateProfile(home)
        m.networkChanged(NetworkContext(ssid: "Home-5G"))
        #expect(m.activeProfile?.name == "Home" && m.mode == .silentAllow)
        m.networkChanged(NetworkContext(ssid: "Elsewhere"))
        #expect(m.activeProfile?.isFallback == true)
        m.addCurrentNetwork(to: home.id)
        #expect(m.profiles.first { $0.id == home.id }!.wifiNetworks.contains("Elsewhere"))
    }

    @Test func importBlocklistParsesHostsAndPlainFormats() async throws {
        let m = AppModel.preview
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("egron-\(UUID().uuidString).txt")
        try "# hosts\n0.0.0.0 hosts.example\n127.0.0.1 localhost.example # c\nads.example\n*.evil.example\n198.51.100.0/24\n2001:db8::/32\n$(touch /tmp/pwned)\n".write(to: url, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: url) }
        let list = try await m.importBlocklist(url: url)
        #expect(list.entries.map(\.value) == ["hosts.example", "localhost.example", "ads.example", "*.evil.example", "198.51.100.0/24", "2001:db8::/32"])
        #expect(m.activeProfile!.enabledBlocklistIDs.contains(list.id))
        if case .blocked(let name, let entry) = m.checkBlocklists("a.evil.example") { #expect(name == list.name && entry == "*.evil.example") } else { Issue.record("expected block") }
        #expect(m.checkBlocklists("198.51.100.77") != .clear && m.checkBlocklists("2001:db8::5") != .clear && m.checkBlocklists("fine.example") == .clear)
        m.toggleBlocklist(list.id)
        #expect(m.checkBlocklists("ads.example") == .onDisabledList(listName: list.name))
        await m.flushPersistence()
        #expect(try await m.store.loadSnapshot().blocklists.first?.entries.count == 6)
        let empty = FileManager.default.temporaryDirectory.appendingPathComponent("egron-\(UUID().uuidString).txt")
        try "$$$\n".write(to: empty, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: empty) }
        await #expect(throws: (any Error).self) { try await m.importBlocklist(url: empty) }
        m.removeBlocklist(list.id)
        #expect(m.blocklists.isEmpty && !m.activeProfile!.enabledBlocklistIDs.contains(list.id))
    }

    @Test func exportImportRoundTrip() throws {
        let m = AppModel.preview
        let g = m.defaultGroup!
        m.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(T.slack.ref()), server: .domain("chat.example"), port: .single(443)), groupID: g.id))
        m.addRule(Rule(action: .deny, condition: RuleCondition(server: .cidr(CIDR("10.0.0.0/8")!)), groupID: g.id, ))
        m.addRule(Rule(action: .allow, condition: RuleCondition(), lifetime: .untilQuit, groupID: g.id))
        let data = try m.exportRulesJSON()
        let other = AppModel.preview
        let summary = try other.importRules(from: data, mode: .merge)
        #expect(summary.addedRules == 2 && other.rules.count == 2)   // session-only rule not exported
        #expect(try other.importRules(from: data, mode: .merge).skippedRules == 2)
        #expect(try other.importRules(from: data, mode: .replace).addedRules == 2)
        #expect(other.groups.count == 1)
        #expect(throws: (any Error).self) { try other.importRules(from: Data("{\"version\":1}".utf8)) }
        #expect(other.rules.count == 2)
    }

    @Test func replaceImportKeepsEveryProfilesRulesWorking() throws {
        let source = AppModel.preview
        _ = source.addGroup(name: "Work")
        source.addRule(Rule(action: .deny, condition: RuleCondition(server: .host("ads.example")), groupID: source.defaultGroup!.id))
        let data = try source.exportRulesJSON()

        let m = AppModel.preview
        let office = m.addProfile(name: "Office")
        let kept = m.defaultGroup!
        try m.importRules(from: data, mode: .replace)
        let imported = Set(m.groups.map(\.id))
        #expect(!imported.contains(kept.id))
        for profile in m.profiles { #expect(profile.enabledGroupIDs == imported, "\(profile.name)") }

        // A group kept by id keeps each profile's own choice.
        var officeNow = m.profiles.first { $0.id == office.id }!
        let work = m.groups.first { $0.name == "Work" }!
        officeNow.enabledGroupIDs.remove(work.id)
        m.updateProfile(officeNow)
        try m.importRules(from: data, mode: .replace)
        #expect(m.profiles.first { $0.id == office.id }!.enabledGroupIDs == imported.subtracting([work.id]))
        #expect(m.activeProfile!.enabledGroupIDs == imported)
    }

    @Test func untilQuitRulesForCommandLineToolsEndWhenTheProcessExits() async throws {
        let m = AppModel.preview
        m.exitWatcher = ProcessExitWatcher { [weak m] appID in Task { @MainActor in m?.appDidQuit(appID: appID) } }
        let tool = AppIdentity(name: "sleep", path: "/bin/sleep", signing: .apple)
        let alert = PendingAlert(app: tool, endpoint: Endpoint(host: "api.example", ip: "203.0.113.1", port: 443, transport: .tcp))
        await m.resolveAlert(alert, decision: AlertDecision(action: .allow, remember: .untilQuit))
        #expect(m.rules.count == 1)

        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sleep")
        process.arguments = ["0.2"]
        try process.run()
        var flow = T.flow(tool, host: "api.example", ip: "203.0.113.1")
        flow.pid = process.processIdentifier
        m.handle(.opened(flow))
        for _ in 0..<50 where !m.rules.isEmpty { try await Task.sleep(for: .milliseconds(50)) }
        #expect(m.rules.isEmpty)
    }

    @Test func denyUntilQuitRulesEndToo() async throws {
        let m = AppModel.preview
        m.exitWatcher = ProcessExitWatcher { [weak m] appID in Task { @MainActor in m?.appDidQuit(appID: appID) } }
        let tool = AppIdentity(name: "sleep", path: "/bin/sleep", signing: .apple)
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sleep")
        process.arguments = ["0.3"]
        try process.run()
        let alert = PendingAlert(app: tool, endpoint: Endpoint(host: "api.example", ip: "203.0.113.1", port: 443, transport: .tcp),
                                 pid: process.processIdentifier)
        await m.resolveAlert(alert, decision: AlertDecision(action: .deny, remember: .untilQuit))
        #expect(m.rules.count == 1 && m.rules[0].action == .deny)
        for _ in 0..<50 where !m.rules.isEmpty { try await Task.sleep(for: .milliseconds(50)) }
        #expect(m.rules.isEmpty)
    }

    @Test func untilQuitRulesGoWhenTheAppQuits() async {
        let m = AppModel.preview
        let alert = PendingAlert(app: T.slack, endpoint: Endpoint(host: "wss.chat.example", ip: "203.0.113.1", port: 443, transport: .tcp))
        await m.resolveAlert(alert, decision: AlertDecision(action: .allow, remember: .untilQuit))
        #expect(m.rules.count == 1)
        m.appDidQuit(appID: T.slack.bundleID!)
        #expect(m.rules.isEmpty)
    }

    @Test func setDecisionCreatesThenUpdatesOneRule() {
        let m = T.model()
        let c = m.connections.first { $0.endpoint.host == "files.chat.example" }!
        let r1 = m.setDecision(.deny, for: c)!
        #expect(m.rules.count == 1 && r1.action == .deny)
        let r2 = m.setDecision(.allow, for: c)!
        #expect(m.rules.count == 1 && r2.id == r1.id && r2.action == .allow)
        let info = m.matchedRule(for: c)
        #expect(info.ruleID == nil)   // the stored verdict predates the rule; it reflects what was decided then
    }

    @Test func clearHistoryKeepsRules() async {
        let m = T.model()
        m.addRule(Rule(action: .allow, condition: RuleCondition(), groupID: m.defaultGroup!.id))
        m.clearHistory()
        #expect(m.connections.isEmpty && m.rules.count == 1 && m.trafficReport(range: .h24).totals.connections == 0)
    }

    @Test func startWithoutBackendLoadsAndPersistsDefaults() async throws {
        let store = try Store(location: .memory)
        let m = AppModel(store: store)
        m.watchesNetwork = false; m.loginItem = NoLoginItem()
        #expect(!m.isLoaded)
        await m.start()
        #expect(m.isLoaded && m.groups.count == 2 && m.status == .unavailable(reason: "Filter extension not installed"))
        await m.flushPersistence()
        let again = AppModel(store: store)
        again.watchesNetwork = false; again.loginItem = NoLoginItem()
        await again.start()
        #expect(again.groups.map(\.id) == m.groups.map(\.id) && again.activeProfileID == m.activeProfileID)
        await m.stop(); await again.stop()
    }

    @Test func routesAndShortcuts() {
        #expect(Route.allCases.count == 11)
        let keys = Route.allCases.compactMap(\.shortcutKey)
        #expect(keys.count == 10 && Set(keys.map { String($0.character) }).count == 10)
        let m = AppModel.preview
        m.searchText = "x"
        m.navigate(to: .rules)
        #expect(m.route == .rules && m.searchText == "")
    }
}
