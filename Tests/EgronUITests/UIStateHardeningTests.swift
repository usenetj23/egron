import CoreGraphics
import Foundation
import Testing
import EgronCore
@testable import EgronUI

@MainActor
@Suite("UI state hardening") struct UIStateHardeningTests {
    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.watchesNetwork = false
        m.bootstrapDefaults()
        m.isLoaded = true
        return m
    }

    private func flow(ip: String, host: String? = nil) -> Connection {
        Connection(app: T.slack, endpoint: Endpoint(host: host, ip: ip, port: 443, transport: .tcp),
                   verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
    }

    // MARK: - Traffic graph nodes named by reverse DNS

    /// A reverse-DNS name is chosen by whoever runs the reverse zone: it labels the node but never becomes its
    /// identity, so Block, Monitor and the AI explanation act on the address the connection really used.
    @Test func reverseDNSNameIsOnlyALabel() throws {
        let m = try model()
        m.setMode(.silentAllow)
        let ip = "198.51.100.7"
        let c = flow(ip: ip)
        m.connections = [c]
        m.resolvedHosts[ip] = "cdn.apple.com"
        let node = try #require(TrafficGraphNode.make(from: [c], resolved: m.resolvedHosts).first)
        #expect(node.id == ip)
        #expect(node.label == "cdn.apple.com")
        #expect(m.connectionForGraphHost(node.id)?.id == c.id)

        m.blockGraphHost(node.id, ips: node.ips)
        #expect(!m.rules.contains { $0.condition.server == .domain("apple.com") })
        let cidr = try #require(CIDR(ip))
        #expect(m.rules.contains { $0.action == .deny && $0.condition.server == .cidr(cidr) })
        #expect(m.evaluate(ConnectionRequest(app: T.slack, host: nil, ip: ip, port: 443))?.action == .deny)
    }

    @Test func namedNodeBlocksItsHostName() throws {
        let m = try model()
        let c = flow(ip: "203.0.113.4", host: "tracker.example.com")
        m.connections = [c]
        let node = try #require(TrafficGraphNode.make(from: [c]).first)
        #expect(node.id == "tracker.example.com" && node.label == "tracker.example.com")
        m.blockGraphHost(node.id, ips: node.ips)
        #expect(m.evaluate(ConnectionRequest(app: T.slack, host: "tracker.example.com", ip: "203.0.113.4", port: 443))?.action == .deny)
    }

    /// The monitor titles an unnamed address with its reverse-DNS name, so searching that name finds it.
    @Test func monitorSearchMatchesTheResolvedName() throws {
        let m = try model()
        let ip = "198.51.100.8"
        let c = flow(ip: ip)
        m.resolvedHosts[ip] = "edge-7.cdn.example.net"
        m.searchText = "edge-7.cdn"
        #expect(m.matchesSearch(c))
        m.searchText = "unrelated.example"
        #expect(!m.matchesSearch(c))
    }

    // MARK: - Lockdown padlock

    @Test func lockdownCountsAsEnforcedOnlyWhileTheFilterRuns() throws {
        let m = try model()
        m.status = .active
        m.setLockdown(true)
        #expect(m.isLockdownEnforced)
        m.setFilterEnabled(false)
        #expect(!m.isLockdownEnforced)
        #expect(m.evaluate(ConnectionRequest(app: T.slack, host: "a.example", ip: "203.0.113.50", port: 443))?.action == .allow)
        m.setFilterEnabled(true)
        m.status = .monitoringOnly
        #expect(!m.isLockdownEnforced)
    }

    // MARK: - Settings lock

    private func lockedModel() throws -> AppModel {
        let m = try model()
        m.updateSettings(by: .user) { $0.settingsEditingProtected = true }
        #expect(!m.isSettingsLocked, "turning the lock on does not lock out the user who did it")
        m.lockSettings()
        #expect(m.isSettingsLocked)
        m.lastError = nil
        return m
    }

    @Test func lockedSettingsRefuseUserChanges() throws {
        let m = try lockedModel()
        m.updateSettings(by: .user) { $0.showAlerts = false }
        #expect(m.settings.showAlerts)
        #expect(m.lastError != nil)
        let mode = m.mode
        m.setMode(mode == .silentDeny ? .silentAllow : .silentDeny, by: .user)
        #expect(m.mode == mode)
        m.setFilterEnabled(false, by: .user)
        #expect(m.filterEnabled)
        m.pauseProtection(for: 600, by: .user)
        #expect(m.pause == nil)
        m.updateSettings(by: .user) { $0.settingsEditingProtected = false }
        #expect(m.settings.settingsEditingProtected)
    }

    @Test func lockedSettingsStillAllowRaisingProtection() throws {
        let m = try lockedModel()
        m.setLockdown(true, by: .user)
        #expect(m.lockdown)
        m.setLockdown(false, by: .user)
        #expect(m.lockdown, "lifting lockdown needs an unlock")
        m.setFilterEnabled(false)            // app-side change
        m.setFilterEnabled(true, by: .user)
        #expect(m.filterEnabled)
    }

    /// Internal bookkeeping (load, housekeeping, auto-lockdown) never goes through the lock.
    @Test func lockedSettingsLetTheAppItselfChangeState() throws {
        let m = try lockedModel()
        m.updateSettings { $0.alertsIgnoredHosts = ["noise.example"] }
        #expect(m.settings.alertsIgnoredHosts == ["noise.example"])
        m.setLockdown(true)
        m.setLockdown(false)
        #expect(!m.lockdown)
        m.setMode(.silentDeny)
        #expect(m.mode == .silentDeny)
        #expect(m.lastError == nil)
    }

    @Test func unlockingAllowsUserChangesUntilLockedAgain() throws {
        let m = try lockedModel()
        m.unlockSettings()
        m.updateSettings(by: .user) { $0.showAlerts = false }
        #expect(!m.settings.showAlerts)
        m.lockSettings()
        m.updateSettings(by: .user) { $0.showAlerts = true }
        #expect(!m.settings.showAlerts)
    }

    // MARK: - Graph hit testing

    /// Zoomed out, a big node's tap tolerance reaches over a small neighbour; a tap inside the small node
    /// must still select it.
    @Test func tapInsideASmallNodeNextToABigOneSelectsTheSmallOne() {
        let center = CGPoint(x: 400, y: 300)
        let big = GraphPlacement(item: GraphItem(id: "big", lane: .remote, weight: 1), position: CGPoint(x: 300, y: 300), radius: 22)
        // Collision spacing: radii plus a 14-point gap.
        let small = GraphPlacement(item: GraphItem(id: "small", lane: .remote, weight: 1), position: CGPoint(x: 344, y: 300), radius: 8)
        let viewport = GraphViewport(zoom: 0.4)
        let insideSmallNearEdge = viewport.screenPoint(for: CGPoint(x: 337, y: 300), center: center)
        #expect(TrafficGraphCanvas.hitTest(insideSmallNearEdge, placements: [big, small], viewport: viewport, center: center) == "small")
        let insideBig = viewport.screenPoint(for: CGPoint(x: 305, y: 300), center: center)
        #expect(TrafficGraphCanvas.hitTest(insideBig, placements: [big, small], viewport: viewport, center: center) == "big")
        let farAway = viewport.screenPoint(for: CGPoint(x: 600, y: 600), center: center)
        #expect(TrafficGraphCanvas.hitTest(farAway, placements: [big, small], viewport: viewport, center: center) == nil)
    }

    @Test func tapWithinToleranceOfANodeSelectsIt() {
        let center = CGPoint(x: 400, y: 300)
        let node = GraphPlacement(item: GraphItem(id: "n", lane: .remote, weight: 1), position: CGPoint(x: 400, y: 300), radius: 10)
        let viewport = GraphViewport(zoom: 2, pan: CGSize(width: 30, height: -10))
        let screenCenter = viewport.screenPoint(for: node.position, center: center)
        // Radius 10 at zoom 2 is 20 screen points; 26 points away is within the 8-point tolerance.
        #expect(TrafficGraphCanvas.hitTest(CGPoint(x: screenCenter.x + 26, y: screenCenter.y), placements: [node],
                                           viewport: viewport, center: center) == "n")
        #expect(TrafficGraphCanvas.hitTest(CGPoint(x: screenCenter.x + 30, y: screenCenter.y), placements: [node],
                                           viewport: viewport, center: center) == nil)
    }
}
