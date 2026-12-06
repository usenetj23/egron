import Foundation
import Testing
@testable import EgronCore
@testable import EgronUI

@MainActor @Suite("Rules from a capture") struct CaptureRuleTests {
    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory))
        m.groups = [RuleGroup(name: "My Rules")]
        return m
    }

    @Test func blocksTheNameSeenInTheCaptureOnce() throws {
        let m = try model()
        #expect(m.addCaptureRule(.deny, host: "Site.Example", address: "203.0.113.9"))
        #expect(m.addCaptureRule(.deny, host: "site.example", address: "203.0.113.9"))
        let rule = try #require(m.rules.first)
        #expect(m.rules.count == 1 && rule.condition.server == .host("site.example") && rule.condition.app == .any)
        #expect(rule.condition.port == .any)
    }

    @Test func anAddressWithoutANameIsBlockedAsAnAddress() throws {
        let m = try model()
        #expect(m.addCaptureRule(.deny, host: nil, address: "203.0.113.9", port: 80))
        #expect(m.rules.first?.condition.server == CIDR("203.0.113.9").map(ServerMatcher.cidr))
        #expect(m.rules.first?.condition.port == .single(80))
    }

    @Test func theLocalNetworkIsNeverOffered() throws {
        let m = try model()
        #expect(!m.canAddCaptureRule(host: nil, address: "192.168.1.1"))
        #expect(!m.addCaptureRule(.deny, host: nil, address: "192.168.1.1"))
        #expect(m.rules.isEmpty)
    }
}
