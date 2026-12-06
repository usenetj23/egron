import Foundation
import Testing
@testable import EgronCore

@Suite("Service catalog") struct ServiceCatalogTests {
    @Test func everyNameIsAValidDomainAndBelongsToOneService() {
        var owner: [String: String] = [:]
        for service in ServiceCatalog.all {
            #expect(!service.domains.isEmpty || !service.hosts.isEmpty, "\(service.name)")
            for name in service.domains + service.hosts {
                #expect(DomainName.isValid(name) && name.contains(".") && name == DomainName.normalize(name), "\(name)")
                #expect(owner[name] == nil, "\(name) is in \(owner[name] ?? "") and \(service.name)")
                owner[name] = service.name
            }
        }
        #expect(Set(ServiceCatalog.all.map(\.id)).count == ServiceCatalog.all.count)
    }

    @Test func rulesDenyOutgoingAndKeepTheirIdentifiers() throws {
        let service = try #require(ServiceCatalog.service("anydesk"))
        let app = AppRef(name: "AnyDesk", bundleID: "com.philandro.anydesk", teamID: "T", path: "/Applications/AnyDesk.app")
        let first = ServiceCatalog.rules(for: service, apps: [app], createdAt: Date())
        let again = ServiceCatalog.rules(for: service, apps: [app], createdAt: Date().addingTimeInterval(60))
        #expect(first.map(\.id) == again.map(\.id))
        #expect(Set(first.map(\.id)).count == first.count && first.count == service.domains.count + service.hosts.count + 1)
        #expect(first.allSatisfy { $0.action == .deny && $0.condition.direction == .outgoing && $0.groupID == ServiceCatalog.groupID })
        #expect(Set(first.map(\.id)).isSubset(of: ServiceCatalog.ruleIDs(for: service)), "removal finds the app rules too")
    }

    @Test func aServiceBlockBeatsAnAllowEverythingRuleForOneApp() throws {
        let service = try #require(ServiceCatalog.service("facebook"))
        let browser = AppIdentity(name: "Zen", bundleID: "app.zen-browser.zen", path: "/Applications/Zen.app",
                                  signing: CodeSigning(kind: .developerID, teamID: "T"))
        let userGroup = RuleGroup(name: "Mine")
        let allowAll = Rule(action: .allow, condition: RuleCondition(app: .app(browser.ref()), server: .any), groupID: userGroup.id)
        let configuration = RuleEngine.Configuration(
            rules: [allowAll] + ServiceCatalog.rules(for: service, apps: [], createdAt: Date()),
            groups: [userGroup, ServiceCatalog.group(sortOrder: 1)])
        let request = ConnectionRequest(app: browser, host: "www.facebook.com", ip: "192.0.2.1", port: 443)
        let verdict = RuleEngine(configuration).evaluate(request)
        #expect(verdict.action == .deny)
    }
}
