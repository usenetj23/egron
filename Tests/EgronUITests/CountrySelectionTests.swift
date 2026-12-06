import Foundation
import Testing
@testable import EgronCore
@testable import EgronUI

@MainActor
@Suite("Rule country selection") struct CountrySelectionTests {
    private func draft(_ geo: GeoMatcher) -> RuleDraft {
        RuleDraft(rule: Rule(action: .deny, condition: RuleCondition(geo: geo), groupID: UUID()))
    }

    @Test func pickedCountriesBecomeTheCondition() throws {
        var d = draft(.any)
        d.geoKind = .countries
        d.toggleCountry("DE"); d.toggleCountry("PL"); d.toggleCountry("US"); d.toggleCountry("US")
        guard case .success(let rule) = d.build() else { Issue.record("did not build"); return }
        #expect(rule.condition.geo == .countries(["DE", "PL"]))
    }

    @Test func savedCodesAreShownAsSelectedAndAnEmptySelectionIsRefused() {
        var d = draft(.except(["cn", "PL"]))
        #expect(d.geoKind == .except && d.geoCodes == ["CN", "PL"])
        d.toggleCountry("CN"); d.toggleCountry("PL")
        guard case .failure = d.build() else { Issue.record("an empty selection must not build"); return }
    }
}
