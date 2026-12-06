import Foundation
import Testing
@testable import EgronCore

@Suite("Self tests") struct SelfTestTests {
    @Test func theCanaryDetectorNoticesAChangedFile() {
        #expect(SelfTest.canary().passed)
    }

    @Test func theDecoyPortHearsAPacket() {
        #expect(SelfTest.honeyPort().passed)
    }

    @Test func dnsProtectionRefusesABlockedName() async {
        #expect(await SelfTest.dnsBlocking().passed)
    }

    @Test func lockdownDeniesAnUncoveredConnection() {
        #expect(SelfTest.lockdown().passed)
    }
}
