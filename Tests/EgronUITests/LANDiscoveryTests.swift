import Foundation
import Testing
import EgronCore
@testable import EgronUI

/// The ARP table can legitimately be empty on macOS (neighbours are pruned hard),
/// which used to leave the LAN card blank. The default route is the fallback seed.
@Suite("LAN map seeding") struct LANDiscoveryTests {
    @Test("route -n get default yields the gateway device")
    func gatewayFromRoute() {
        let out = """
        route to: default
        destination: default
               mask: default
            gateway: 192.168.1.254
          interface: en14
        """
        let device = AppModel.parseDefaultGateway(out)
        #expect(device?.ip == "192.168.1.254")
        #expect(device?.interface == "en14")
        #expect(device?.source == .gateway)
        #expect(device?.hostname == "Default gateway")
    }

    @Test("no gateway line, no device")
    func noGateway() {
        #expect(AppModel.parseDefaultGateway("route: writing to routing socket: not in table") == nil)
        #expect(AppModel.parseDefaultGateway("    gateway: \n") == nil)
    }
}
