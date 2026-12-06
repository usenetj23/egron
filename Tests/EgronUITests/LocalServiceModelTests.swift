import Foundation
import Testing
@testable import EgronCore
@testable import EgronUI

@MainActor @Suite("Local services model") struct LocalServiceModelTests {
    @Test func remembersWhoConnected() throws {
        let m = AppModel(store: try Store(location: .memory))
        var service = LocalService(pid: 10, process: "python", port: 8000, addresses: ["127.0.0.1"])
        service.clients = [.init(address: "127.0.0.1", port: 50_001, process: "node", pid: 11, fromNetwork: false)]
        m.apply(services: [service], commands: [], now: Date(timeIntervalSince1970: 1))
        service.clients = []
        m.apply(services: [service], commands: [], now: Date(timeIntervalSince1970: 2))
        #expect(m.localServices.first?.clients.isEmpty == true)
        #expect(m.seenClients[service.id] == ["node": Date(timeIntervalSince1970: 1)])
    }
}
