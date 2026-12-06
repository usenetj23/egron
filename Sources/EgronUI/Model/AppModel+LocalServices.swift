import Foundation
import EgronCore

extension AppModel {
    /// Reads which programs listen and who is connected to them.
    func refreshLocalServices() async {
        let (sockets, services, commands) = await Self.scanLocalServices()
        if sockets != localSockets { localSockets = sockets }
        apply(services: services, commands: commands, now: Date())
    }

    func apply(services: [LocalService], commands: [String], now: Date) {
        if services != localServices { localServices = services }
        for service in services {
            for client in service.clients { seenClients[service.id, default: [:]][client.label] = now }
        }
        let running = Set(mcpServers.filter { $0.isRunning(in: commands) }.map(\.id))
        if running != runningMCP { runningMCP = running }
    }

    @concurrent private static func scanLocalServices() async -> ([LocalSocket], [LocalService], [String]) {
        let sockets = LocalServiceScanner.sockets()
        return (sockets, LocalServiceScanner.scan(sockets: sockets), LocalServiceScanner.runningCommands())
    }

    /// The names already known for remote addresses, from recorded connections and past lookups. Asks nothing.
    func knownHostNames() -> [String: String] {
        var names = resolvedHosts.filter { !$0.value.isEmpty }
        for connection in connections { if let host = connection.endpoint.host { names[connection.endpoint.ip] = host } }
        return names
    }

    func reloadMCPServers() async {
        mcpServers = await Self.readMCPServers()
    }

    @concurrent private static func readMCPServers() async -> [MCPServer] { MCPConfig.load() }

    func askForModels(_ service: LocalService) async {
        modelAnswers[service.id] = await LocalModelProbe.ask(port: service.port)
    }

    /// Denies connections coming in to the program that owns a listener; nil `address` means from anyone.
    @discardableResult
    func blockIncoming(to service: LocalService, from address: String? = nil) -> Bool {
        guard let group = defaultGroup, let path = AppIdentityResolver.executablePath(pid: service.pid) else { return false }
        let app = AppIdentityResolver().identity(executablePath: path).ref()
        let server: ServerMatcher
        if let address {
            guard let network = CIDR(address), IPAddress(address)?.isLoopback == false else { return false }
            server = .cidr(network)
        } else {
            server = .any
        }
        let condition = RuleCondition(app: .app(app), server: server, port: .any, transport: .any, direction: .incoming)
        if !rules.contains(where: { $0.action == .deny && $0.isEnabled && $0.condition == condition }) {
            addRule(Rule(action: .deny, condition: condition, groupID: group.id))
        }
        return true
    }
}
