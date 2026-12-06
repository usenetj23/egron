import Foundation
import EgronCore

extension AppModel {
    /// A capture file names no processes, so the application comes from what Egron itself recorded going to the same
    /// address and port. Keyed "address|port"; ambiguous destinations are left out.
    func recordedApps() -> [String: AppIdentity] {
        var apps: [String: AppIdentity] = [:]
        var ambiguous: Set<String> = []
        for connection in connections where !connection.endpoint.ip.isEmpty {
            let key = "\(connection.endpoint.ip)|\(connection.endpoint.port)"
            if let known = apps[key], known.id != connection.app.id { ambiguous.insert(key) }
            apps[key] = connection.app
        }
        for key in ambiguous { apps[key] = nil }
        return apps
    }

    private func captureServer(host: String?, address: String) -> ServerMatcher? {
        // The address decides whether this is something to rule on at all: never the local network.
        guard let byAddress = DetectionPolicy.blockTarget(address) else { return nil }
        return host.flatMap(DetectionPolicy.blockTarget) ?? byAddress
    }

    func canAddCaptureRule(host: String?, address: String) -> Bool { captureServer(host: host, address: address) != nil }

    /// A rule about one destination seen in a capture; true when such a rule is now in place.
    @discardableResult
    func addCaptureRule(_ action: RuleAction, host: String?, address: String, port: UInt16? = nil,
                        app: AppIdentity? = nil) -> Bool {
        guard let server = captureServer(host: host, address: address), let group = defaultGroup else { return false }
        let condition = RuleCondition(app: app.map { .app($0.ref()) } ?? .any, server: server,
                                      port: port.map(PortMatcher.single) ?? .any, transport: .any, direction: .outgoing)
        if !rules.contains(where: { $0.action == action && $0.isEnabled && $0.condition == condition }) {
            addRule(Rule(action: action, condition: condition, groupID: group.id))
        }
        return true
    }
}
