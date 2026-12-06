import Foundation
import EgronCore

extension AppModel {
    /// Asks the SANS Internet Storm Center about a port, once a session, and only when the setting is on.
    /// Nothing but the port number is sent.
    public func lookUpPort(_ port: UInt16) {
        guard settings.lookUpPorts, portIntel[port] == nil, !portIntelBusy.contains(port) else { return }
        portIntelBusy.insert(port)
        portIntelFailed.remove(port)
        Task { @MainActor [weak self] in
            defer { self?.portIntelBusy.remove(port) }
            do { self?.portIntel[port] = try await SANSPorts.lookup(port) } catch { self?.portIntelFailed.insert(port) }
        }
    }
}
