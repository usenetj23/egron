import Foundation
@preconcurrency import NetworkExtension
import Network
import EgronCore
import os

/// Answers the system's DNS lookups for DNS protection: `DNSProxyEngine` blocks, overrides or forwards each one.
/// It runs in the filter's extension process and gets its settings from the app over XPC.
final class DNSProxyProvider: NEDNSProxyProvider, NEAppProxyUDPFlowHandling {
    private static let log = Logger(subsystem: FilterIPC.extensionBundleID, category: "dns")
    private static let systemResolverID = "com.apple.mDNSResponder"

    override func startProxy(options: [String: Any]?, completionHandler: @escaping (Error?) -> Void) {
        completionHandler(nil)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    func handleNewUDPFlow(_ flow: NEAppProxyUDPFlow, initialRemoteFlowEndpoint remoteEndpoint: Network.NWEndpoint) -> Bool {
        flow.open(withLocalFlowEndpoint: nil) { error in
            if let error { Self.log.error("UDP lookup flow not opened: \(error.localizedDescription, privacy: .public)"); return }
            Self.read(flow)
        }
        return true
    }

    /// TCP lookups; UDP arrives in `handleNewUDPFlow`.
    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        guard let flow = flow as? NEAppProxyTCPFlow, let server = Self.server(flow.remoteFlowEndpoint) else { return false }
        flow.open(withLocalFlowEndpoint: nil) { error in
            if let error { Self.log.error("TCP lookup flow not opened: \(error.localizedDescription, privacy: .public)"); return }
            Self.read(flow, server: server, pending: Data())
        }
        return true
    }

    private static func server(_ endpoint: Network.NWEndpoint) -> (host: String, port: UInt16)? {
        guard case .hostPort(let host, let port) = endpoint else { return nil }
        return ("\(host)", port.rawValue)
    }

    private static func answer(_ query: Data, from flow: NEAppProxyFlow, server: (host: String, port: UInt16)) async -> Data? {
        let reply = await IPCServer.shared.dns.resolve(query, originalHost: server.host, originalPort: server.port)
        if let reply, flow.metaData.sourceAppSigningIdentifier == systemResolverID { FilterDataProvider.noteSystemLookup(reply: reply) }
        return reply
    }

    private static func read(_ flow: NEAppProxyUDPFlow) {
        flow.readDatagrams { datagrams, error in
            guard let datagrams, error == nil, !datagrams.isEmpty else {
                flow.closeReadWithError(error)
                flow.closeWriteWithError(error)
                return
            }
            for (query, endpoint) in datagrams {
                guard let server = server(endpoint) else { continue }
                Task {
                    guard let reply = await answer(query, from: flow, server: server) else { return }
                    flow.writeDatagrams([(reply, endpoint)]) { error in
                        if let error { log.error("lookup reply not written: \(error.localizedDescription, privacy: .public)") }
                    }
                }
            }
            read(flow)
        }
    }

    /// Reads length-prefixed messages, answering each in turn.
    private static func read(_ flow: NEAppProxyTCPFlow, server: (host: String, port: UInt16), pending: Data) {
        flow.readData { data, error in
            guard let data, error == nil, !data.isEmpty else {
                flow.closeReadWithError(error)
                flow.closeWriteWithError(error)
                return
            }
            var buffer = pending + data
            var queries: [Data] = []
            while let length = DNSStreamFraming.length(ofPrefix: buffer), buffer.count >= length + 2 {
                queries.append(Data(buffer.dropFirst(2).prefix(length)))
                buffer = Data(buffer.dropFirst(length + 2))
            }
            let rest = buffer
            Task { [queries] in
                for query in queries {
                    guard let reply = await answer(query, from: flow, server: server) else { continue }
                    flow.write(DNSStreamFraming.frame(reply)) { error in
                        if let error { log.error("lookup reply not written: \(error.localizedDescription, privacy: .public)") }
                    }
                }
                read(flow, server: server, pending: rest)
            }
        }
    }
}
