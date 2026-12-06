import Foundation
@preconcurrency import NetworkExtension
import Network
import EgronCore
import os

/// The content filter.
///
/// Every new socket flow is attributed to its process and evaluated with the same `RuleEngine` the app uses.
/// The flow is then allowed, dropped, or, in Alert mode with the app connected, paused until the user answers.
///
/// - Rules keep applying while the app is closed; the extension persists the last configuration.
/// - In Alert mode, a connection no rule decides is allowed when no app is connected to ask. Holding it would
///   break networking for the whole Mac.
/// - A held connection that is not answered within `FilterIPC.alertTimeout` is denied.
/// - A flow whose remote address is not known yet (an unconnected UDP socket) is decided when its first data
///   moves, never allowed unchecked.
/// - The only payload read is plain DNS on UDP port 53, to learn which name a connection to a bare address is for.
/// - A UDP flow macOS reports as inbound is judged as outgoing when it comes from a server the same process sent UDP
///   to recently (`RecentUDPPeers`): it is a reply, such as QUIC, not a new incoming connection.
final class FilterDataProvider: NEFilterDataProvider, @unchecked Sendable {
    private let log = Logger(subsystem: FilterIPC.extensionBundleID, category: "filter")
    private let resolver = AppIdentityResolver()
    private let interfaces = InterfaceResolver()
    private let lock = NSLock()
    private var engine = RuleEngine(FilterConfiguration())
    private var enabled = true

    private struct Held {
        var flow: NEFilterSocketFlow
        var connection: Connection
        var alert: PendingAlert
        /// Paused from a data callback rather than `handleNewFlow`, so it must be resumed with a data verdict.
        var pausedOnData: Bool
        /// The name the system resolver backs, when the connection's own name is not backed (`HostAttribution`).
        var evidence: String??
    }

    /// DNS queries seen on one lookup flow, so only answers to them are believed.
    private struct Lookups {
        /// `nil` when the system resolver made the lookups, else the id of the process that did.
        var scope: String?
        var queries: [UInt16: String] = [:]
    }

    private var held: [UUID: Held] = [:]
    private var tracked: [UUID: Connection] = [:]
    /// Last running byte totals reported per flow.
    private var counters: [UUID: (received: UInt64, sent: UInt64)] = [:]
    /// Flows waiting for their remote address before they can be evaluated.
    private var undecided: Set<UUID> = []
    private var lookups: [UUID: Lookups] = [:]
    private var names = HostNameCache()
    private static let active = OSAllocatedUnfairLock<FilterDataProvider?>(uncheckedState: nil)
    private var udpPeers = RecentUDPPeers()

    private static let maxQueriesPerFlow = 64
    private static let systemResolverPath = "/usr/sbin/mDNSResponder"

    private static let countryLookup: @Sendable (String) -> String? = { IPCServer.shared.countries.countryCode(ip: $0) }

    /// A lookup the DNS proxy answered for the system resolver, which later names connections to bare addresses.
    static func noteSystemLookup(reply: Data) {
        guard let answer = DNSMessage.answers(in: reply), let provider = active.withLockUnchecked({ $0 }) else { return }
        provider.lock.withLock { provider.names.record(name: answer.name, addresses: answer.addresses, at: Date(), scope: nil) }
    }

    // MARK: - Lifecycle

    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        Self.active.withLockUnchecked { $0 = self }
        log.info("rule engine: \(RuleEngine.implementation, privacy: .public)")
        if var saved = Self.loadConfiguration() {
            // A pause until restart ends with the boot it began in; a timed one ends on its own.
            if let pause = saved.pause, !pause.isCurrent(at: Date()) { saved.pause = nil }
            engine = RuleEngine(IPCServer.shared.blocklists.fill(saved), countryLookup: Self.countryLookup)
        }
        let server = IPCServer.shared
        // After the saved copy, so settings the app sent before the filter started win over it.
        server.control.attach(onConfiguration: { [weak self] config in self?.apply(config) },
                              onEnabled: { [weak self] on in self?.lock.withLock { self?.enabled = on } })
        server.onResolve = { [weak self] id, allow, origin in self?.resolve(id, allow: allow, origin: origin) }
        server.isEnabled = { [weak self] in self?.lock.withLock { self?.enabled ?? true } ?? true }
        server.waitingAlerts = { [weak self] in
            guard let self else { return [] }
            return self.lock.withLock { self.held.values.map(\.alert) }.sorted { $0.createdAt < $1.createdAt }
        }

        let settings = NEFilterSettings(rules: [], defaultAction: .filterData)
        nonisolated(unsafe) let done = completionHandler
        apply(settings) { [log] error in
            if let error { log.error("apply settings failed: \(error.localizedDescription, privacy: .public)") }
            done(error)
        }
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        Self.active.withLockUnchecked { $0 = nil }
        let pending = lock.withLock { () -> [Held] in
            let all = Array(held.values); held.removeAll(); return all
        }
        for item in pending {
            resumeFlow(item.flow, with: item.pausedOnData ? NEFilterDataVerdict.allow() : NEFilterNewFlowVerdict.allow())
        }
        completionHandler()
    }

    private func apply(_ configuration: FilterConfiguration) {
        let compiled = RuleEngine(configuration, reusing: lock.withLock { engine }, countryLookup: Self.countryLookup)
        lock.withLock { engine = compiled }
        Self.saveConfiguration(configuration)
        // A new rule may decide connections that are waiting for an answer.
        let waiting = lock.withLock { held }
        let now = Date()
        for (id, item) in waiting {
            let c = item.connection
            var verdict = compiled.evaluate(ConnectionRequest(app: c.app, endpoint: c.endpoint, direction: c.direction, interface: c.interface), now: now)
            if case .some(let evidence) = item.evidence {
                var endpoint = c.endpoint
                endpoint.host = evidence
                let other = compiled.evaluate(ConnectionRequest(app: c.app, endpoint: endpoint, direction: c.direction, interface: c.interface), now: now)
                if other.action.strictness > verdict.action.strictness { verdict = other }
            }
            if verdict.action != .ask { finish(id, verdict: verdict) }
        }
    }

    // MARK: - Flows

    private enum Decision {
        case allow(Connection)
        case deny(Connection)
        case ask(Connection, PendingAlert, evidence: String??)
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let socketFlow = flow as? NEFilterSocketFlow, isFiltering else { return .allow() }
        guard let remote = Self.remote(of: socketFlow) else {
            lock.withLock { _ = undecided.insert(flow.identifier) }
            return Self.reporting(.filterDataVerdict(withFilterInbound: true, peekInboundBytes: 1,
                                                     filterOutbound: true, peekOutboundBytes: 1))
        }
        switch decide(socketFlow, remote: remote) {
        case .allow(let connection):
            track(flow, connection)
            guard Self.isDNSLookup(socketFlow, connection) else { return Self.reporting(.allow()) }
            startInspectingLookups(of: flow, by: connection.app)
            return Self.reporting(.filterDataVerdict(withFilterInbound: true, peekInboundBytes: Int.max,
                                                     filterOutbound: true, peekOutboundBytes: Int.max))
        case .deny(let connection):
            reportBlocked(connection)
            return .drop()
        case .ask(let connection, let alert, let evidence):
            hold(socketFlow, connection, alert, pausedOnData: false, evidence: evidence)
            return .pause()
        }
    }

    override func handleOutboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        if let verdict = decideDeferred(flow) { return verdict }
        if let query = DNSMessage.query(in: readBytes) {
            lock.withLock {
                guard var entry = lookups[flow.identifier] else { return }
                if entry.queries.count >= Self.maxQueriesPerFlow { entry.queries.removeAll() }
                entry.queries[query.id] = query.name
                lookups[flow.identifier] = entry
            }
        }
        return NEFilterDataVerdict(passBytes: readBytes.count, peekBytes: Int.max)
    }

    override func handleInboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        if let verdict = decideDeferred(flow) { return verdict }
        if let answer = DNSMessage.answers(in: readBytes) {
            lock.withLock {
                // Only an answer to a query sent on this flow counts; anything else may be forged.
                guard var entry = lookups[flow.identifier], entry.queries[answer.id] == answer.name else { return }
                entry.queries[answer.id] = nil
                lookups[flow.identifier] = entry
                names.record(name: answer.name, addresses: answer.addresses, at: Date(), scope: entry.scope)
            }
        }
        return NEFilterDataVerdict(passBytes: readBytes.count, peekBytes: Int.max)
    }

    private var isFiltering: Bool {
        lock.withLock { enabled && engine.configuration.filterEnabled }
    }

    /// Evaluates a flow that was waiting for its remote address. Returns `nil` when the flow was not waiting, or
    /// when it is an allowed DNS lookup whose data should be inspected like any other.
    private func decideDeferred(_ flow: NEFilterFlow) -> NEFilterDataVerdict? {
        guard lock.withLock({ undecided.remove(flow.identifier) }) != nil else { return nil }
        guard let socketFlow = flow as? NEFilterSocketFlow, let remote = Self.remote(of: socketFlow) else {
            let configuration = lock.withLock { engine.configuration }
            log.error("flow has no remote address after sending data; applying the mode default")
            // Lockdown stops what no Allow rule passes; monitoring mode blocks nothing. Both outrank the mode.
            if configuration.lockdown { return .drop() }
            if configuration.monitorOnly { return .allow() }
            return configuration.mode == .silentAllow ? .allow() : .drop()
        }
        switch decide(socketFlow, remote: remote) {
        case .allow(let connection):
            track(flow, connection)
            guard Self.isDNSLookup(socketFlow, connection) else { return .allow() }
            startInspectingLookups(of: flow, by: connection.app)
            return nil
        case .deny(let connection):
            reportBlocked(connection)
            return .drop()
        case .ask(let connection, let alert, let evidence):
            hold(socketFlow, connection, alert, pausedOnData: true, evidence: evidence)
            return .pause()
        }
    }

    private func decide(_ flow: NEFilterSocketFlow, remote: (ip: String, port: UInt16)) -> Decision {
        let currentEngine = lock.withLock { engine }
        let now = Date()
        let app = identity(of: flow)
        let pid = Self.pid(of: flow)
        var direction: TrafficDirection = flow.direction == .inbound ? .incoming : .outgoing
        if direction == .incoming, flow.socketProtocol == IPPROTO_UDP, let pid,
           lock.withLock({ udpPeers.isReply(pid: pid, from: remote.ip, port: remote.port, at: now) }) {
            direction = .outgoing
        }
        let transport: TransportProtocol
        switch flow.socketProtocol {
        case IPPROTO_TCP: transport = .tcp
        case IPPROTO_UDP: transport = remote.port == 443 ? .quic : .udp
        case IPPROTO_ICMP, IPPROTO_ICMPV6: transport = .icmp
        default: transport = .udp
        }
        let claimed = flow.remoteHostname.flatMap { $0.isEmpty || IPAddress($0) != nil ? nil : $0 }
        let attribution = direction == .outgoing
            ? lock.withLock { HostAttribution.resolve(claimed: claimed, address: remote.ip, names: names, scope: app.id, at: now) }
            : HostAttribution(primary: claimed)
        let onLocalSubnet = direction == .incoming ? interfaces.isOnLocalSubnet(remote.ip) : nil
        // New outgoing flows are usually not bound to a local address yet; the route says where they will go.
        let interface = Self.localAddress(of: flow).flatMap { interfaces.interface(forLocalAddress: $0) }
            ?? interfaces.interface(routingTo: remote.ip)
            ?? NetworkInterface(name: "unknown", kind: .other)
        let localPort = Self.localPort(of: flow)
        func judge(_ host: String?) -> (Endpoint, Verdict) {
            let endpoint = Endpoint(host: host, ip: remote.ip, port: remote.port, transport: transport, onLocalSubnet: onLocalSubnet,
                                    localPort: localPort)
            return (endpoint, currentEngine.evaluate(ConnectionRequest(app: app, endpoint: endpoint, direction: direction, interface: interface), now: now))
        }
        // A name the system resolver does not back is judged next to what it does know; the stricter verdict wins.
        var (endpoint, verdict) = judge(attribution.primary)
        if case .some(let evidence) = attribution.alternative {
            let other = judge(evidence)
            if other.1.action.strictness > verdict.action.strictness { (endpoint, verdict) = other }
        }

        var connection = Connection(app: app, endpoint: endpoint, direction: direction, interface: interface,
                                    state: transport == .tcp ? .established : .datagram, firstSeen: now,
                                    establishedAt: transport == .tcp ? now : nil, isLive: true,
                                    pid: pid, verdict: verdict)
        switch verdict.action {
        case .allow:
            return .allow(connection)
        // A verdict is never `.pass`: such rules decide nothing. Should one slip through, it is not let out.
        case .deny, .pass:
            return .deny(connection)
        case .ask:
            guard IPCServer.shared.hasClient else {
                connection.verdict = Verdict(action: .allow, source: .modeDefault(currentEngine.configuration.mode),
                                             reason: "No rule matched. Allowed because Egron was not running to ask")
                return .allow(connection)
            }
            let alert = PendingAlert(createdAt: now, app: app, endpoint: endpoint, direction: direction,
                                     interface: interface, pid: connection.pid)
            return .ask(connection, alert, evidence: attribution.alternative)
        }
    }

    private func hold(_ flow: NEFilterSocketFlow, _ connection: Connection, _ alert: PendingAlert, pausedOnData: Bool, evidence: String??) {
        lock.withLock { held[alert.id] = Held(flow: flow, connection: connection, alert: alert, pausedOnData: pausedOnData, evidence: evidence) }
        IPCServer.shared.send(.alert(alert))
        DispatchQueue.global().asyncAfter(deadline: .now() + FilterIPC.alertTimeout) { [weak self] in
            self?.finish(alert.id, verdict: Verdict(action: .deny, source: .oneTimeDecision,
                                                    reason: "Denied because the alert was not answered in time"))
        }
    }

    private func track(_ flow: NEFilterFlow, _ connection: Connection) {
        lock.withLock {
            tracked[flow.identifier] = connection
            noteSent(connection, at: Date())
        }
        IPCServer.shared.send(.opened(connection))
    }

    private func reportBlocked(_ connection: Connection) {
        var blocked = connection
        blocked.state = .blocked; blocked.isLive = false; blocked.establishedAt = nil
        IPCServer.shared.send(.opened(blocked))
    }

    /// Remembers the server of an allowed outgoing UDP flow so its replies are recognized. Call with `lock` held.
    private func noteSent(_ connection: Connection, at now: Date) {
        guard connection.direction == .outgoing, connection.endpoint.transport == .udp || connection.endpoint.transport == .quic,
              let pid = connection.pid else { return }
        udpPeers.recordSent(pid: pid, ip: connection.endpoint.ip, port: connection.endpoint.port, at: now)
    }

    private func startInspectingLookups(of flow: NEFilterFlow, by app: AppIdentity) {
        let scope = Self.isSystemResolver(app) ? nil : app.id
        lock.withLock { lookups[flow.identifier] = Lookups(scope: scope) }
    }

    private static func isDNSLookup(_ flow: NEFilterSocketFlow, _ connection: Connection) -> Bool {
        flow.socketProtocol == IPPROTO_UDP && connection.endpoint.port == 53 && connection.direction == .outgoing
    }

    /// Answers obtained by the system resolver are trusted for every process.
    private static func isSystemResolver(_ app: AppIdentity) -> Bool {
        app.path == systemResolverPath && app.signing.kind == .appleSystem
    }

    private static func reporting(_ verdict: NEFilterNewFlowVerdict) -> NEFilterNewFlowVerdict {
        verdict.shouldReport = true
        verdict.statisticsReportFrequency = .medium
        return verdict
    }

    private func resolve(_ alertID: UUID, allow: Bool, origin: AlertDecision.Origin) {
        let mode = lock.withLock { engine.configuration.mode }
        let verdict: Verdict
        switch origin {
        case .user:
            verdict = Verdict(action: allow ? .allow : .deny, source: .oneTimeDecision, reason: allow ? "Allowed by you" : "Denied by you")
        case .alertsOff:
            verdict = Verdict(action: allow ? .allow : .deny, source: .modeDefault(mode),
                              reason: "No rule matched. \(allow ? "Allowed" : "Denied") because alerts are switched off")
        case .queueFull:
            verdict = Verdict(action: allow ? .allow : .deny, source: .modeDefault(mode),
                              reason: "No rule matched. \(allow ? "Allowed" : "Denied") because too many alerts were waiting")
        }
        finish(alertID, verdict: verdict)
    }

    /// Releases a held flow. Safe to call more than once.
    private func finish(_ alertID: UUID, verdict: Verdict) {
        guard var item = lock.withLock({ held.removeValue(forKey: alertID) }) else { return }
        IPCServer.shared.send(.alertClosed(id: alertID))
        item.connection.verdict = verdict
        if verdict.action == .deny {
            reportBlocked(item.connection)
            resumeFlow(item.flow, with: item.pausedOnData ? NEFilterDataVerdict.drop() : NEFilterNewFlowVerdict.drop())
        } else {
            track(item.flow, item.connection)
            resumeFlow(item.flow, with: item.pausedOnData ? NEFilterDataVerdict.allow() : Self.reporting(.allow()))
        }
    }

    // MARK: - Reports

    override func handle(_ report: NEFilterReport) {
        guard let flow = report.flow else { return }
        let id = flow.identifier
        let now = Date()
        switch report.event {
        case .statistics, .flowClosed:
            let closing = report.event == .flowClosed
            if closing { lock.withLock { undecided.remove(id); lookups[id] = nil } }
            guard let connection = lock.withLock({ () -> Connection? in
                let connection = closing ? tracked.removeValue(forKey: id) : tracked[id]
                // Still in use: replies may keep arriving for a while after the last report.
                if let connection { noteSent(connection, at: now) }
                return connection
            }) else { return }
            let totalIn = UInt64(max(0, report.bytesInboundCount)), totalOut = UInt64(max(0, report.bytesOutboundCount))
            let last = lock.withLock { () -> (received: UInt64, sent: UInt64) in
                let previous = counters[id] ?? (0, 0)
                if closing { counters[id] = nil } else { counters[id] = (totalIn, totalOut) }
                return previous
            }
            let received = totalIn >= last.received ? totalIn - last.received : totalIn
            let sent = totalOut >= last.sent ? totalOut - last.sent : totalOut
            if received > 0 || sent > 0 {
                IPCServer.shared.send(.traffic(id: connection.id, bytesSent: sent, bytesReceived: received, at: now))
                IPCServer.shared.send(.sample(app: connection.app, bytesIn: received, bytesOut: sent, at: now))
            }
            if closing { IPCServer.shared.send(.closed(id: connection.id, at: now)) }
        default:
            break
        }
    }

    // MARK: - Flow metadata

    private static func remote(of flow: NEFilterSocketFlow) -> (ip: String, port: UInt16)? {
        guard case .hostPort(let host, let port)? = flow.remoteFlowEndpoint else { return nil }
        let text: String
        switch host {
        case .ipv4(let a): text = "\(a)"
        case .ipv6(let a): text = "\(a)"
        case .name(let n, _): text = n
        @unknown default: return nil
        }
        // Drop a zone id ("fe80::1%en0").
        let bare = text.split(separator: "%").first.map(String.init) ?? text
        guard let address = IPAddress(bare) else { return nil }
        return (address.description, port.rawValue)
    }

    private static func localPort(of flow: NEFilterSocketFlow) -> UInt16? {
        guard case .hostPort(_, let port)? = flow.localFlowEndpoint, port.rawValue != 0 else { return nil }
        return port.rawValue
    }

    private static func localAddress(of flow: NEFilterSocketFlow) -> String? {
        guard case .hostPort(let host, _)? = flow.localFlowEndpoint else { return nil }
        let text: String
        switch host {
        case .ipv4(let a): text = "\(a)"
        case .ipv6(let a): text = "\(a)"
        default: return nil
        }
        return text.split(separator: "%").first.map(String.init)
    }

    private static func auditToken(of flow: NEFilterFlow) -> audit_token_t? {
        guard let token = flow.sourceProcessAuditToken ?? flow.sourceAppAuditToken, token.count == MemoryLayout<audit_token_t>.size else { return nil }
        return token.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
    }

    private static func pid(of flow: NEFilterFlow) -> Int32? {
        guard let token = auditToken(of: flow) else { return nil }
        let pid = audit_token_to_pid(token)
        return pid > 0 ? pid : nil
    }

    /// Identified by the running code the flow's audit token names, not by whatever file is at its path now.
    private func identity(of flow: NEFilterFlow) -> AppIdentity {
        if let token = Self.auditToken(of: flow), audit_token_to_pid(token) > 0 {
            return resolver.identity(auditToken: token, fallbackName: "pid \(audit_token_to_pid(token))")
        }
        return AppIdentity(name: "Unknown process", path: "", signing: CodeSigning(kind: .unsigned), id: "process:unknown")
    }

    // MARK: - Persisted configuration

    /// The extension's own folder in /Library/Application Support (readable by root only).
    static var storageDirectory: URL? {
        guard let dir = try? FileManager.default.url(for: .applicationSupportDirectory, in: .localDomainMask, appropriateFor: nil, create: true)
            .appendingPathComponent(FilterIPC.extensionBundleID, isDirectory: true) else { return nil }
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        return dir
    }

    private static var configurationURL: URL? { storageDirectory?.appendingPathComponent("configuration.json") }

    private static func loadConfiguration() -> FilterConfiguration? {
        guard let url = configurationURL, let data = try? Data(contentsOf: url) else { return nil }
        return FilterIPC.decode(FilterConfiguration.self, from: data)
    }

    /// Saved without blocklist entries; `BlocklistContentStore` keeps those, one file per list, written only when a
    /// list changes.
    private static func saveConfiguration(_ configuration: FilterConfiguration) {
        var slim = configuration
        for i in slim.blocklists.indices { slim.blocklists[i].entries = []; slim.blocklists[i].feedAuth = nil }
        guard let url = configurationURL, let data = FilterIPC.encode(slim) else { return }
        try? data.write(to: url, options: [.atomic])
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }
}
