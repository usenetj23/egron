import Foundation

/// Read-only view of network activity via `/usr/bin/nettop`, needing no special entitlements.
/// It cannot block anything (status is always `.monitoringOnly`) and sees addresses rather than host names unless reverse DNS is enabled.
public actor SystemObserverBackend: FilterBackend {
    public nonisolated let id = "system-observer"
    public nonisolated let statusStream: AsyncStream<FilterStatus>
    public nonisolated let connectionEvents: AsyncStream<ConnectionEvent>
    public nonisolated let trafficSamples: AsyncStream<TrafficSampleEvent>
    public nonisolated let pendingAlerts: AsyncStream<PendingAlert>

    private let status: AsyncStream<FilterStatus>.Continuation
    private let events: AsyncStream<ConnectionEvent>.Continuation
    private let traffic: AsyncStream<TrafficSampleEvent>.Continuation
    private let alerts: AsyncStream<PendingAlert>.Continuation
    private let resolver: AppIdentityResolver

    private var process: Process?
    private var reader: Task<Void, Never>?
    private var running = false
    private var restartDelay: Duration = .seconds(1)
    private var reverseDNS = false

    private struct SocketState {
        var connectionID: String?
        var appID: String
        var lastIn: UInt64 = 0
        var lastOut: UInt64 = 0
        var waited = 0
        /// Already open when observation began: it sets the byte baseline and is never asked about,
        /// even when reverse DNS holds it past the first sample.
        var preexisting = false
    }
    /// Keyed by "pid|socket key".
    private var sockets: [String: SocketState] = [:]
    private var liveConnectionRefs: [String: Int] = [:]
    private var knownPIDs: [Int32: String] = [:]
    private var hostNames: [String: String?] = [:]
    private var lookupsInFlight: Set<String> = []
    private var firstSample = true
    /// Rule engine rebuilt from the configuration the model applies. It decides which observed connections no
    /// rule settles, so Alert Mode can prompt for them. No geo lookup is wired: like the filter extension,
    /// this observer has no geo database, so geo conditions never match here.
    private var engine: RuleEngine?
    private let interfaces = InterfaceResolver()

    public init(resolver: AppIdentityResolver = AppIdentityResolver()) {
        self.resolver = resolver
        (statusStream, status) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(8))
        (connectionEvents, events) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(20_000))
        (trafficSamples, traffic) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(20_000))
        (pendingAlerts, alerts) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(64))
    }

    /// Resolves host names of new remote addresses with PTR queries (off by default).
    public func setReverseDNS(_ enabled: Bool) { reverseDNS = enabled }

    public func start() async {
        guard !running else { return }
        running = true
        launch()
    }

    public func stop() async {
        running = false
        reader?.cancel(); reader = nil
        if let process, process.isRunning { process.terminate() }
        process = nil
        let now = Date()
        for id in liveConnectionRefs.keys { events.yield(.closed(id: id, at: now)) }
        sockets.removeAll(); liveConnectionRefs.removeAll(); knownPIDs.removeAll(); firstSample = true
    }

    /// Observation cannot enforce rules, but the configuration still drives alerts: the engine built from it
    /// decides which observed connections no rule settles, and Alert Mode prompts for those.
    public func apply(configuration: FilterConfiguration) async {
        engine = RuleEngine(configuration, reusing: engine)
    }
    public func setEnabled(_ enabled: Bool) async { if running { status.yield(.monitoringOnly) } }
    /// Nothing is held in observation mode, so an answer only matters for the rule the model creates.
    public func resolve(alert: PendingAlert, decision: AlertDecision) async {}

    // MARK: - nettop process

    static func nettopProcess() -> Process {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/nettop")
        p.arguments = NettopParser.arguments
        p.standardError = FileHandle.nullDevice
        // nettop polls its input for key presses: at end of file (/dev/null) it spins on more than a core.
        // A pipe that nothing is written to stays quiet for as long as the process object is kept.
        p.standardInput = Pipe()
        return p
    }

    private func launch() {
        let p = Self.nettopProcess()
        let pipe = Pipe()
        p.standardOutput = pipe
        do { try p.run() } catch {
            status.yield(.unavailable(reason: "Cannot run nettop: \(error.localizedDescription)"))
            scheduleRestart()
            return
        }
        process = p
        status.yield(.monitoringOnly)
        let handle = pipe.fileHandleForReading
        reader = Task { [weak self] in
            var sample: [NettopParser.Line] = []
            do {
                for try await line in handle.bytes.lines {
                    guard let parsed = NettopParser.parse(line: line) else { continue }
                    if parsed == .header {
                        if !sample.isEmpty { await self?.ingest(NettopParser.group(sample)) }
                        sample.removeAll(keepingCapacity: true)
                    } else {
                        sample.append(parsed)
                    }
                }
            } catch {}
            await self?.processEnded()
        }
    }

    private func processEnded() {
        guard running else { return }
        process = nil
        status.yield(.unavailable(reason: "The system network monitor stopped; restarting"))
        scheduleRestart()
    }

    private func scheduleRestart() {
        let delay = restartDelay
        restartDelay = min(restartDelay * 2, .seconds(30))
        Task { [weak self] in
            try? await Task.sleep(for: delay)
            await self?.relaunchIfRunning()
        }
    }

    private func relaunchIfRunning() {
        guard running, process == nil else { return }
        firstSample = true
        launch()
    }

    // MARK: - Samples

    func ingest(_ processes: [ProcessSample]) {
        let now = Date()
        restartDelay = .seconds(1)
        var seenSockets: Set<String> = []
        var seenPIDs: [Int32: String] = [:]
        var perApp: [String: (app: AppIdentity, bytesIn: UInt64, bytesOut: UInt64)] = [:]

        for proc in processes {
            let app = resolver.identity(pid: proc.pid, fallbackName: proc.name)
            seenPIDs[proc.pid] = app.id
            let listening = Set(proc.sockets.filter(\.isListening).compactMap(\.localPort))

            for socket in Self.merged(proc.sockets) {
                let key = "\(proc.pid)|\(socket.key)"
                seenSockets.insert(key)
                var state = sockets[key] ?? SocketState(appID: app.id)
                let isNew = sockets[key] == nil
                // Sockets that already existed when observation began only set the baseline.
                if isNew && firstSample {
                    state.preexisting = true
                    state.lastIn = socket.bytesIn; state.lastOut = socket.bytesOut
                }

                let remote = reportableRemote(socket)
                if state.connectionID == nil, let remote {
                    // Hold the flow briefly while its host name resolves, so its identity does not change later.
                    if reverseDNS, hostNames[remote.ip] == nil, state.waited < 3 {
                        requestHostName(remote.ip)
                        state.waited += 1
                        sockets[key] = state
                        continue
                    }
                    let host = hostNames[remote.ip] ?? nil
                    let transport: TransportProtocol = socket.isTCP ? .tcp : (remote.port == 443 ? .quic : .udp)
                    let endpoint = Endpoint(host: host, ip: remote.ip, port: remote.port, transport: transport)
                    let direction: TrafficDirection = socket.isTCP && socket.localPort.map(listening.contains) == true ? .incoming : .outgoing
                    let connection = Connection(
                        app: app, endpoint: endpoint, direction: direction, interface: interfaces.interface(named: socket.interface),
                        state: socket.isTCP ? .established : .datagram, firstSeen: now, establishedAt: socket.isTCP ? now : nil,
                        isLive: true, pid: proc.pid,
                        verdict: Verdict(action: .allow, source: .filterDisabled, reason: "Monitoring only: this connection was not filtered"))
                    state.connectionID = connection.id
                    liveConnectionRefs[connection.id, default: 0] += 1
                    events.yield(.opened(connection))
                    // Alert Mode: a connection no rule settled is asked about. The observer cannot hold it,
                    // because nettop sees it after the fact, so this prompts for a rule that decides the next
                    // one. Sockets of the first nettop sample only set the baseline: those connections were
                    // already open when observation began, so asking about them would be noise.
                    if !state.preexisting, let engine, Self.shouldAsk(connection, engine: engine, now: now) {
                        alerts.yield(PendingAlert(app: connection.app, endpoint: connection.endpoint, direction: connection.direction,
                                                  interface: connection.interface, pid: connection.pid))
                    }
                }

                let baseline = isNew && firstSample
                let deltaIn = baseline || socket.bytesIn < state.lastIn ? 0 : socket.bytesIn - state.lastIn
                let deltaOut = baseline || socket.bytesOut < state.lastOut ? 0 : socket.bytesOut - state.lastOut
                state.lastIn = socket.bytesIn; state.lastOut = socket.bytesOut
                sockets[key] = state

                guard deltaIn > 0 || deltaOut > 0 else { continue }
                if socket.interface != "lo0" {
                    var entry = perApp[app.id] ?? (app, 0, 0)
                    entry.bytesIn += deltaIn; entry.bytesOut += deltaOut
                    perApp[app.id] = entry
                }
                if let id = state.connectionID {
                    events.yield(.traffic(id: id, bytesSent: deltaOut, bytesReceived: deltaIn, at: now))
                }
            }
        }

        for (key, state) in sockets where !seenSockets.contains(key) {
            sockets[key] = nil
            guard let id = state.connectionID else { continue }
            let remaining = (liveConnectionRefs[id] ?? 1) - 1
            if remaining <= 0 {
                liveConnectionRefs[id] = nil
                events.yield(.closed(id: id, at: now))
            } else {
                liveConnectionRefs[id] = remaining
            }
        }

        // Processes that really exited (nettop also drops processes that merely closed all their sockets).
        for (pid, appID) in knownPIDs where seenPIDs[pid] == nil {
            if AppIdentityResolver.isRunning(pid: pid) { seenPIDs[pid] = appID; continue }
            if !seenPIDs.values.contains(appID) { events.yield(.appTerminated(appID: appID, at: now)) }
        }
        knownPIDs = seenPIDs

        for entry in perApp.values {
            traffic.yield(TrafficSampleEvent(app: entry.app, at: now, bytesIn: entry.bytesIn, bytesOut: entry.bytesOut))
        }
        firstSample = false
    }

    /// Whether an observed connection deserves an Alert Mode prompt: no rule settles it, and the app has no rule
    /// that names a host or domain. nettop reports addresses, not the names an app looked up (reverse DNS gives a
    /// provider's PTR name at best), so host and domain rules can never match here. Prompting for an app the user
    /// already wrote such rules for would ask again for every address its servers rotate through, and the answer
    /// would only add an address rule the next rotation misses.
    static func shouldAsk(_ connection: Connection, engine: RuleEngine, now: Date) -> Bool {
        let request = ConnectionRequest(app: connection.app, endpoint: connection.endpoint,
                                        direction: connection.direction, interface: connection.interface)
        guard engine.evaluate(request, now: now).action == .ask else { return false }
        return !engine.hasNamedServerRule(for: connection.app, now: now)
    }

    /// Unconnected UDP sockets of one process print identically, so their counters are summed and tracked as one.
    static func merged(_ sockets: [SocketSample]) -> [SocketSample] {
        var order: [String] = []
        var byKey: [String: SocketSample] = [:]
        for socket in sockets {
            let key = socket.key
            if var existing = byKey[key] {
                existing.bytesIn += socket.bytesIn; existing.bytesOut += socket.bytesOut
                byKey[key] = existing
            } else {
                byKey[key] = socket; order.append(key)
            }
        }
        return order.compactMap { byKey[$0] }
    }

    private func reportableRemote(_ socket: SocketSample) -> (ip: String, port: UInt16)? {
        guard !socket.isListening, socket.interface != "lo0",
              let ip = socket.remoteAddress, let port = socket.remotePort, port != 0,
              let address = IPAddress(ip) else { return nil }
        let b = address.bytes
        if address.isIPv4, b[0] == 127 || b[0] == 0 { return nil }
        if address.isIPv6, b.dropLast().allSatisfy({ $0 == 0 }) { return nil }
        return (address.description, port)
    }

    // MARK: - Reverse DNS

    private func requestHostName(_ ip: String) {
        guard !lookupsInFlight.contains(ip) else { return }
        lookupsInFlight.insert(ip)
        Task.detached(priority: .utility) { [weak self] in
            let name = Self.reverseLookup(ip)
            await self?.finishLookup(ip, name)
        }
    }

    private func finishLookup(_ ip: String, _ name: String?) {
        lookupsInFlight.remove(ip)
        if hostNames.count > 10_000 { hostNames.removeAll(keepingCapacity: true) }
        hostNames[ip] = .some(name)
    }

    private static func reverseLookup(_ ip: String) -> String? {
        var hints = addrinfo()
        hints.ai_flags = AI_NUMERICHOST
        var info: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(ip, nil, &hints, &info) == 0, let info else { return nil }
        defer { freeaddrinfo(info) }
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        guard getnameinfo(info.pointee.ai_addr, info.pointee.ai_addrlen, &host, socklen_t(host.count), nil, 0, NI_NAMEREQD) == 0 else { return nil }
        let name = String(decoding: host.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        return name.isEmpty ? nil : name
    }
}
