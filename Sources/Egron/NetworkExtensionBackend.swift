import Foundation
@preconcurrency import NetworkExtension
import SystemExtensions
import EgronCore
import EgronUI
import os

/// Activates the content-filter system extension, enables its filter configuration and talks to it over XPC.
///
/// Status is `.active` only after the extension is installed, the configuration is enabled and the XPC handshake
/// succeeded; otherwise it is `.unavailable` with the reason.
final class NetworkExtensionBackend: NSObject, FilterBackend, OSSystemExtensionRequestDelegate, FilterAppXPC, @unchecked Sendable {
    let id = "network-extension"
    let statusStream: AsyncStream<FilterStatus>
    let connectionEvents: AsyncStream<ConnectionEvent>
    let trafficSamples: AsyncStream<TrafficSampleEvent>
    let pendingAlerts: AsyncStream<PendingAlert>

    private let status: AsyncStream<FilterStatus>.Continuation
    private let events: AsyncStream<ConnectionEvent>.Continuation
    private let traffic: AsyncStream<TrafficSampleEvent>.Continuation
    private let alerts: AsyncStream<PendingAlert>.Continuation
    private let log = Logger(subsystem: FilterIPC.appBundleID, category: "extension")
    private let queue = DispatchQueue(label: FilterIPC.appBundleID + ".extension")

    private var connection: NSXPCConnection?
    private var started = false
    private var activated = false
    private var wantsEnabled = true
    private var lastConfiguration: FilterConfiguration?
    private var countryDatabase: URL?
    private var dnsSettings: DNSProxySettings?
    private var reportDNS: (@Sendable (DNSProxyState) -> Void)?
    private var isRegistered = false
    private var watch = ConfigurationWatch()
    private var heartbeat: DispatchSourceTimer?
    private var reportHealth: (@Sendable (ExtensionHealth) -> Void)?
    private static let heartbeatInterval: TimeInterval = 30
    /// Which blocklist contents the extension was sent on the current connection.
    private var shipping = BlocklistShipping()
    private var reconnectDelay: TimeInterval = 1

    override init() {
        (statusStream, status) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(8))
        (connectionEvents, events) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(20_000))
        (trafficSamples, traffic) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(20_000))
        (pendingAlerts, alerts) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(1_000))
        super.init()
    }

    /// True when this build embeds the filter extension (Xcode builds do, SwiftPM builds do not).
    static var extensionIsEmbedded: Bool { FileManager.default.fileExists(atPath: embeddedExtensionURL.path) }

    private static var embeddedExtensionURL: URL {
        Bundle.main.bundleURL.appendingPathComponent("Contents/Library/SystemExtensions/\(FilterIPC.extensionBundleID).systemextension")
    }

    /// The Mach service of the extension this build embeds, which is the one the system runs after activation.
    static let machServiceName: String? = FilterIPC.machServiceName(extensionInfo: Bundle(url: embeddedExtensionURL)?.infoDictionary)

    /// Team identifier this app is signed with (`nil` for ad-hoc builds).
    static let teamID: String? = {
        var code: SecCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code else { return nil }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else { return nil }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess else { return nil }
        return (info as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String
    }()

    // MARK: - FilterBackend

    func start() async {
        queue.async {
            guard !self.started else { return }
            self.started = true
            guard Self.extensionIsEmbedded else {
                self.status.yield(.unavailable(reason: "The filter extension is not part of this build"))
                return
            }
            guard Self.teamID != nil else {
                self.status.yield(.unavailable(reason: "This build is not signed by a developer team"))
                return
            }
            self.status.yield(.unavailable(reason: "Installing the filter extension…"))
            let request = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: FilterIPC.extensionBundleID, queue: self.queue)
            request.delegate = self
            OSSystemExtensionManager.shared.submitRequest(request)
        }
    }

    func stop() async {
        queue.async {
            self.started = false
            self.activated = false
            self.connection?.invalidate()
            self.connection = nil
        }
    }

    func apply(configuration: FilterConfiguration) async {
        queue.async {
            self.lastConfiguration = configuration
            self.sendConfiguration()
        }
    }

    /// Sends the latest configuration, with only the blocklist contents the extension has not been sent. Call on `queue`.
    private func sendConfiguration(retrying: Bool = true) {
        guard let configuration = lastConfiguration, let provider = proxy() else { return }
        guard let data = FilterIPC.encode(shipping.update(for: configuration)) else { return }
        watch.sent(data, at: Date())
        provider.apply(configuration: data) { [weak self, log] accepted in
            guard !accepted, let backend = self else { return }
            guard retrying else {
                log.error("the filter extension rejected the configuration")
                return
            }
            // The extension is missing a list (it was reinstalled, or its files were removed): send every list again.
            backend.queue.async {
                backend.shipping.reset()
                backend.sendConfiguration(retrying: false)
            }
        }
    }

    // MARK: - Health

    func observeHealth(_ report: @escaping @Sendable (ExtensionHealth) -> Void) {
        queue.async {
            self.reportHealth = report
            report(self.watch.health)
        }
    }

    /// Sends the rules and lists again, and checks in at once.
    func resync() {
        queue.async {
            self.shipping.reset()
            self.sendConfiguration()
            self.beat()
        }
    }

    /// Call on `queue`.
    private func startHeartbeat() {
        heartbeat?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 2, repeating: Self.heartbeatInterval)
        timer.setEventHandler { [weak self] in self?.beat() }
        timer.resume()
        heartbeat = timer
    }

    /// Call on `queue`.
    private func beat() {
        guard isRegistered, let provider = proxy() else { return }
        provider.configurationDigest { [weak self] digest in
            guard let backend = self else { return }
            backend.queue.async {
                guard backend.isRegistered else { return }
                if backend.watch.heard(digest: digest, at: Date()) {
                    backend.shipping.reset()
                    backend.sendConfiguration()
                }
                backend.reportHealth?(backend.watch.health)
            }
        }
    }

    /// Call on `queue`.
    private func stopHeartbeat() {
        heartbeat?.cancel()
        heartbeat = nil
        isRegistered = false
        watch.lost()
        reportHealth?(watch.health)
    }

    func setEnabled(_ enabled: Bool) async {
        queue.async {
            self.wantsEnabled = enabled
            // Before activation finishes, the value is applied by `didFinishWithResult`.
            guard self.activated else { return }
            self.setFilterConfiguration(enabled: enabled)
        }
    }

    func resolve(alert: PendingAlert, decision: AlertDecision) async {
        queue.async { self.proxy()?.resolve(alertID: alert.id.uuidString, allow: decision.action == .allow, origin: decision.origin.rawValue) }
    }

    /// The database location rules are evaluated with; sent to the filter whenever its copy differs.
    func setCountryDatabase(_ url: URL?) {
        queue.async {
            self.countryDatabase = url
            self.sendCountryDatabase()
        }
    }

    /// Call on `queue`.
    private func sendCountryDatabase() {
        guard let url = countryDatabase, let provider = proxy() else { return }
        provider.countryDatabaseEpoch { [weak self, log] epoch in
            guard let backend = self else { return }
            backend.queue.async {
                guard let build = try? MMDBReader(url: url).metadata.buildEpoch,
                      CountryDatabaseStore.shouldSend(appBuild: build, filterEpoch: epoch),
                      let data = try? Data(contentsOf: url), let provider = backend.proxy() else { return }
                provider.updateCountryDatabase(data) { accepted in
                    if !accepted { log.error("the filter extension rejected the country database") }
                }
            }
        }
    }

    // MARK: - DNS proxy

    /// DNS protection as the user set it, nil when off. The state of the system's DNS proxy comes back in `report`.
    func setDNSProxy(_ settings: DNSProxySettings?, report: @escaping @Sendable (DNSProxyState) -> Void) {
        queue.async {
            self.dnsSettings = settings
            self.reportDNS = report
            self.syncDNSProxy()
        }
    }

    /// Call on `queue`. Does nothing until the extension answers, so a launch does not switch a working proxy off.
    private func syncDNSProxy() {
        guard isRegistered, let report = reportDNS else { return }
        guard wantsEnabled, let data = dnsSettings?.encoded(), let provider = proxy() else {
            configureDNSProxy(enabled: false, report: report)
            return
        }
        provider.updateDNSProxy(data) { [weak self] accepted in
            guard let backend = self else { return }
            backend.queue.async {
                if accepted { backend.configureDNSProxy(enabled: true, report: report) }
                else { report(.failed("the filter rejected the settings")) }
            }
        }
    }

    private func configureDNSProxy(enabled: Bool, report: @escaping @Sendable (DNSProxyState) -> Void) {
        let manager = NEDNSProxyManager.shared()
        manager.loadFromPreferences { [log] error in
            if let error { report(.failed(error.localizedDescription)); return }
            if enabled {
                let configuration = NEDNSProxyProviderProtocol()
                configuration.providerBundleIdentifier = FilterIPC.extensionBundleID
                manager.providerProtocol = configuration
                manager.localizedDescription = "Egron"
            } else if !manager.isEnabled {
                report(.inactive)
                return
            }
            manager.isEnabled = enabled
            manager.saveToPreferences { error in
                if let error {
                    log.error("the DNS proxy was not saved: \(error.localizedDescription, privacy: .public)")
                    report(.failed(error.localizedDescription))
                } else {
                    report(enabled ? .active : .inactive)
                }
            }
        }
    }

    // MARK: - System extension activation

    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        status.yield(.unavailable(reason: "Allow “Egron” in System Settings › General › Login Items & Extensions › Network Extensions"))
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        guard result == .completed else {
            status.yield(.unavailable(reason: "Restart your Mac to finish installing the filter extension"))
            return
        }
        activated = true
        setFilterConfiguration(enabled: wantsEnabled)
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        log.error("activation failed: \(error.localizedDescription, privacy: .public)")
        status.yield(.unavailable(reason: "The filter extension could not be installed (\(error.localizedDescription))"))
    }

    // MARK: - Filter configuration

    private func setFilterConfiguration(enabled: Bool) {
        let manager = NEFilterManager.shared()
        manager.loadFromPreferences { [weak self] error in
            guard let self else { return }
            if let error { self.fail("The filter configuration could not be read", error); return }
            if manager.providerConfiguration == nil {
                let config = NEFilterProviderConfiguration()
                config.filterSockets = true
                config.filterPackets = false
                manager.providerConfiguration = config
                manager.localizedDescription = "Egron"
            }
            manager.isEnabled = enabled
            manager.saveToPreferences { error in
                if let error { self.fail("The filter was not allowed in System Settings", error); return }
                self.queue.async {
                    if enabled {
                        self.connect()
                    } else {
                        // A paused Egron leaves DNS alone as well.
                        if let report = self.reportDNS { self.configureDNSProxy(enabled: false, report: report) }
                        self.stopHeartbeat()
                        // The system stops the extension when its filter is disabled.
                        self.connection?.invalidate()
                        self.connection = nil
                        self.status.yield(.off)
                    }
                }
            }
        }
    }

    private func fail(_ message: String, _ error: Error) {
        log.error("\(message, privacy: .public): \(error.localizedDescription, privacy: .public)")
        status.yield(.unavailable(reason: "\(message) (\(error.localizedDescription))"))
    }

    // MARK: - XPC

    private func connect() {
        guard started, let teamID = Self.teamID else { return }
        guard let name = Self.machServiceName else {
            status.yield(.unavailable(reason: "The filter extension in this build has no service name"))
            return
        }
        connection?.invalidate()
        let c = NSXPCConnection(machServiceName: name, options: [])
        c.remoteObjectInterface = NSXPCInterface(with: FilterProviderXPC.self)
        c.exportedInterface = NSXPCInterface(with: FilterAppXPC.self)
        c.exportedObject = self
        c.setCodeSigningRequirement("anchor apple generic and identifier \"\(FilterIPC.extensionBundleID)\" and certificate leaf[subject.OU] = \"\(teamID)\"")
        let token = ObjectIdentifier(c)
        let lost: @Sendable () -> Void = { [weak self] in
            guard let backend = self else { return }
            backend.queue.async { backend.connectionLost(token) }
        }
        c.invalidationHandler = lost
        c.interruptionHandler = lost
        connection = c
        c.resume()
        guard let provider = proxy() else { return }
        provider.register { [weak self] _ in
            guard let backend = self else { return }
            backend.queue.async { backend.registered() }
        }
    }

    private func connectionLost(_ token: ObjectIdentifier) {
        guard let current = connection, ObjectIdentifier(current) == token else { return }
        connection = nil
        stopHeartbeat()
        guard started, wantsEnabled else { return }
        status.yield(.unavailable(reason: "Lost contact with the filter extension; reconnecting"))
        let delay = reconnectDelay
        reconnectDelay = min(delay * 2, 30)
        queue.asyncAfter(deadline: .now() + delay) { [weak self] in
            guard let backend = self else { return }
            if backend.connection == nil { backend.connect() }
        }
    }

    private func registered() {
        reconnectDelay = 1
        // A new connection may reach a new extension process: it gets every list again.
        shipping.reset()
        sendConfiguration()
        proxy()?.setEnabled(wantsEnabled) { _ in }
        sendCountryDatabase()
        isRegistered = true
        syncDNSProxy()
        startHeartbeat()
        status.yield(wantsEnabled ? .active : .off)
    }

    private func proxy() -> FilterProviderXPC? {
        connection?.remoteObjectProxyWithErrorHandler { [log] error in
            log.error("XPC error: \(error.localizedDescription, privacy: .public)")
        } as? FilterProviderXPC
    }

    func deliver(events data: Data) {
        guard let batch = FilterIPC.decode([FilterIPC.Event].self, from: data) else { return }
        for event in batch {
            switch event {
            case .opened(let c): events.yield(.opened(c))
            case .traffic(let id, let sent, let received, let at): events.yield(.traffic(id: id, bytesSent: sent, bytesReceived: received, at: at))
            case .closed(let id, let at): events.yield(.closed(id: id, at: at))
            case .sample(let app, let bytesIn, let bytesOut, let at): traffic.yield(TrafficSampleEvent(app: app, at: at, bytesIn: bytesIn, bytesOut: bytesOut))
            case .alert(let alert): alerts.yield(alert)
            case .alertClosed(let id): events.yield(.alertWithdrawn(id: id))
            }
        }
    }
}

/// Uses the filter extension when it is filtering, and read-only observation otherwise.
actor FailoverBackend: FilterBackend {
    nonisolated let id = "failover"
    nonisolated let statusStream: AsyncStream<FilterStatus>
    nonisolated let connectionEvents: AsyncStream<ConnectionEvent>
    nonisolated let trafficSamples: AsyncStream<TrafficSampleEvent>
    nonisolated let pendingAlerts: AsyncStream<PendingAlert>

    private let status: AsyncStream<FilterStatus>.Continuation
    private let events: AsyncStream<ConnectionEvent>.Continuation
    private let traffic: AsyncStream<TrafficSampleEvent>.Continuation
    private let alerts: AsyncStream<PendingAlert>.Continuation

    private let primary: any FilterBackend
    private let fallback: any FilterBackend
    private var usingPrimary = false
    private var fallbackRunning = false
    private var tasks: [Task<Void, Never>] = []
    /// Why the primary is not in use (shown in Settings).
    private(set) var primaryProblem: String?

    init(primary: any FilterBackend, fallback: any FilterBackend) {
        self.primary = primary
        self.fallback = fallback
        (statusStream, status) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(8))
        (connectionEvents, events) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(20_000))
        (trafficSamples, traffic) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(20_000))
        (pendingAlerts, alerts) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(1_000))
    }

    func start() async {
        guard tasks.isEmpty else { return }
        let (primary, fallback) = (primary, fallback)
        tasks = [
            Task { for await s in primary.statusStream { await self.primaryStatus(s) } },
            Task { for await e in primary.connectionEvents { self.forward(e, fromPrimary: true) } },
            Task { for await t in primary.trafficSamples { self.forward(t, fromPrimary: true) } },
            Task { for await a in primary.pendingAlerts { self.forward(a) } },
            Task { for await s in fallback.statusStream { self.fallbackStatus(s) } },
            Task { for await e in fallback.connectionEvents { self.forward(e, fromPrimary: false) } },
            Task { for await t in fallback.trafficSamples { self.forward(t, fromPrimary: false) } },
            Task { for await a in fallback.pendingAlerts { self.forwardFallback(a) } },
        ]
        await startFallback()
        await primary.start()
    }

    func stop() async {
        tasks.forEach { $0.cancel() }
        tasks.removeAll()
        await primary.stop()
        await fallback.stop()
        fallbackRunning = false
    }

    func apply(configuration: FilterConfiguration) async {
        await primary.apply(configuration: configuration)
        await fallback.apply(configuration: configuration)
    }

    func setEnabled(_ enabled: Bool) async { await primary.setEnabled(enabled) }

    func resolve(alert: PendingAlert, decision: AlertDecision) async { await primary.resolve(alert: alert, decision: decision) }

    func problem() -> String? { primaryProblem }

    private func primaryStatus(_ s: FilterStatus) async {
        switch s {
        case .active, .off:
            primaryProblem = nil
            usingPrimary = true
            if fallbackRunning { fallbackRunning = false; await fallback.stop() }
            status.yield(s)
        case .monitoringOnly, .unavailable:
            if case .unavailable(let reason) = s { primaryProblem = reason }
            usingPrimary = false
            await startFallback()
        }
    }

    private func startFallback() async {
        guard !fallbackRunning, !usingPrimary else { return }
        fallbackRunning = true
        await fallback.start()
    }

    private func fallbackStatus(_ s: FilterStatus) { if !usingPrimary { status.yield(s) } }
    private func forward(_ e: ConnectionEvent, fromPrimary: Bool) { if fromPrimary == usingPrimary { events.yield(e) } }
    private func forward(_ t: TrafficSampleEvent, fromPrimary: Bool) { if fromPrimary == usingPrimary { traffic.yield(t) } }
    private func forward(_ a: PendingAlert) { alerts.yield(a) }
    /// The observer prompts for connections no rule settles; only while it is the backend in use.
    private func forwardFallback(_ a: PendingAlert) { if !usingPrimary { alerts.yield(a) } }
}
