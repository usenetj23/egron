import Foundation
#if canImport(Darwin)
import Darwin
#endif
#if canImport(dnssd)
import dnssd
#endif

// MARK: - What this file is, and what it deliberately is not
//
// Bonjour/mDNS service browsing is the second half of LAN device discovery: `arp -a` and
// `ndp -a -n` answer "who answers on this link", DNS-SD answers "what does this box *call*
// itself" — printers, Apple TV / AirPlay receivers, HomeKit accessories, Chromecasts,
// Spotify Connect endpoints, file shares, SSH servers. A printer that never sends a packet
// still shows up here, and the name it advertises is the one a human recognises.
//
// Out of scope, on purpose: **LLDP and NetBIOS**. LLDP arrives in its own Ethernet frame
// (EtherType 0x88CC) and NetBIOS Name Service is raw NBNS datagrams on UDP 137 with a
// response that has to be sent back to the querying host — neither is reachable the way this
// file works, at user level through the system's own name daemon. `BPF`/raw sockets need
// root, and a sandboxed firewall app does not have them. So switch-port inventory and
// NetBIOS names stay unread here rather than half-read through a privileged helper.
//
// API choice, verified against the SDK in this checkout rather than assumed: Apple's
// `NetServices` module (`Browser` / `NetService`) is **not present** — no `NetServices`
// framework or module in the SDK, and `Network.framework` does not supply that pair either
// (it has its own `NWBrowser`, a different API; both checked by compiling against them). The
// mDNSResponder client library *is* present: `<dns_sd.h>` plus the SDK's own
// `dnssd.modulemap`, symbols served by libSystem, no extra linker flag, no entitlement, no
// root. So the live wrapper below is dns_sd — the module is `dnssd`, not `dns_sd` — and
// everything that matters for tests is kept pure above it.
//
// Everything in the pure section is deterministic: no I/O, no clock reads (time is a
// parameter), no dns_sd types. `BonjourWatcher` is the only thing that touches the network.

// MARK: - Service kind

/// What a DNS-SD service type means for the device list.
///
/// The mapping is **curated, not exhaustive** — DNS-SD has thousands of registered and
/// vendor-private types (a `_services._dns-sd._udp` enumeration on one home network returned
/// `_miio`, `_asquic`, `_net-assistant`, `_mi-connect` and friends). Anything unrecognised is
/// `.other`, which is still a discovery worth showing, not a failure.
public enum BonjourServiceKind: String, Sendable, Codable, CaseIterable, Hashable {
    case printer
    case scanner
    case airplayTV
    case homeKitHome
    case castDevice
    case spotifyConnect
    case fileShare
    case remoteDesktop
    case ssh
    case camera
    case other

    /// Short label for the device list. Hedged where the service type is broader than the
    /// case name: `_raop._tcp` is AirPlay *audio* (HomePod, speakers, AVRs), not necessarily
    /// an Apple TV, and `_hap._tcp` is an accessory or bridge, not a whole home.
    public var kindHint: String {
        switch self {
        case .printer: "Printer"
        case .scanner: "Scanner"
        case .airplayTV: "AirPlay receiver"
        case .homeKitHome: "HomeKit accessory"
        case .castDevice: "Chromecast"
        case .spotifyConnect: "Spotify Connect"
        case .fileShare: "File share"
        case .remoteDesktop: "Screen sharing"
        case .ssh: "SSH"
        case .camera: "Camera"
        case .other: "Bonjour service"
        }
    }

    /// The curated DNS-SD type → kind table. Keys are normalized browse strings: lowercase,
    /// `<name>._tcp|._udp`, no domain suffix, no sub-type labels.
    ///
    /// Where the entries come from: the RFC 6763 registration shape, the printer/scanner
    /// types AirPrint, CUPS/PAPPL and HP's eSCL publish, and the media types home-network
    /// scanners browse. `_ipp`, `_ipps`, `_printer`, `_scanner` and `_uscan` were each seen
    /// advertising one Brother MFP on this machine's LAN while this file was written; the
    /// rest are from published registrations, not measured here.
    ///
    /// Honest edges:
    /// * `_scan._tcp` is the loose standalone form of the IPP-Scan sub-type registration
    ///   (`_scan._sub._ipp._tcp`); devices do advertise the standalone form.
    /// * `_rtsp._tcp` is not a registered type at all — some IP cameras advertise it anyway,
    ///   which is worth naming rather than tidying away.
    /// * `_matterc._udp` (Matter, commissionable) and `_miio._udp` (Xiaomi) are real IoT
    ///   chatter but have no kind of their own yet; pushing them under `homeKitHome` would
    ///   be a wrong label. Android TV's `_androidtvremote2._tcp` is absent for the same
    ///   reason — `airplayTV` is an Apple-only label. The fix is a `tv` and an `iot` kind,
    ///   not the squeeze.
    /// * `_sftp-ssh._tcp` is left out: it is an SSH subsystem, and calling it `ssh` or
    ///   `fileShare` is a guess about what the user cares about.
    public static let dnsServiceTypes: [String: BonjourServiceKind] = [
        // Printing: legacy LPD/LPR, modern IPP, TLS-only IPP, IPP-over-USB shares, the raw
        // JetDirect socket (9100), PAPPL's PDL type, and Google Cloud Print (dead protocol,
        // still advertised by old hardware).
        "_printer._tcp": .printer, "_ipp._tcp": .printer, "_ipps._tcp": .printer,
        "_ipp-tls._tcp": .printer, "_ippusb._tcp": .printer, "_ipprt._tcp": .printer,
        "_pdl._tcp": .printer, "_pdl-datastream._tcp": .printer, "_privet._tcp": .printer,
        // Scanning: Bonjour scanner registration, eSCL (plain and TLS), IPP Scan.
        "_scanner._tcp": .scanner, "_uscan._tcp": .scanner, "_uscans._tcp": .scanner,
        "_scan._tcp": .scanner,
        // AirPlay video and audio receivers, plus Apple TV's MediaRemote control service.
        "_airplay._tcp": .airplayTV, "_raop._tcp": .airplayTV, "_mediaremotetv._tcp": .airplayTV,
        // HomeKit accessory protocol. Bridges advertise the same type as accessories.
        "_hap._tcp": .homeKitHome, "_hap._udp": .homeKitHome,
        // Google Cast.
        "_googlecast._tcp": .castDevice,
        // Spotify Connect endpoints.
        "_spotify-connect._tcp": .spotifyConnect,
        // File services.
        "_smb._tcp": .fileShare, "_afpovertcp._tcp": .fileShare, "_webdav._tcp": .fileShare,
        "_webdavs._tcp": .fileShare, "_nfs._tcp": .fileShare,
        // VNC / Apple Screen Sharing.
        "_rfb._tcp": .remoteDesktop,
        // Remote shells.
        "_ssh._tcp": .ssh,
        // Cameras: PTP-IP (network Picture Transfer Protocol, what tethering-style cameras
        // answer to), Image Capture sharing, and the unregistered RTSP of some IP cameras.
        "_ptp._tcp": .camera, "_ica-networking._tcp": .camera, "_rtsp._tcp": .camera,
    ]

    /// Classify a service type. Tolerant of the shapes callers actually hold: the wire form
    /// with a trailing dot (`_airplay._tcp.`, as dns_sd reports regtypes), a domain suffix
    /// (`_ipp._tcp.local`), sub-type browse strings (`_ipp._tcp,laserjet=._tcp`), any case.
    /// Unknown or malformed is `.other`, never a guess.
    public static func classify(serviceType: String) -> BonjourServiceKind {
        guard let normalized = BonjourBrowsePlan.normalized(serviceType: serviceType) else { return .other }
        return dnsServiceTypes[normalized] ?? .other
    }
}

// MARK: - Browse plan

/// Which service types to browse, and how many browsers may be open at once.
///
/// DNS-SD needs one browse per type, so an unbounded list is an unbounded number of
/// mDNSResponder connections and multicast queries. `maxSimultaneousBrowsers` bounds that:
/// the plan is split into windows and the caller rotates between them (see
/// `BonjourWatcher.advance()`) instead of either flooding the link or dropping types.
public struct BonjourBrowsePlan: Sendable, Hashable {
    /// Default cap on open browsers. One PTR query per type is cheap, but twenty-odd refs
    /// held open at once is more than a UI refresh loop should carry.
    public static let defaultMaxSimultaneousBrowsers = 16

    /// The curated list, sorted so the browse order is stable across launches.
    public static var defaultServiceTypes: [String] { BonjourServiceKind.dnsServiceTypes.keys.sorted() }

    public var serviceTypes: [String]
    public var maxSimultaneousBrowsers: Int

    public init(serviceTypes: [String] = BonjourBrowsePlan.defaultServiceTypes,
                maxSimultaneousBrowsers: Int = BonjourBrowsePlan.defaultMaxSimultaneousBrowsers) {
        self.serviceTypes = serviceTypes
        self.maxSimultaneousBrowsers = max(1, maxSimultaneousBrowsers)
    }

    /// Canonical DNS-SD browse string, or nil if this is not one.
    ///
    /// `DNSServiceBrowse` wants `<name>._tcp` / `<name>._udp` with **no** domain (the domain
    /// is a separate argument) and no trailing dot; anything else is rejected as
    /// `kDNSServiceErr_BadParam` — verified against the library, where a nil callback and a
    /// malformed regtype both come back as that one error. Normalizing here is also what
    /// makes dedupe work: the same type spelled four ways is one browser, not four.
    public static func normalized(serviceType raw: String) -> String? {
        var value = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if value.isEmpty { return nil }
        // Sub-type browse strings carry their labels after a comma.
        if let comma = value.firstIndex(of: ",") { value = String(value[..<comma]) }
        while value.hasSuffix(".") { value.removeLast() }
        if value.hasSuffix(".local") { value = String(value.dropLast(".local".count)) }
        let labels = value.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count == 2, let name = labels.first, let transport = labels.last else { return nil }
        // RFC 6763: an underscore-prefixed protocol label plus `._tcp` or `._udp`. Letters,
        // digits and hyphens only, and the label has to start with one — `http`, `_ipp ._tcp`,
        // `_ip.p._tcp`, `_-ipp._tcp` and the like are not service types.
        let label = name.dropFirst()
        guard name.count >= 2, name.hasPrefix("_"),
              let head = label.first, head.isLetter || head.isNumber,
              label.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "-" }),
              transport == "_tcp" || transport == "_udp"
        else { return nil }
        return value
    }

    /// Valid, normalized, deduped types in first-seen order.
    public var browsableServiceTypes: [String] {
        var seen: Set<String> = []
        var out: [String] = []
        for raw in serviceTypes {
            guard let type = Self.normalized(serviceType: raw) else { continue }
            if seen.insert(type).inserted { out.append(type) }
        }
        return out
    }

    /// What was dropped, so a typo in a hand-edited list is visible rather than silent —
    /// the same reasoning as `LanTableParse.skippedLines`.
    public var rejectedServiceTypes: [String] {
        serviceTypes.filter { Self.normalized(serviceType: $0) == nil }
    }

    /// The browse windows, each at most `maxSimultaneousBrowsers` wide.
    public var browserWindows: [[String]] {
        let types = browsableServiceTypes
        guard !types.isEmpty else { return [] }
        var windows: [[String]] = []
        var index = 0
        while index < types.count {
            windows.append(Array(types[index..<min(index + maxSimultaneousBrowsers, types.count)]))
            index += maxSimultaneousBrowsers
        }
        return windows
    }

    public var windowCount: Int { browserWindows.count }
}

// MARK: - Observation → LanDevice

public enum BonjourDiscovery {
    /// Addresses a Bonjour answer can be trusted to identify a host with.
    ///
    /// mDNSResponder answers on the loopback interface too: browsing `_airplay._tcp` on this
    /// machine returned the same service on `if=11` and `if=1`, and resolving the local
    /// host's own name came back with `127.0.0.1` and `::1` next to the real LAN address.
    /// Those answers are dropped rather than turned into phantom devices. Zones are stripped
    /// (`fe80::…%en14` → `fe80::…`) the way `LanDevices.normalize` does, survivors come back
    /// canonical (`IPAddress.description`), and the order is deterministic — non-link-local
    /// first, IPv4 before IPv6, then text — so the chosen address is not whichever reply
    /// happened to arrive first.
    public static func usableAddresses(_ addresses: [String]) -> [String] {
        var out: [String] = []
        for raw in addresses {
            let bare = String(raw.split(separator: "%", maxSplits: 1, omittingEmptySubsequences: false)[0])
                .trimmingCharacters(in: .whitespaces)
            guard let address = IPAddress(bare) else { continue }
            if address.isMulticast || address.isBroadcast { continue }
            if address.isIPv4 {
                if address.bytes[0] == 127 || address.bytes == [0, 0, 0, 0] { continue }
            } else {
                if address.bytes == [UInt8](repeating: 0, count: 16) { continue }          // ::
                if address.bytes == [UInt8](repeating: 0, count: 15) + [1] { continue }    // ::1
            }
            out.append(address.description)
        }
        return out.sorted { lhs, rhs in
            let lhsLocal = lhs.hasPrefix("169.254.") || lhs.lowercased().hasPrefix("fe80")
            let rhsLocal = rhs.hasPrefix("169.254.") || rhs.lowercased().hasPrefix("fe80")
            if lhsLocal != rhsLocal { return !lhsLocal }
            let lhsV6 = lhs.contains(":"), rhsV6 = rhs.contains(":")
            if lhsV6 != rhsV6 { return !lhsV6 }
            return lhs < rhs
        }
    }

    /// Dedupe key for one browse answer: the same instance, on the same interface, at the
    /// same address is one observation however many PTR/SRV/ADDR round-trips produced it.
    /// The service type is part of the key because one box advertising both a printer and a
    /// scanner is two pieces of information.
    public static func hitKey(instance: String?, serviceType: String?, interfaceName: String?, ip: String) -> String {
        let type = BonjourBrowsePlan.normalized(serviceType: serviceType ?? "") ?? (serviceType ?? "").lowercased()
        return [instance ?? "", type, interfaceName ?? "", ip].joined(separator: "\u{1f}")
    }

    /// Turn one resolved service into a device record.
    ///
    /// Returns nil when there is no usable address: a Bonjour answer whose host cannot be
    /// pinned to an address is a claim, not a device, and `LanDevice` is keyed by IP — a
    /// made-up address here would invent a host. The hostname loses only the trailing root
    /// dot; mDNS name escaping is left as dns_sd reported it, because the browse callback
    /// already unescapes the instance name (`MacBook Pro`) while the wire-escaped *full*
    /// name (`MacBook\032Pro._airplay._tcp.local.`) is deliberately not used as a hostname.
    public static func device(hostName: String?, addresses: [String], serviceType: String?,
                              interfaceName: String?, now: Date = Date()) -> LanDevice? {
        guard let ip = usableAddresses(addresses).first else { return nil }
        var name = (hostName ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        while name.hasSuffix(".") { name.removeLast() }
        name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        return LanDevice(ip: ip, interface: interfaceName, mac: nil,
                         hostname: name.isEmpty ? nil : name, vendor: nil,
                         source: .mdns, firstSeen: now, lastSeen: now, flags: [])
    }
}

/// `bonjourDevice` is the call-site name for `BonjourDiscovery.device`.
public func bonjourDevice(hostName: String?, addresses: [String], serviceType: String?,
                          interfaceName: String?, now: Date = Date()) -> LanDevice? {
    BonjourDiscovery.device(hostName: hostName, addresses: addresses, serviceType: serviceType,
                            interfaceName: interfaceName, now: now)
}

#if canImport(dnssd)
// MARK: - Live browsing (not unit-tested: it talks to mDNSResponder)

/// dns_sd browse → resolve → address lookup, collected as device records.
///
/// Deliberately small, and **not wired into the UI from here**: the app's LAN refresh loop
/// decides when a watcher starts, how long it runs and when it rotates browse windows, then
/// merges the output with the ARP/NDP tables through `LanDevices.merge` — where `.mdns`
/// carries the *lowest* source reliability, precisely because an advertisement proves a name,
/// not a presence.
///
/// Lifetime rule, and why it looks like a leak: every open dns_sd ref is handed a context
/// pointer to a box holding a **strong** reference to the watcher, so a C callback can never
/// touch a deallocated object (dns_sd refs outlive the call that created them, and the
/// callbacks are free functions that cannot capture). The price is that a watcher nobody
/// calls is never deallocated: **you must call `stop()`**. There is no `deinit` pretending
/// otherwise.
///
/// Confinement: refs are created, used and deallocated on one serial queue — and
/// `DNSServiceSetDispatchQueue` requires deallocation on the queue it was given — so every
/// mutable field below is touched only there. `@unchecked Sendable` records that queue
/// invariant; it is not an assertion of thread safety.
public final class BonjourWatcher: @unchecked Sendable {
    /// One resolved service: the device row plus what advertised it.
    ///
    /// The kind travels beside the device rather than inside it — `LanDevice` has no field
    /// for it, and smuggling a service type into `flags` would collide with the arp/ndp
    /// table-flag semantics `LanDevices.tableFlags` produces.
    public struct Observation: Sendable, Hashable {
        public let device: LanDevice
        public let kind: BonjourServiceKind
        /// Normalized browse string (`_airplay._tcp`), not the wire form dns_sd reported
        /// (`_airplay._tcp.`).
        public let serviceType: String
    }

    /// An open dns_sd ref and the retained context box that keeps the watcher alive for it.
    private struct Open {
        let ref: DNSServiceRef
        let context: UnsafeMutableRawPointer
    }

    /// A browse answer waiting to be resolved, or a resolve answer waiting for addresses:
    /// the instance name, type and interface have to survive two C callbacks that cannot
    /// capture anything.
    private struct Pending {
        let open: Open
        let instance: String?
        let serviceType: String
        let interfaceName: String
    }

    /// The `void *context` dns_sd hands back to every reply.
    fileprivate final class Context {
        let watcher: BonjourWatcher
        let key: String
        init(_ watcher: BonjourWatcher, key: String) { self.watcher = watcher; self.key = key }
        static func binding(_ pointer: UnsafeMutableRawPointer) -> Context {
            Unmanaged<Context>.fromOpaque(pointer).takeUnretainedValue()
        }
    }

    private let plan: BonjourBrowsePlan
    private let queue: DispatchQueue
    private let stream: AsyncStream<Observation>
    private let continuation: AsyncStream<Observation>.Continuation

    private var browsers: [String: Open] = [:]
    private var resolving: [String: Pending] = [:]
    private var addring: [String: Pending] = [:]
    private var seen: Set<String> = []
    private var nextKey = 0
    private var windowIndex = 0
    private var stopped = false

    public init(plan: BonjourBrowsePlan = BonjourBrowsePlan(),
                queueLabel: String = "network.egron.bonjour.watcher") {
        self.plan = plan
        self.queue = DispatchQueue(label: queueLabel, qos: .utility)
        let made = AsyncStream.makeStream(of: Observation.self, bufferingPolicy: .unbounded)
        self.stream = made.stream
        self.continuation = made.continuation
        // A consumer that goes away stops the browsing — nothing should keep multicasting on
        // behalf of a cancelled task. `async`, not `sync`: `continuation.finish()` inside
        // `teardown()` fires this handler on the watcher's own queue, where `sync` deadlocks.
        self.continuation.onTermination = { [weak self] _ in
            guard let self else { return }
            self.queue.async { self.teardown() }
        }
    }

    /// Resolved services. Consumable once — the caller is expected to `for await` it inside a
    /// task it can cancel, which also triggers `stop()` via `onTermination`.
    public func results() -> AsyncStream<Observation> { stream }

    /// Open the first browse window. Idempotent until `stop()`.
    public func start() { queue.sync { guard !self.stopped else { return }; self.open(window: 0) } }

    /// Swap the open browsers for the next browse window. For a plan wider than
    /// `maxSimultaneousBrowsers`, call this once per refresh tick to walk the list.
    public func advance() {
        queue.sync {
            guard !self.stopped else { return }
            let windows = self.plan.windowCount
            guard windows > 0 else { return }
            self.open(window: (self.windowIndex + 1) % windows)
        }
    }

    /// Close every browser and every in-flight lookup, and finish the stream.
    public func stop() { queue.sync { self.teardown() } }

    // MARK: internals — queue-confined

    private func teardown() {
        guard !stopped else { return }
        stopped = true
        for open in browsers.values { close(open) }
        for pending in resolving.values { close(pending.open) }
        for pending in addring.values { close(pending.open) }
        browsers.removeAll()
        resolving.removeAll()
        addring.removeAll()
        continuation.finish()
    }

    private func open(window index: Int) {
        closeBrowsers()
        // Each pass over a window may report a service again, so a device that is still
        // advertising keeps its `lastSeen` fresh instead of being reported once per run.
        seen.removeAll()
        let windows = plan.browserWindows
        guard index < windows.count else { return }
        windowIndex = index
        for type in windows[index] { beginBrowse(type) }
    }

    private func closeBrowsers() {
        for open in browsers.values { close(open) }
        browsers.removeAll()
    }

    private func close(_ open: Open) {
        // Allowed from inside a reply callback on the same queue (dns_sd.h); the ref is not
        // touched again afterwards.
        DNSServiceRefDeallocate(open.ref)
        Unmanaged<Context>.fromOpaque(open.context).release()
    }

    private func beginBrowse(_ type: String) {
        let context = Unmanaged.passRetained(Context(self, key: type)).toOpaque()
        var ref: DNSServiceRef?
        let failure = type.withCString { regtype in
            DNSServiceBrowse(&ref, 0, 0, regtype, nil, browseReply, context)
        }
        guard failure == kDNSServiceErr_NoError, let ref else {
            // A failed call never calls back, so the retain has to be dropped here.
            Unmanaged<Context>.fromOpaque(context).release()
            return
        }
        _ = DNSServiceSetDispatchQueue(ref, queue)
        browsers[type] = Open(ref: ref, context: context)
    }

    func handleBrowse(flags: DNSServiceFlags, interfaceIndex: UInt32, error: DNSServiceErrorType,
                      instance: String?, regtype: String?, domain: String?) {
        // `kDNSServiceFlagsAdd` is the difference between "this service exists" and "it went
        // away"; absence is not a device, and ageing is `LanDevices.stale`'s job.
        guard !stopped, error == kDNSServiceErr_NoError, flags & kDNSServiceFlagsAdd != 0,
              let instance, let regtype, let interfaceName = Self.interfaceName(interfaceIndex)
        else { return }
        let key = newKey("resolve")
        let context = Unmanaged.passRetained(Context(self, key: key)).toOpaque()
        var ref: DNSServiceRef?
        let failure = instance.withCString { name in
            regtype.withCString { type in
                DNSServiceResolve(&ref, 0, interfaceIndex, name, type, domain, resolveReply, context)
            }
        }
        guard failure == kDNSServiceErr_NoError, let ref else {
            Unmanaged<Context>.fromOpaque(context).release()
            return
        }
        _ = DNSServiceSetDispatchQueue(ref, queue)
        resolving[key] = Pending(open: Open(ref: ref, context: context), instance: instance,
                                 serviceType: BonjourBrowsePlan.normalized(serviceType: regtype) ?? regtype,
                                 interfaceName: interfaceName)
    }

    func handleResolve(flags: DNSServiceFlags, key: String, error: DNSServiceErrorType, target: String?) {
        guard let pending = resolving[key] else { return }
        if error == kDNSServiceErr_NoError, !stopped, let target { beginAddressLookup(target: target, from: pending) }
        if error != kDNSServiceErr_NoError || flags & kDNSServiceFlagsMoreComing == 0 {
            resolving[key] = nil
            close(pending.open)
        }
    }

    private func beginAddressLookup(target: String, from pending: Pending) {
        // The address of the SRV *target*, not of the service instance name: an instance
        // name has no A record. Not scoped to an interface (index 0) — the interface recorded
        // on the device is the one the advertisement arrived on, which is the useful one.
        let key = newKey("addr")
        let context = Unmanaged.passRetained(Context(self, key: key)).toOpaque()
        var ref: DNSServiceRef?
        let families = DNSServiceProtocol(kDNSServiceProtocol_IPv4) | DNSServiceProtocol(kDNSServiceProtocol_IPv6)
        let failure = target.withCString { host in
            DNSServiceGetAddrInfo(&ref, 0, 0, families, host, addrReply, context)
        }
        guard failure == kDNSServiceErr_NoError, let ref else {
            Unmanaged<Context>.fromOpaque(context).release()
            return
        }
        _ = DNSServiceSetDispatchQueue(ref, queue)
        addring[key] = Pending(open: Open(ref: ref, context: context), instance: pending.instance,
                               serviceType: pending.serviceType, interfaceName: pending.interfaceName)
    }

    func handleAddress(flags: DNSServiceFlags, key: String, error: DNSServiceErrorType,
                       address: UnsafePointer<sockaddr>?) {
        guard let pending = addring[key] else { return }
        if error == kDNSServiceErr_NoError, !stopped, let address, let text = Self.numericAddress(address) {
            emit(text: text, pending: pending)
        }
        if error != kDNSServiceErr_NoError || flags & kDNSServiceFlagsMoreComing == 0 {
            addring[key] = nil
            close(pending.open)
        }
    }

    private func emit(text: String, pending: Pending) {
        guard let device = bonjourDevice(hostName: pending.instance, addresses: [text],
                                         serviceType: pending.serviceType,
                                         interfaceName: pending.interfaceName, now: Date()) else { return }
        let dedupe = BonjourDiscovery.hitKey(instance: pending.instance, serviceType: pending.serviceType,
                                             interfaceName: pending.interfaceName, ip: device.ip)
        guard seen.insert(dedupe).inserted else { return }
        continuation.yield(Observation(device: device,
                                       kind: BonjourServiceKind.classify(serviceType: pending.serviceType),
                                       serviceType: pending.serviceType))
    }

    private func newKey(_ prefix: String) -> String { nextKey += 1; return "\(prefix).\(nextKey)" }

    /// `en14` for interface index 11. Index 1 (`lo0`) is dropped: mDNSResponder answers there
    /// for the local machine, and a device record scoped to loopback is noise.
    static func interfaceName(_ index: UInt32) -> String? {
        guard index > 1 else { return nil }
        var buffer = [CChar](repeating: 0, count: Int(IF_NAMESIZE))
        guard if_indextoname(index, &buffer) != nil else { return nil }
        return decoded(buffer)
    }

    /// Numeric form of the `sockaddr` the GetAddrInfo callback hands over. Answers come back
    /// with a zone for link-local IPv6 (`fe80::…%en14`); `usableAddresses` strips it.
    ///
    /// A link-local answer scoped to interface 1 is dropped here rather than in
    /// `usableAddresses`: measured on this machine, resolving its own Bonjour target name
    /// returned `fe80::1%lo0` next to the real LAN address, and by the time an address string
    /// reaches `usableAddresses` the zone — the only thing naming lo0 — is gone.
    static func numericAddress(_ address: UnsafePointer<sockaddr>) -> String? {
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let length: socklen_t
        switch address.pointee.sa_family {
        case UInt8(AF_INET):
            length = socklen_t(MemoryLayout<sockaddr_in>.size)
        case UInt8(AF_INET6):
            length = socklen_t(MemoryLayout<sockaddr_in6>.size)
            if address.withMemoryRebound(to: sockaddr_in6.self, capacity: 1, { $0.pointee.sin6_scope_id }) == 1 {
                return nil
            }
        default: return nil
        }
        guard getnameinfo(address, length, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 else { return nil }
        return decoded(host)
    }

    /// NUL-terminated C buffer → String (the same decoding `IPAddress.description` uses).
    static func decoded(_ buffer: [CChar]) -> String {
        String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }
}

// MARK: dns_sd C callbacks
//
// Free functions: a `@convention(c)` callback cannot capture `self`, which is what the
// retained `Context` handed to dns_sd is for. They run on the watcher's serial queue because
// that is the queue passed to `DNSServiceSetDispatchQueue`.

private func browseReply(ref: DNSServiceRef?, flags: DNSServiceFlags, interfaceIndex: UInt32,
                         errorCode: DNSServiceErrorType, serviceName: UnsafePointer<CChar>?,
                         regtype: UnsafePointer<CChar>?, replyDomain: UnsafePointer<CChar>?,
                         context: UnsafeMutableRawPointer?) {
    guard let context else { return }
    let binding = BonjourWatcher.Context.binding(context)
    binding.watcher.handleBrowse(flags: flags, interfaceIndex: interfaceIndex, error: errorCode,
                                 instance: serviceName.map { String(cString: $0) },
                                 regtype: regtype.map { String(cString: $0) },
                                 domain: replyDomain.map { String(cString: $0) })
}

private func resolveReply(ref: DNSServiceRef?, flags: DNSServiceFlags, interfaceIndex: UInt32,
                          errorCode: DNSServiceErrorType, fullname: UnsafePointer<CChar>?,
                          hosttarget: UnsafePointer<CChar>?, port: UInt16, txtLength: UInt16,
                          txtRecord: UnsafePointer<UInt8>?, context: UnsafeMutableRawPointer?) {
    guard let context else { return }
    let binding = BonjourWatcher.Context.binding(context)
    binding.watcher.handleResolve(flags: flags, key: binding.key, error: errorCode,
                                  target: hosttarget.map { String(cString: $0) })
}

private func addrReply(ref: DNSServiceRef?, flags: DNSServiceFlags, interfaceIndex: UInt32,
                       errorCode: DNSServiceErrorType, hostname: UnsafePointer<CChar>?,
                       address: UnsafePointer<sockaddr>?, ttl: UInt32,
                       context: UnsafeMutableRawPointer?) {
    guard let context else { return }
    let binding = BonjourWatcher.Context.binding(context)
    binding.watcher.handleAddress(flags: flags, key: binding.key, error: errorCode, address: address)
}
#endif
