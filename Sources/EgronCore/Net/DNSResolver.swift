//
//  DNSResolver.swift
//  EgronCore — the local resolver: listen on UDP, answer the firewall's decisions
//  locally, forward everything else upstream with failover.
//
//  Original concept informed by Wiretap's resolver (AGPL-3.0-or-later, the same
//  license family as Egron). Built on the DNSFirewall core types: DNSPacket for
//  the wire format, DNSFirewallPolicy for the decisions, DNSResponseBuilder for
//  the local answers, DNSUpstreamSet for the forwarding order.
//
//  Three pieces:
//    - DNSQueryTransport: the seam between "a query" and "an upstream" — plain
//      UDP, DNS-over-TLS (best effort), DNS-over-HTTPS. Tests inject fakes.
//    - DNSResolver: the pipeline (parse → policy → local answer or forward) with
//      a POSIX UDP listener on a configurable address. The pipeline is socket-free
//      (`resolve(_:)`), so the whole decision path is testable without a port.
//    - ResolvedQuery / ResolveOutcome: what happened to each query, for logging.
//
//  Listening on port 53 system-wide needs root/admin and is wired separately
//  (see the `start(port:)` doc comment). Default: 127.0.0.1:5354.
//

import Foundation
#if canImport(Darwin)
import Darwin
#endif
#if canImport(Network)
import Network
#endif

// MARK: - Transport seam

/// Sends a raw DNS query to one upstream and returns the raw response bytes.
///
/// The resolver only ever talks to upstreams through this protocol, so the whole
/// pipeline — policy, failover, local answers — is testable with a fake transport
/// and never touches the network.
public protocol DNSQueryTransport: Sendable {
    func send(_ query: Data, to upstream: DNSUpstream) async throws -> Data
}

/// What can go wrong talking to an upstream. Every case is a reason to fail over
/// to the next upstream, never a reason to crash or to answer with garbage.
public enum DNSQueryTransportError: Error, Sendable, Hashable {
    case hostResolutionFailed(String)
    case socketFailed(String)
    case sendFailed(String)
    case receiveFailed(String)
    case timedOut
    case dotFailed(String)
    case httpStatus(Int)
    case emptyResponse
    case invalidURL
    case invalidUpstream
}

/// The real transport: plain UDP over POSIX sockets, DNS-over-TLS over
/// Network.framework, DNS-over-HTTPS over URLSession.
///
/// All three are injectable-by-timeout so tests and slow networks can tune them,
/// and the DoH session is injectable so tests can run against a fake URL protocol.
public final class NetworkDNSQueryTransport: DNSQueryTransport, Sendable {
    private let session: URLSession
    private let plainTimeout: TimeInterval
    private let dotTimeout: TimeInterval
    private let dohTimeout: TimeInterval

    public init(session: URLSession = .shared,
                plainTimeout: TimeInterval = 5,
                dotTimeout: TimeInterval = 5,
                dohTimeout: TimeInterval = 10) {
        self.session = session
        self.plainTimeout = plainTimeout
        self.dotTimeout = dotTimeout
        self.dohTimeout = dohTimeout
    }

    public func send(_ query: Data, to upstream: DNSUpstream) async throws -> Data {
        switch upstream.kind {
        case .plain(let host, let port):
            return try await sendPlainUDP(query, host: host, port: port)
        case .dot(let host, let port):
            return try await sendDoT(query, host: host, port: port)
        case .doh(let url):
            return try await sendDoH(query, urlString: url)
        }
    }

    // MARK: Plain UDP (POSIX)

    private func sendPlainUDP(_ query: Data, host: String, port: UInt16) async throws -> Data {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
            // getaddrinfo and the socket exchange block; hop off the cooperative
            // pool via a detached thread (same pattern as ReverseDNS).
            Thread.detachNewThread {
                do {
                    let data = try Self.blockingUDPExchange(query: query, host: host, port: port, timeout: self.plainTimeout)
                    continuation.resume(returning: data)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    private static func blockingUDPExchange(query: Data, host: String, port: UInt16, timeout: TimeInterval) throws -> Data {
        var storage = sockaddr_storage()
        var storageLen: socklen_t = 0

        // Literal addresses skip name resolution entirely — the common case for
        // configured upstreams ("1.1.1.1", "2606:4700:4700::1111").
        var v4 = sockaddr_in()
        var v6 = sockaddr_in6()
        var resolved = false
        if inet_pton(AF_INET, host, &v4.sin_addr) == 1 {
            v4.sin_family = sa_family_t(AF_INET)
            v4.sin_port = port.bigEndian
            copyIntoStorage(v4, into: &storage, length: &storageLen)
            resolved = true
        } else if host.contains(":"), inet_pton(AF_INET6, host, &v6.sin6_addr) == 1 {
            v6.sin6_family = sa_family_t(AF_INET6)
            v6.sin6_port = port.bigEndian
            copyIntoStorage(v6, into: &storage, length: &storageLen)
            resolved = true
        }
        if !resolved {
            var hints = addrinfo(ai_flags: 0, ai_family: AF_UNSPEC, ai_socktype: SOCK_DGRAM,
                                 ai_protocol: IPPROTO_UDP, ai_addrlen: 0, ai_canonname: nil,
                                 ai_addr: nil, ai_next: nil)
            var result: UnsafeMutablePointer<addrinfo>?
            let rc = host.withCString { h -> Int32 in
                String(port).withCString { s in getaddrinfo(h, s, &hints, &result) }
            }
            guard rc == 0, let result else {
                throw DNSQueryTransportError.hostResolutionFailed(host)
            }
            defer { freeaddrinfo(result) }
            let node = result.pointee
            guard let addrPtr = node.ai_addr, node.ai_addrlen > 0,
                  node.ai_addrlen <= UInt32(MemoryLayout<sockaddr_storage>.size) else {
                throw DNSQueryTransportError.hostResolutionFailed(host)
            }
            addrPtr.withMemoryRebound(to: UInt8.self, capacity: Int(node.ai_addrlen)) { src in
                withUnsafeMutablePointer(to: &storage) { dstPtr in
                    dstPtr.withMemoryRebound(to: UInt8.self, capacity: MemoryLayout<sockaddr_storage>.size) { dst in
                        let count = min(Int(node.ai_addrlen), MemoryLayout<sockaddr_storage>.size)
                        dst.update(from: src, count: count)
                    }
                }
            }
            storageLen = socklen_t(node.ai_addrlen)
        }

        let fd = socket(Int32(storage.ss_family), SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else {
            throw DNSQueryTransportError.socketFailed(String(cString: strerror(errno)))
        }
        defer { close(fd) }

        // A connected socket only delivers datagrams from the upstream's address and port, so another sender
        // cannot slip an answer in; ICMP port-unreachable also surfaces as an error instead of a timeout.
        let connected = withUnsafePointer(to: storage) { sptr in
            sptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                connect(fd, sa, storageLen) == 0
            }
        }
        guard connected else {
            throw DNSQueryTransportError.socketFailed(String(cString: strerror(errno)))
        }

        let sent = query.withUnsafeBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            return Darwin.send(fd, base, raw.count, 0) == raw.count
        }
        guard sent else {
            throw DNSQueryTransportError.sendFailed(String(cString: strerror(errno)))
        }

        // Read until a reply carrying the query's id arrives or the deadline passes. A reply with another id
        // (a late answer to an earlier query, or a forgery) is dropped and the wait continues.
        let queryID: [UInt8] = query.count >= 2 ? [query[query.startIndex], query[query.startIndex + 1]] : []
        let deadline = Date().addingTimeInterval(timeout)
        var buf = [UInt8](repeating: 0, count: 65_536)
        while true {
            let remaining = deadline.timeIntervalSinceNow
            guard remaining > 0 else { throw DNSQueryTransportError.timedOut }
            try setReceiveTimeout(fd, seconds: remaining)
            let n = buf.withUnsafeMutableBytes { raw -> ssize_t in
                recv(fd, raw.baseAddress, raw.count, 0)
            }
            if n < 0 {
                let code = errno
                if code == EAGAIN || code == EWOULDBLOCK { throw DNSQueryTransportError.timedOut }
                if code == EINTR { continue }
                throw DNSQueryTransportError.receiveFailed(String(cString: strerror(code)))
            }
            guard n >= 2, Array(buf[0..<2]) == queryID else { continue }
            return Data(buf[0..<Int(n)])
        }
    }

    /// Sets `SO_RCVTIMEO`. The value is split with `rounded(.down)` so `tv_usec` is never negative, and a zero
    /// value (which the socket would read as "wait forever") becomes one microsecond.
    static func receiveTimeout(seconds: TimeInterval) -> timeval {
        let clamped = max(0, seconds)
        let whole = clamped.rounded(.down)
        var tv = timeval(tv_sec: Int(whole), tv_usec: Int32(min(999_999, (clamped - whole) * 1_000_000)))
        if tv.tv_sec == 0 && tv.tv_usec == 0 { tv.tv_usec = 1 }
        return tv
    }

    private static func setReceiveTimeout(_ fd: Int32, seconds: TimeInterval) throws {
        var tv = receiveTimeout(seconds: seconds)
        let rc = withUnsafePointer(to: &tv) { p in
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, p, socklen_t(MemoryLayout<timeval>.size))
        }
        guard rc == 0 else {
            throw DNSQueryTransportError.socketFailed("SO_RCVTIMEO: \(String(cString: strerror(errno)))")
        }
    }

    private static func copyIntoStorage<T>(_ value: T, into storage: inout sockaddr_storage, length: inout socklen_t) {
        withUnsafePointer(to: value) { src in
            withUnsafeMutablePointer(to: &storage) { dst in
                dst.withMemoryRebound(to: UInt8.self, capacity: MemoryLayout<T>.size) { d in
                    src.withMemoryRebound(to: UInt8.self, capacity: MemoryLayout<T>.size) { s in
                        d.update(from: s, count: min(MemoryLayout<T>.size, MemoryLayout<sockaddr_storage>.size))
                    }
                }
            }
        }
        length = socklen_t(MemoryLayout<T>.size)
    }

    // MARK: DNS-over-TLS (best effort)

    /// Limits of this DoT implementation, stated honestly:
    ///  - One NWConnection per query; no session reuse, so every query pays a TLS
    ///    handshake. Latency is high; correctness is not compromised.
    ///  - No ALPN ("dot" is not offered). RFC 7858 does not require it, but a few
    ///    strict resolvers reject connections without it; those fail over honestly.
    ///  - System trust evaluation only — no certificate pinning.
    ///  - Messages are length-framed both ways (`DNSStreamFraming`), one query per
    ///    connection.
    ///  - No TCP fallback: a truncated answer is relayed verbatim; the client
    ///    retries over TCP itself (or not at all).
    ///  - An unreachable or dead endpoint does NOT fail fast on this platform —
    ///    NWConnection can sit in .setup for seconds — so `dotTimeout` is what
    ///    makes failover prompt. The default is 5 s; tune it for impatient networks.
    private func sendDoT(_ query: Data, host: String, port: UInt16) async throws -> Data {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
            let box = OneShotContinuation()
            guard let nwPort = NWEndpoint.Port(rawValue: port) else {
                box.resume(continuation, throwing: DNSQueryTransportError.invalidUpstream)
                return
            }
            let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: NWParameters(tls: NWProtocolTLS.Options()))
            let queue = DispatchQueue(label: "dev.egron.dns.dot")
            let timeoutItem = DispatchWorkItem {
                box.resume(continuation, throwing: DNSQueryTransportError.timedOut)
                conn.cancel()
            }
            DispatchQueue.global().asyncAfter(deadline: .now() + dotTimeout, execute: timeoutItem)

            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    guard query.count <= Int(UInt16.max) else {
                        box.resume(continuation, throwing: DNSQueryTransportError.sendFailed("query too large for a stream frame"))
                        conn.cancel()
                        return
                    }
                    conn.send(content: DNSStreamFraming.frame(query), contentContext: .defaultStream, isComplete: false,
                              completion: .contentProcessed { error in
                        if let error {
                            box.resume(continuation, throwing: DNSQueryTransportError.dotFailed(String(describing: error)))
                            conn.cancel()
                            return
                        }
                        Self.receiveFramedReply(on: conn, box: box, continuation: continuation)
                    })
                case .failed(let error):
                    box.resume(continuation, throwing: DNSQueryTransportError.dotFailed(String(describing: error)))
                    conn.cancel()
                case .cancelled:
                    // Reached after the timeout or a successful exchange; the box
                    // already claimed the resume, so this is a no-op in those cases.
                    box.resume(continuation, throwing: DNSQueryTransportError.dotFailed("connection cancelled"))
                default:
                    break
                }
            }
            conn.start(queue: queue)
        }
    }

    /// Reads one length-framed reply: the two-byte prefix, then exactly that many bytes.
    private static func receiveFramedReply(on conn: NWConnection, box: OneShotContinuation,
                                           continuation: CheckedContinuation<Data, Error>) {
        conn.receive(minimumIncompleteLength: 2, maximumLength: 2) { prefix, _, _, error in
            if let error {
                box.resume(continuation, throwing: DNSQueryTransportError.dotFailed(String(describing: error)))
                conn.cancel()
                return
            }
            guard let prefix, let length = DNSStreamFraming.length(ofPrefix: prefix) else {
                box.resume(continuation, throwing: DNSQueryTransportError.emptyResponse)
                conn.cancel()
                return
            }
            guard length > 0 else {
                box.resume(continuation, throwing: DNSQueryTransportError.emptyResponse)
                conn.cancel()
                return
            }
            conn.receive(minimumIncompleteLength: length, maximumLength: length) { body, _, _, error in
                if let error {
                    box.resume(continuation, throwing: DNSQueryTransportError.dotFailed(String(describing: error)))
                } else if let body, body.count == length {
                    box.resume(continuation, returning: body)
                } else {
                    box.resume(continuation, throwing: DNSQueryTransportError.emptyResponse)
                }
                conn.cancel()
            }
        }
    }

    // MARK: DNS-over-HTTPS (RFC 8484 wireformat)

    private func sendDoH(_ query: Data, urlString: String) async throws -> Data {
        guard let url = URL(string: urlString), url.scheme?.lowercased() == "https" else {
            throw DNSQueryTransportError.invalidURL
        }

        var post = URLRequest(url: url)
        post.httpMethod = "POST"
        post.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
        post.setValue("application/dns-message", forHTTPHeaderField: "Accept")
        post.httpBody = query
        post.timeoutInterval = dohTimeout

        // POST is the primary method (RFC 8484 §4.2). Some servers only accept GET,
        // so any POST failure falls back to the GET ?dns=<base64url> form; if that
        // fails too, the last error propagates and the resolver fails over.
        do {
            let (data, response) = try await session.data(for: post)
            if let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode), !data.isEmpty {
                return data
            }
        } catch {
            // Fall through to GET.
        }

        guard var components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            throw DNSQueryTransportError.invalidURL
        }
        var items = components.queryItems ?? []
        items.append(URLQueryItem(name: "dns", value: Self.base64URL(query)))
        components.queryItems = items
        guard let getRequest = components.url else {
            throw DNSQueryTransportError.invalidURL
        }
        var get = URLRequest(url: getRequest)
        get.httpMethod = "GET"
        get.setValue("application/dns-message", forHTTPHeaderField: "Accept")
        get.timeoutInterval = dohTimeout

        let (data, response) = try await session.data(for: get)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            let status = (response as? HTTPURLResponse)?.statusCode ?? -1
            throw DNSQueryTransportError.httpStatus(status)
        }
        guard !data.isEmpty else { throw DNSQueryTransportError.emptyResponse }
        return data
    }

    static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

/// Guarantees a CheckedContinuation is resumed exactly once, no matter which of
/// the DoT callbacks (state handler, send completion, receive completion, timeout)
/// wins the race. Cancels the connection on the first resume.
private final class OneShotContinuation: @unchecked Sendable {
    private let lock = NSLock()
    private var resumed = false

    private func claim() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if resumed { return false }
        resumed = true
        return true
    }

    func resume(_ continuation: CheckedContinuation<Data, Error>, returning data: Data) {
        guard claim() else { return }
        continuation.resume(returning: data)
    }

    func resume(_ continuation: CheckedContinuation<Data, Error>, throwing error: Error) {
        guard claim() else { return }
        continuation.resume(throwing: error)
    }
}

/// DNS over a byte stream (TCP, TLS) prefixes every message with its length as a big-endian 16-bit value
/// (RFC 1035 section 4.2.2, RFC 7858 section 3.3).
public enum DNSStreamFraming {
    /// The message with its two-byte length prefix. Callers keep messages at or under 65,535 bytes.
    public static func frame(_ message: Data) -> Data {
        let length = UInt16(truncatingIfNeeded: message.count)
        var out = Data([UInt8(length >> 8), UInt8(length & 0xff)])
        out.append(message)
        return out
    }

    /// The message length a two-byte prefix announces, or nil when fewer than two bytes are given.
    public static func length(ofPrefix prefix: Data) -> Int? {
        guard prefix.count >= 2 else { return nil }
        let start = prefix.startIndex
        return Int(prefix[start]) << 8 | Int(prefix[start + 1])
    }
}

// MARK: - Resolver events

/// What happened to one query. The resolver yields one event per query on its
/// AsyncStream, for logging and the UI's live view.
public struct ResolvedQuery: Sendable, Hashable {
    /// The outcome of the query. `decision` carries the firewall's verdict when
    /// one was made; `upstream` names the upstream that answered a forwarded query.
    public enum Outcome: Sendable, Hashable {
        case answeredBlocked(matched: String)
        case answeredOverride
        case forwarded(upstream: DNSUpstream)
        case upstreamFailed(attempted: [DNSUpstream])
        case malformed(reason: String)
        case ignored
        case overloaded
        case oversized(bytes: Int)
        case localAnswerFailed(reason: String)
    }

    public let id: UInt16?
    public let name: String?
    public let qtype: DNSRecordType?
    public let decision: DNSFirewallDecision?
    public let outcome: Outcome
    public let responseBytes: Int

    public init(id: UInt16? = nil, name: String? = nil, qtype: DNSRecordType? = nil,
                decision: DNSFirewallDecision? = nil, outcome: Outcome, responseBytes: Int = 0) {
        self.id = id
        self.name = name
        self.qtype = qtype
        self.decision = decision
        self.outcome = outcome
        self.responseBytes = responseBytes
    }
}

/// The result of one `resolve(_:)` call: the response bytes to send back (nil for
/// anything the resolver will not answer) and the event that was recorded.
public struct ResolveOutcome: Sendable, Hashable {
    public let response: Data?
    public let event: ResolvedQuery

    public init(response: Data?, event: ResolvedQuery) {
        self.response = response
        self.event = event
    }
}

// MARK: - Resolver

public enum DNSResolverError: Error, Sendable, Hashable {
    case alreadyRunning
    case invalidAddress(String)
    case socketFailed(String)
    case bindFailed(String)
}

/// A local DNS resolver: a UDP listener, the DNSFirewallPolicy applied to every
/// query, local answers for blocked and overridden names, and honest failover to
/// a `DNSUpstreamSet` for everything else.
///
///     let resolver = DNSResolver(policy: policy, upstreams: upstreams)
///     try resolver.start()            // 127.0.0.1:5354
///     for await event in resolver.makeEventStream() { log(event) }
///     resolver.stop()
///
/// Thread safety: every entry point is safe from any thread or task. The mutable
/// state (active profile, listener handle, in-flight count, event continuations)
/// is guarded by a lock, following the repo's `@unchecked Sendable` + NSLock idiom
/// (see SpoofDetector).
///
/// While listening, the resolver does not retain itself beyond the reader thread
/// needing it: the reader holds a weak reference and closes its socket if the
/// resolver is deallocated without `stop()`. Call `stop()` for a clean shutdown.
public final class DNSResolver: @unchecked Sendable {
    /// The default listening port. 5354, not 53: binding port 53 system-wide needs
    /// root/admin, which is wired separately (privilege drop or a NetworkExtension
    /// DNS proxy). Point a client at this port, or wire 53 through the privileged path.
    public static let defaultPort: UInt16 = 5354
    /// The default listening address: loopback only, so a misconfigured machine
    /// never exposes an open resolver to the LAN by accident.
    public static let defaultAddress = "127.0.0.1"
    /// Default bound on concurrently processed queries.
    public static let defaultMaxInFlight = 64

    private let lock = NSLock()
    private var _activeProfile: String
    private var running = false
    private var socketFD: Int32 = -1
    private var socketGeneration = 0
    private var boundPortValue: UInt16?
    private var readerDone: DispatchSemaphore?
    /// The pipe that wakes the reader's poll() on stop(): [read end, write end].
    private var wakePipe: [Int32] = [-1, -1]
    private var inFlight = 0
    /// The upstream that answered last when it is not the primary, and since when. Queries start there instead
    /// of waiting out a dead primary's timeout every time; the primary is probed again after
    /// `primaryRetryInterval`.
    private var preferredUpstream: DNSUpstream?
    private var preferredSince = Date.distantPast
    private var eventContinuations: [UUID: AsyncStream<ResolvedQuery>.Continuation] = [:]

    public let policy: DNSFirewallPolicy
    public let upstreams: DNSUpstreamSet
    private let transport: any DNSQueryTransport
    public let maxInFlight: Int
    /// How long queries keep starting at a fallback upstream before the primary is tried first again.
    public let primaryRetryInterval: TimeInterval
    /// Default for `primaryRetryInterval`.
    public static let defaultPrimaryRetryInterval: TimeInterval = 60

    /// The profile `policy.evaluate` sees. Settable at runtime: the UI switches
    /// profiles (default / kid / strict) without restarting the listener.
    public var activeProfile: String {
        get { lock.lock(); defer { lock.unlock() }; return _activeProfile }
        set { lock.lock(); _activeProfile = newValue; lock.unlock() }
    }

    public var isRunning: Bool {
        lock.lock(); defer { lock.unlock() }
        return running
    }

    /// The port actually bound; non-nil once `start(port: 0)` has been used and the
    /// OS picked an ephemeral port.
    public var boundPort: UInt16? {
        lock.lock(); defer { lock.unlock() }
        return boundPortValue
    }

    public init(policy: DNSFirewallPolicy,
                upstreams: DNSUpstreamSet,
                transport: any DNSQueryTransport = NetworkDNSQueryTransport(),
                activeProfile: String = "default",
                maxInFlight: Int = DNSResolver.defaultMaxInFlight,
                primaryRetryInterval: TimeInterval = DNSResolver.defaultPrimaryRetryInterval) {
        self.policy = policy
        self.upstreams = upstreams
        self.transport = transport
        self._activeProfile = activeProfile
        self.maxInFlight = max(1, maxInFlight)
        self.primaryRetryInterval = max(0, primaryRetryInterval)
    }

    deinit {
        lock.lock()
        let continuations = Array(eventContinuations.values)
        eventContinuations.removeAll()
        lock.unlock()
        for continuation in continuations { continuation.finish() }
    }

    // MARK: Lifecycle

    /// Binds the UDP listener and starts reading. Returns the port actually bound,
    /// which differs from `port` when `port` is 0 (an ephemeral port — what the
    /// tests use).
    ///
    /// The default is 127.0.0.1:5354. Binding port 53 system-wide needs root/admin
    /// and is wired separately; do not call this with port 53 from an unprivileged
    /// process expecting it to work.
    @discardableResult
    public func start(port: UInt16 = DNSResolver.defaultPort,
                      address: String = DNSResolver.defaultAddress) throws -> UInt16 {
        lock.lock()
        guard !running else { lock.unlock(); throw DNSResolverError.alreadyRunning }
        lock.unlock()

        let isV6 = address.contains(":")
        let fd: Int32
        var boundLen: socklen_t = 0
        var assignedPort = port

        if isV6 {
            var v6 = sockaddr_in6()
            v6.sin6_family = sa_family_t(AF_INET6)
            v6.sin6_port = port.bigEndian
            guard inet_pton(AF_INET6, address, &v6.sin6_addr) == 1 else {
                throw DNSResolverError.invalidAddress(address)
            }
            fd = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP)
            guard fd >= 0 else { throw DNSResolverError.socketFailed(String(cString: strerror(errno))) }
            guard bindUDP(fd, &v6, socklen_t(MemoryLayout<sockaddr_in6>.size)) else {
                close(fd)
                throw DNSResolverError.bindFailed(String(cString: strerror(errno)))
            }
            boundLen = socklen_t(MemoryLayout<sockaddr_in6>.size)
            var assigned = v6
            guard getsocknameUDP(fd, &assigned, &boundLen) else {
                close(fd)
                throw DNSResolverError.bindFailed(String(cString: strerror(errno)))
            }
            assignedPort = UInt16(bigEndian: assigned.sin6_port)
        } else {
            var v4 = sockaddr_in()
            v4.sin_family = sa_family_t(AF_INET)
            v4.sin_port = port.bigEndian
            guard inet_pton(AF_INET, address, &v4.sin_addr) == 1 else {
                throw DNSResolverError.invalidAddress(address)
            }
            fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
            guard fd >= 0 else { throw DNSResolverError.socketFailed(String(cString: strerror(errno))) }
            var reuse: Int32 = 1
            _ = withUnsafePointer(to: &reuse) { p in
                setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, p, socklen_t(MemoryLayout<Int32>.size))
            }
            guard bindUDP(fd, &v4, socklen_t(MemoryLayout<sockaddr_in>.size)) else {
                close(fd)
                throw DNSResolverError.bindFailed(String(cString: strerror(errno)))
            }
            boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            var assigned = v4
            guard getsocknameUDP(fd, &assigned, &boundLen) else {
                close(fd)
                throw DNSResolverError.bindFailed(String(cString: strerror(errno)))
            }
            assignedPort = UInt16(bigEndian: assigned.sin_port)
        }

        // The reader waits in poll() on the socket and on a wake pipe; stop() writes to the pipe, so shutdown
        // never waits on a receive timeout. The socket is non-blocking so a spurious wakeup cannot park the
        // reader in recvfrom.
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        var pipeFDs: [Int32] = [-1, -1]
        guard pipe(&pipeFDs) == 0 else {
            let reason = String(cString: strerror(errno))
            close(fd)
            throw DNSResolverError.socketFailed(reason)
        }
        let wakeRead = pipeFDs[0], wakeWrite = pipeFDs[1]

        let done = DispatchSemaphore(value: 0)
        lock.lock()
        if running { // A start() slipped in between the check above and here.
            lock.unlock()
            close(fd); close(pipeFDs[0]); close(pipeFDs[1])
            throw DNSResolverError.alreadyRunning
        }
        socketFD = fd
        wakePipe = pipeFDs
        running = true
        boundPortValue = assignedPort
        socketGeneration += 1 // Invalidate any stale in-flight response sends.
        readerDone = done
        let generation = socketGeneration
        lock.unlock()

        Thread.detachNewThread { [weak self] in
            guard let self else {
                // The resolver went away without stop(); own the descriptors and close them.
                close(fd); close(wakeRead); close(wakeWrite)
                return
            }
            self.runReader(fd: fd, wake: wakeRead, generation: generation, done: done)
        }
        return assignedPort
    }

    /// Stops the listener and returns once the reader has exited and the socket is closed, so a following
    /// start() can bind the same port at once. Safe to call twice, and before start().
    public func stop() {
        lock.lock()
        guard running else { lock.unlock(); return }
        running = false
        let fd = socketFD
        let pipeFDs = wakePipe
        let done = readerDone
        socketGeneration += 1 // Any in-flight response send sees a stale generation.
        lock.unlock()

        if pipeFDs[1] >= 0 {
            var byte: UInt8 = 1
            _ = write(pipeFDs[1], &byte, 1)
        }
        let exited = done?.wait(timeout: .now() + 1.5) == .success
        lock.lock()
        if exited, socketFD == fd {
            close(fd)
            socketFD = -1
            for end in pipeFDs where end >= 0 { close(end) }
            wakePipe = [-1, -1]
        }
        // If the reader never exited (unreachable in practice: the pipe wakes it), the descriptors are
        // deliberately leaked rather than closed under a thread that might still be using them.
        lock.unlock()
    }

    // MARK: The pipeline (socket-free, directly testable)

    /// Runs one query through the full pipeline: size cap → parse → policy →
    /// local answer or upstream failover. Exactly one event is emitted on the
    /// event stream. Returns the response bytes to send back, or nil when the
    /// query gets no answer.
    public func resolve(_ query: Data) async -> ResolveOutcome {
        // Size cap first: never allocate or parse a datagram over the wire limit.
        guard query.count <= DNSWire.maxMessageBytes else {
            return emit(ResolvedQuery(outcome: .oversized(bytes: query.count)), response: nil)
        }
        // Bounded concurrency: queries arriving while the cap is saturated are
        // rejected cheaply, without parsing or spawning upstream work.
        guard beginInFlight() else {
            return emit(ResolvedQuery(outcome: .overloaded), response: nil)
        }
        defer { endInFlight() }

        // Parse. Malformed bytes get no answer: a resolver that guesses at a broken
        // query amplifies garbage back at the network.
        let packet: DNSPacket
        do {
            packet = try DNSPacket.parse(query)
        } catch {
            return emit(ResolvedQuery(outcome: .malformed(reason: String(describing: error))), response: nil)
        }

        // Exactly one question: the policy decides one name, so a second question would ride along to the
        // upstream unchecked. Real resolvers refuse multi-question queries too.
        guard packet.isQuery, packet.questions.count == 1, let question = packet.question else {
            return emit(ResolvedQuery(id: packet.id, name: packet.question?.name, qtype: packet.question?.type,
                                      outcome: .ignored), response: nil)
        }

        let profile = activeProfile
        let decision = policy.evaluate(packet, activeProfile: profile)

        if case .forward = decision {
            // Fall through to the forwarding loop below.
        } else {
            do {
                guard let answered = try DNSResponseBuilder.response(for: decision, to: packet) else {
                    return emit(ResolvedQuery(id: packet.id, name: question.name, qtype: question.type,
                                              decision: decision,
                                              outcome: .localAnswerFailed(reason: "builder declined a local decision")),
                                response: nil)
                }
                let bytes = Data(answered.bytes())
                return emit(ResolvedQuery(id: packet.id, name: question.name, qtype: question.type,
                                          decision: decision, outcome: Self.localOutcome(for: decision),
                                          responseBytes: bytes.count),
                            response: bytes)
            } catch {
                return emit(ResolvedQuery(id: packet.id, name: question.name, qtype: question.type,
                                          decision: decision,
                                          outcome: .localAnswerFailed(reason: String(describing: error))),
                            response: nil)
            }
        }

        // Forward with failover. The first successful response is relayed verbatim;
        // re-parsing an upstream answer is not required (and would only add a way
        // for a broken upstream to be silently rewritten).
        var tried = Set<DNSUpstream>()
        var attempted: [DNSUpstream] = []
        let first = firstUpstream()
        var candidate = first
        while let up = candidate, !tried.contains(up) {
            tried.insert(up)
            attempted.append(up)
            do {
                let relayed = try await transport.send(query, to: up)
                recordSuccess(up, walkStartedAtPrimary: first == upstreams.primary)
                return emit(ResolvedQuery(id: packet.id, name: question.name, qtype: question.type,
                                          decision: decision, outcome: .forwarded(upstream: up),
                                          responseBytes: relayed.count),
                            response: relayed)
            } catch {
                candidate = upstreams.next(after: up)
            }
        }
        return emit(ResolvedQuery(id: packet.id, name: question.name, qtype: question.type,
                                  decision: decision, outcome: .upstreamFailed(attempted: attempted)),
                    response: nil)
    }

    /// A stream of `ResolvedQuery` events, one per query, for logging and the UI.
    /// Multiple streams may be registered; each is independent and bounded.
    public func makeEventStream() -> AsyncStream<ResolvedQuery> {
        let id = UUID()
        return AsyncStream(bufferingPolicy: .bufferingNewest(256)) { continuation in
            lock.lock()
            eventContinuations[id] = continuation
            lock.unlock()
            continuation.onTermination = { [weak self] _ in
                guard let self else { return }
                self.lock.lock()
                self.eventContinuations[id] = nil
                self.lock.unlock()
            }
        }
    }

    // MARK: Internals

    private static func localOutcome(for decision: DNSFirewallDecision) -> ResolvedQuery.Outcome {
        switch decision {
        case .blocked(let matched, _): return .answeredBlocked(matched: matched)
        case .overridden: return .answeredOverride
        case .forward: return .localAnswerFailed(reason: "not a local decision")
        }
    }

    @discardableResult
    private func emit(_ event: ResolvedQuery, response: Data?) -> ResolveOutcome {
        lock.lock()
        let continuations = Array(eventContinuations.values)
        lock.unlock()
        for continuation in continuations { continuation.yield(event) }
        return ResolveOutcome(response: response, event: event)
    }

    /// Where a forwarding walk starts: the fallback that answered last while it is fresh, else the primary.
    private func firstUpstream() -> DNSUpstream? {
        lock.lock()
        defer { lock.unlock() }
        if let preferred = preferredUpstream, Date().timeIntervalSince(preferredSince) < primaryRetryInterval {
            return preferred
        }
        return upstreams.primary
    }

    private func recordSuccess(_ upstream: DNSUpstream, walkStartedAtPrimary: Bool) {
        lock.lock()
        defer { lock.unlock() }
        if upstream == upstreams.primary {
            preferredUpstream = nil
        } else if preferredUpstream != upstream || walkStartedAtPrimary {
            // A new fallback, or the primary was probed and failed again: restart the retry window.
            preferredUpstream = upstream
            preferredSince = Date()
        }
    }

    private func beginInFlight() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard inFlight < maxInFlight else { return false }
        inFlight += 1
        return true
    }

    private func endInFlight() {
        lock.lock()
        inFlight -= 1
        lock.unlock()
    }

    private func bindUDP(_ fd: Int32, _ v4: inout sockaddr_in, _ len: socklen_t) -> Bool {
        withUnsafePointer(to: &v4) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                bind(fd, sa, len) == 0
            }
        }
    }

    private func bindUDP(_ fd: Int32, _ v6: inout sockaddr_in6, _ len: socklen_t) -> Bool {
        withUnsafePointer(to: &v6) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                bind(fd, sa, len) == 0
            }
        }
    }

    private func getsocknameUDP(_ fd: Int32, _ v4: inout sockaddr_in, _ len: inout socklen_t) -> Bool {
        withUnsafeMutablePointer(to: &v4) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                getsockname(fd, sa, &len) == 0
            }
        }
    }

    private func getsocknameUDP(_ fd: Int32, _ v6: inout sockaddr_in6, _ len: inout socklen_t) -> Bool {
        withUnsafeMutablePointer(to: &v6) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                getsockname(fd, sa, &len) == 0
            }
        }
    }

    /// The reader loop. Runs on its own thread and sleeps in poll() until a datagram arrives or stop() writes
    /// to the wake pipe. The one-second poll timeout is only a backstop for the liveness check.
    private func runReader(fd: Int32, wake: Int32, generation: Int, done: DispatchSemaphore) {
        // 64 KiB: the largest real UDP datagram is 65,507 bytes of payload, so this
        // buffer never truncates; anything over DNSWire.maxMessageBytes is refused
        // in resolve() before it is parsed.
        var buffer = [UInt8](repeating: 0, count: DNSWire.maxMessageBytes)
        loop: while true {
            lock.lock()
            let live = running && socketFD == fd && socketGeneration == generation
            lock.unlock()
            guard live else { break }

            var fds = [pollfd(fd: fd, events: Int16(POLLIN), revents: 0),
                       pollfd(fd: wake, events: Int16(POLLIN), revents: 0)]
            let ready = poll(&fds, 2, 1_000)
            if ready < 0 {
                if errno == EINTR { continue }
                break
            }
            if fds[1].revents != 0 { break }
            if fds[0].revents & Int16(POLLERR | POLLHUP | POLLNVAL) != 0 && fds[0].revents & Int16(POLLIN) == 0 { break }
            guard fds[0].revents & Int16(POLLIN) != 0 else { continue }

            // Drain every queued datagram before polling again.
            while true {
                var peer = sockaddr_storage()
                var peerLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
                let n = buffer.withUnsafeMutableBytes { raw -> ssize_t in
                    withUnsafeMutablePointer(to: &peer) { pptr -> ssize_t in
                        pptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                            recvfrom(fd, raw.baseAddress, raw.count, 0, sa, &peerLen)
                        }
                    }
                }
                if n > 0 {
                    let data = Data(buffer[0..<Int(n)])
                    let peerCopy = peer
                    let peerLenCopy = peerLen
                    Task { [weak self] in
                        guard let self else { return }
                        let outcome = await self.resolve(data)
                        if let response = outcome.response {
                            self.sendResponse(response, to: peerCopy, peerLen: peerLenCopy, on: fd, generation: generation)
                        }
                    }
                } else if n == 0 {
                    continue // Empty datagram; nothing to answer.
                } else {
                    let code = errno
                    if code == EINTR { continue }
                    if code == EAGAIN || code == EWOULDBLOCK { break }
                    break loop // The socket went away; exit.
                }
            }
        }
        done.signal()
    }

    /// Sends one answer. The lock is held across sendto so stop() cannot close the descriptor (and the OS
    /// cannot hand its number to another socket) between the liveness check and the send.
    private func sendResponse(_ data: Data, to peer: sockaddr_storage, peerLen: socklen_t,
                              on fd: Int32, generation: Int) {
        lock.lock()
        defer { lock.unlock() }
        guard running && socketFD == fd && socketGeneration == generation else { return }
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            withUnsafePointer(to: peer) { pptr in
                pptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    _ = sendto(fd, base, raw.count, 0, sa, peerLen)
                }
            }
        }
    }
}
