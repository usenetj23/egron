import Foundation

/// The packets of one conversation in a saved capture.
public struct CaptureSession: Sendable, Identifiable, Hashable {
    public enum Kind: String, Sendable, CaseIterable, Hashable {
        case dns = "DNS", tls = "TLS", http = "HTTP", quic = "QUIC", tcp = "TCP", udp = "UDP", icmp = "ICMP"
    }

    public struct Packet: Sendable, Identifiable, Hashable {
        public var number: Int
        public var timestamp: Date?
        /// Bytes of the record in the file, for the decoder and the hex view.
        public var frame: Range<Int>
        public var linkType: UInt32
        public var fromClient: Bool
        public var id: Int { number }
        public var length: Int { frame.count }
    }

    /// Packets kept per conversation; the counters go on past it.
    public static let maximumListed = 2_000

    public var id: Int
    public var transport: String
    public var kind: Kind
    public var clientIP: String
    public var clientPort: UInt16
    public var serverIP: String
    public var serverPort: UInt16
    /// A name seen in the capture: TLS server name, HTTP Host, the DNS question or an earlier DNS answer.
    public var host: String?
    public var summary = ""
    /// A reset, a connection attempt nobody answered or a failed DNS answer.
    public var failed = false
    public var packets: [Packet] = []
    public var packetCount = 0
    public var bytesSent = 0
    public var bytesReceived = 0
    public var first: Date?
    public var last: Date?

    public var bytes: Int { bytesSent + bytesReceived }
    public var started: Date { first ?? .distantPast }
    public var name: String { host ?? serverIP }
    public var client: String { Self.endpoint(clientIP, clientPort) }
    public var server: String { Self.endpoint(serverIP, serverPort) }

    private static func endpoint(_ ip: String, _ port: UInt16) -> String {
        port == 0 ? ip : (ip.contains(":") ? "[\(ip)]:\(port)" : "\(ip):\(port)")
    }
}

/// A saved capture read as conversations.
public struct CaptureSessions: Sendable {
    public static let maximumSessions = 5_000

    public struct Bucket: Sendable, Identifiable, Hashable {
        public var start: Date
        public var bytes: Int
        public var id: Date { start }
    }

    public private(set) var sessions: [CaptureSession] = []
    /// Bytes over the time the capture spans.
    public private(set) var timeline: [Bucket] = []
    public private(set) var truncated = false

    public init(data: Data, buckets: Int = 120) {
        var builder = Builder()
        let stats = PcapSignals.packets(data) { builder.add($0) }
        sessions = builder.finish()
        truncated = stats.truncated || builder.dropped
        timeline = Self.timeline(builder.samples, buckets: buckets)
    }

    private static func timeline(_ samples: [(Date, Int)], buckets: Int) -> [Bucket] {
        guard let start = samples.map(\.0).min(), let end = samples.map(\.0).max(), buckets > 0 else { return [] }
        let width = max(1, (end.timeIntervalSince(start) / Double(buckets)).rounded(.up))
        var totals = [Int](repeating: 0, count: Int(end.timeIntervalSince(start) / width) + 1)
        for (time, bytes) in samples { totals[Int(time.timeIntervalSince(start) / width)] += bytes }
        return totals.enumerated().map { Bucket(start: start.addingTimeInterval(Double($0.offset) * width), bytes: $0.element) }
    }

    private struct Builder {
        private var order: [String] = []
        private var byKey: [String: CaptureSession] = [:]
        private var names: [String: String] = [:]
        private var answered: Set<String> = []
        private var synSeen: Set<String> = []
        private var reset: Set<String> = []
        var samples: [(Date, Int)] = []
        var dropped = false

        mutating func add(_ packet: CapturePacket) {
            let a = "\(packet.srcIP)|\(packet.srcPort)", b = "\(packet.dstIP)|\(packet.dstPort)"
            let key = "\(packet.transport)|" + (a < b ? "\(a)|\(b)" : "\(b)|\(a)")
            if byKey[key] == nil {
                guard order.count < CaptureSessions.maximumSessions else { dropped = true; return }
                order.append(key)
                byKey[key] = opening(packet)
            }
            guard var session = byKey[key] else { return }
            let fromClient = packet.srcIP == session.clientIP && packet.srcPort == session.clientPort
            if let time = packet.timestamp {
                session.first = session.first.map { min($0, time) } ?? time
                session.last = session.last.map { max($0, time) } ?? time
                samples.append((time, packet.frame.count))
            }
            session.packetCount += 1
            if fromClient { session.bytesSent += packet.frame.count } else { session.bytesReceived += packet.frame.count; answered.insert(key) }
            if session.packets.count < CaptureSession.maximumListed {
                session.packets.append(.init(number: packet.number, timestamp: packet.timestamp, frame: packet.frame,
                                             linkType: packet.linkType, fromClient: fromClient))
            }
            if let flags = packet.tcpFlags {
                if flags & 0x02 != 0, flags & 0x10 == 0 { synSeen.insert(key) }
                if flags & 0x04 != 0 { reset.insert(key) }
            }
            read(packet, fromClient: fromClient, into: &session)
            byKey[key] = session
        }

        /// Who is the client: the sender of a SYN, otherwise the side that is not on a well known port.
        private func opening(_ packet: CapturePacket) -> CaptureSession {
            let syn = packet.tcpFlags.map { $0 & 0x12 == 0x02 } ?? false
            let reply = !syn && packet.srcPort < 1024 && packet.dstPort >= 1024
                || packet.tcpFlags.map { $0 & 0x12 == 0x12 } ?? false
            let kind: CaptureSession.Kind = packet.transport.hasPrefix("ICMP") ? .icmp : (packet.transport == "UDP" ? .udp : .tcp)
            return CaptureSession(id: order.count, transport: packet.transport, kind: kind,
                                  clientIP: reply ? packet.dstIP : packet.srcIP, clientPort: reply ? packet.dstPort : packet.srcPort,
                                  serverIP: reply ? packet.srcIP : packet.dstIP, serverPort: reply ? packet.srcPort : packet.dstPort)
        }

        private mutating func read(_ packet: CapturePacket, fromClient: Bool, into session: inout CaptureSession) {
            if session.kind == .icmp {
                if session.summary.isEmpty, let type = packet.icmpType { session.summary = PacketDecoder.icmpName(type, packet.transport) }
                return
            }
            guard !packet.payload.isEmpty else { return }
            if session.serverPort == 53 || session.serverPort == 5353 {
                readDNS(packet, into: &session)
                return
            }
            if session.transport == "UDP" {
                if session.serverPort == 443, packet.payload[0] & 0x80 != 0 { session.kind = .quic }
                return
            }
            let payload = packet.payload[0 ..< packet.payload.count]
            if TlsFingerprint.looksLikeTLSRecordHeader(payload) {
                session.kind = .tls
                if fromClient, let hello = TlsFingerprint.clientHello(payload) {
                    if let sni = hello.sni { session.host = sni }
                    session.summary = (["TLS \(hello.versionAbbrev)"] + hello.alpnProtocols.prefix(1).map { "ALPN \($0)" }).joined(separator: ", ")
                }
                return
            }
            guard let http = PacketDecoder.http(payload) else { return }
            session.kind = .http
            if fromClient {
                if let host = http.host { session.host = host }
                session.summary = http.line
            } else if session.summary.isEmpty {
                session.summary = http.line
            }
        }

        private mutating func readDNS(_ packet: CapturePacket, into session: inout CaptureSession) {
            // DNS over TCP carries a two byte length before the message.
            let message = Data(session.transport == "TCP" ? Array(packet.payload.dropFirst(2)) : packet.payload)
            session.kind = .dns
            if let answer = DNSMessage.answers(in: message) {
                session.host = answer.name
                for address in answer.addresses { names[address] = answer.name }
                session.summary = answer.addresses.isEmpty ? "\(answer.name): no addresses" : "\(answer.name) → \(answer.addresses.prefix(3).joined(separator: ", "))"
                if message.count > 3, message[message.startIndex + 3] & 0x0f != 0 { session.failed = true; session.summary = "\(answer.name): not found" }
            } else if let query = DNSMessage.query(in: message) {
                session.host = query.name
                if session.summary.isEmpty { session.summary = "Query \(query.name)" }
            }
        }

        mutating func finish() -> [CaptureSession] {
            order.compactMap { key -> CaptureSession? in
                guard var session = byKey[key] else { return nil }
                if session.host == nil { session.host = names[session.serverIP] }
                if reset.contains(key) { session.failed = true }
                if session.transport == "TCP", synSeen.contains(key), !answered.contains(key) {
                    session.failed = true
                    session.summary = "No reply"
                }
                if session.summary.isEmpty {
                    session.summary = reset.contains(key) ? "Reset" : "\(session.clientPort) → \(session.serverPort)"
                }
                return session
            }
        }
    }
}
