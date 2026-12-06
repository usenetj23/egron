import Foundation

/// Writes real pcap files (magic `0xa1b2c3d4`, network byte order) from Egron's flow
/// records.
///
/// Read the honesty caveat before opening the result in Wireshark: **Egron is a content
/// filter and never sees packet payloads.** There is no traffic in these files to replay.
/// What gets written is one *pseudo-packet per flow event*, carrying exactly the headers
/// Egron actually recorded — real source/destination addresses, real ports, the real
/// transport protocol and the real first-seen/last-seen timestamps — with a zero-byte
/// payload (`pktlen` equals the header length). That makes Egron's history inspectable with
/// `tshark`/Wireshark and shareable as text, nothing more.
///
/// Two further honesty points:
/// * Egron does not observe the local ephemeral port, so it is written as `0`.
/// * Egron does not observe a local IP address per flow, so the local side is written as
///   loopback (`127.0.0.1`, or `::1` when the remote side is IPv6) — the address a
///   reader will least mistake for a real peer.
///
/// Link-layer type defaults to `DLT_RAW` (101): each record starts with its IP header. It
/// is *not* type 1 — in the pcap name space 1 is `DLT_EN10MB` (Ethernet), and writing raw
/// IP under it makes readers mis-parse the first 14 bytes as MAC addresses. `linkType` is
/// exposed for callers who genuinely want a different number.
public enum PcapWriter {
    public static let globalHeaderSize = 24
    public static let recordHeaderSize = 16
    public static let magic: UInt32 = 0xa1b2_c3d4     // microsecond-resolution pcap
    public static let versionMajor: UInt16 = 2
    public static let versionMinor: UInt16 = 4
    public static let linkTypeRawIP: UInt32 = 101

    /// One flow event, already encoded as a link-layer-free packet image.
    struct Packet {
        let timestamp: Date
        let bytes: [UInt8]
    }

    // MARK: - Public surface

    /// Encodes the flows as a pcap image in memory.
    public static func data(connections: [Connection], linkType: UInt32 = linkTypeRawIP) -> Data {
        // Readers assume non-decreasing timestamps, so order globally by time (offset as a
        // tie-breaker, because Swift's sort makes no stability promise).
        let packets = connections.flatMap { packets(for: $0) }
        let ordered = packets.enumerated()
            .sorted { ($0.element.timestamp, $0.offset) < ($1.element.timestamp, $1.offset) }
            .map(\.element)

        var out: [UInt8] = []
        out.reserveCapacity(globalHeaderSize + ordered.count * (recordHeaderSize + 60))
        appendBE(magic, to: &out)
        appendBE(versionMajor, to: &out)
        appendBE(versionMinor, to: &out)
        appendBE(UInt32(0), to: &out)          // thiszone: pcap wants local-time correction, Egron stores UTC
        appendBE(UInt32(0), to: &out)          // sigfigs
        appendBE(UInt32(262_144), to: &out)    // snaplen: libpcap's usual "nothing truncated" value
        appendBE(linkType, to: &out)
        for packet in ordered {
            let (seconds, microseconds) = timeComponents(of: packet.timestamp)
            appendBE(seconds, to: &out)
            appendBE(microseconds, to: &out)
            // incl_len == orig_len: the "capture" is the whole pseudo-packet by construction.
            appendBE(UInt32(packet.bytes.count), to: &out)
            appendBE(UInt32(packet.bytes.count), to: &out)
            out.append(contentsOf: packet.bytes)
        }
        return Data(out)
    }

    public static func write(connections: [Connection], to url: URL, linkType: UInt32 = linkTypeRawIP) throws {
        try data(connections: connections, linkType: linkType).write(to: url, options: .atomic)
    }

    // MARK: - Flow → pseudo-packets

    /// A flow contributes one pseudo-packet at `firstSeen`, and a second at `lastSeen` when
    /// the two differ: those are the only two instants Egron keeps per aggregated flow, and
    /// both are real observations worth a timestamp in the file.
    static func packets(for connection: Connection) -> [Packet] {
        guard let remote = IPAddress(connection.endpoint.ip) else { return [] }
        let bytes = headerBytes(for: connection, remote: remote)
        var events = [Packet(timestamp: connection.firstSeen, bytes: bytes)]
        if connection.lastSeen.timeIntervalSince(connection.firstSeen) >= 1e-6 {
            events.append(Packet(timestamp: connection.lastSeen, bytes: bytes))
        }
        return events
    }

    /// IPv4 or IPv6 header plus a bare TCP/UDP header. No payload, and no TCP flags or
    /// sequence numbers invented to make the capture look alive.
    static func headerBytes(for connection: Connection, remote: IPAddress) -> [UInt8] {
        let remotePort = connection.endpoint.port
        // Egron's flow records have no local port slot at all. 0 is a placeholder that
        // cannot be mistaken for a real service.
        let localPort: UInt16 = 0
        let outgoing = connection.direction == .outgoing
        let sourcePort = outgoing ? localPort : remotePort
        let destinationPort = outgoing ? remotePort : localPort

        let layer4: [UInt8]
        let protocolNumber: UInt8
        switch connection.endpoint.transport.wireProtocol {
        case .tcp, .quic:
            protocolNumber = 6
            layer4 = tcpHeader(sourcePort: sourcePort, destinationPort: destinationPort)
        case .udp:
            protocolNumber = 17
            layer4 = udpHeader(sourcePort: sourcePort, destinationPort: destinationPort)
        case .icmp:
            // The ICMP body was never seen; the IP header alone is the honest record.
            // ICMP over IPv6 is its own protocol, ICMPv6 (58).
            protocolNumber = remote.isIPv4 ? 1 : 58
            layer4 = []
        }

        var out: [UInt8] = []
        if remote.isIPv4 {
            let local: [UInt8] = [127, 0, 0, 1]
            let source = outgoing ? local : remote.bytes
            let destination = outgoing ? remote.bytes : local
            out.append(0x45)                                   // IPv4, IHL 5: no options to invent
            out.append(0x00)                                   // DSCP/ECN unknown
            appendBE(UInt16(20 + layer4.count), to: &out)      // total length
            appendBE(UInt16(0), to: &out)                      // identification: no reassembly to track
            appendBE(UInt16(0x4000), to: &out)                 // flags: don't fragment, offset 0
            out.append(64)                                     // TTL
            out.append(protocolNumber)
            appendBE(UInt16(0), to: &out)                      // checksum placeholder
            out.append(contentsOf: source)
            out.append(contentsOf: destination)
            let checksum = internetChecksum(out[0 ..< 20])
            out[10] = UInt8(checksum >> 8)
            out[11] = UInt8(checksum & 0xff)
        } else {
            let local: [UInt8] = [UInt8](repeating: 0, count: 15) + [1]
            let source = outgoing ? local : remote.bytes
            let destination = outgoing ? remote.bytes : local
            out.append(0x60)                                   // IPv6, traffic class 0
            out.append(contentsOf: [0, 0, 0])                  // low 3 bytes: traffic class + 20-bit flow label
            appendBE(UInt16(layer4.count), to: &out)           // payload length
            out.append(protocolNumber)                         // next header
            out.append(64)                                     // hop limit
            out.append(contentsOf: source)
            out.append(contentsOf: destination)
        }
        out.append(contentsOf: layer4)
        return out
    }

    private static func tcpHeader(sourcePort: UInt16, destinationPort: UInt16) -> [UInt8] {
        var out: [UInt8] = []
        appendBE(sourcePort, to: &out)
        appendBE(destinationPort, to: &out)
        appendBE(UInt32(0), to: &out)                  // seq: not recorded by a content filter
        appendBE(UInt32(0), to: &out)                  // ack: same
        out.append(0x50)                               // data offset 5 (20 bytes), reserved 0
        out.append(0x00)                               // flags: no handshake was observed
        appendBE(UInt16(0), to: &out)                  // window
        appendBE(UInt16(0), to: &out)                  // checksum 0 == "not computed" (legal for TCP/IPv4)
        appendBE(UInt16(0), to: &out)                  // urgent pointer
        return out
    }

    private static func udpHeader(sourcePort: UInt16, destinationPort: UInt16) -> [UInt8] {
        var out: [UInt8] = []
        appendBE(sourcePort, to: &out)
        appendBE(destinationPort, to: &out)
        appendBE(UInt16(8), to: &out)                  // length: header only
        appendBE(UInt16(0), to: &out)                  // checksum 0 == unused over IPv4
        return out
    }

    // MARK: - Numbers

    /// pcap timestamps are unsigned 32-bit seconds + 32-bit microseconds since the epoch.
    static func timeComponents(of date: Date) -> (seconds: UInt32, microseconds: UInt32) {
        let value = date.timeIntervalSince1970
        guard value.isFinite, value >= 0 else { return (0, 0) }
        var seconds = floor(value)
        var micros = ((value - seconds) * 1_000_000).rounded()
        if micros >= 1_000_000 { micros -= 1_000_000; seconds += 1 }
        guard seconds < Double(UInt32.max) else { return (UInt32.max, 0) }   // pcap's own 2106 limit
        return (UInt32(seconds), UInt32(micros))
    }

    /// One's-complement sum over 16-bit words, as IPv4 header checksums are defined.
    static func internetChecksum(_ header: ArraySlice<UInt8>) -> UInt16 {
        var sum: UInt32 = 0
        var index = header.startIndex
        while index + 1 < header.endIndex {
            let word = UInt16(header[index]) << 8 | UInt16(header[index + 1])
            sum += UInt32(word)
            index += 2
        }
        while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
        return ~UInt16(sum & 0xffff)
    }

    private static func appendBE(_ value: UInt16, to out: inout [UInt8]) {
        out.append(UInt8(value >> 8))
        out.append(UInt8(value & 0xff))
    }

    private static func appendBE(_ value: UInt32, to out: inout [UInt8]) {
        out.append(UInt8(value >> 24))
        out.append(UInt8((value >> 16) & 0xff))
        out.append(UInt8((value >> 8) & 0xff))
        out.append(UInt8(value & 0xff))
    }
}
