import Foundation

/// One captured record opened layer by layer, for the inspector. Anything cut short or unknown is left out rather than
/// guessed.
public enum PacketDecoder {
    public struct Field: Sendable, Hashable {
        public var label: String
        public var value: String
    }

    public struct Layer: Sendable, Hashable, Identifiable {
        public var name: String
        public var fields: [Field]
        public var id: String { name }
    }

    public static func layers(of frame: [UInt8], linkType: UInt32) -> [Layer] {
        var out: [Layer] = []
        var ip = 0
        if linkType == PcapSignals.ethernetLinkType {
            guard frame.count >= 14 else { return [] }
            var type = u16(frame, 12)
            ip = 14
            while type == 0x8100 || type == 0x88a8, ip + 4 <= frame.count {
                type = u16(frame, ip + 2); ip += 4
            }
            out.append(layer("Ethernet", [("Source", mac(frame[6 ..< 12])), ("Destination", mac(frame[0 ..< 6])),
                                          ("Type", String(format: "0x%04x", type))]))
        } else if PcapSignals.nullLinkTypes.contains(linkType) {
            ip = 4
        }
        guard ip < frame.count else { return out }
        switch frame[ip] >> 4 {
        case 4:
            let header = Int(frame[ip] & 0x0f) * 4
            guard header >= 20, ip + header <= frame.count else { return out }
            let proto = Int(frame[ip + 9])
            out.append(layer("Internet Protocol v4", [
                ("Source", frame[ip + 12 ..< ip + 16].map(String.init).joined(separator: ".")),
                ("Destination", frame[ip + 16 ..< ip + 20].map(String.init).joined(separator: ".")),
                ("Header length", "\(header) bytes"), ("Total length", "\(u16(frame, ip + 2))"),
                ("TTL", "\(frame[ip + 8])"), ("Protocol", "\(proto)"),
            ]))
            let total = Int(u16(frame, ip + 2))
            transport(frame, at: ip + header, end: total >= header ? min(frame.count, ip + total) : frame.count, proto: proto, into: &out)
        case 6:
            guard ip + 40 <= frame.count else { return out }
            let next = Int(frame[ip + 6])
            out.append(layer("Internet Protocol v6", [
                ("Source", ipv6(frame[ip + 8 ..< ip + 24])), ("Destination", ipv6(frame[ip + 24 ..< ip + 40])),
                ("Payload length", "\(u16(frame, ip + 4))"), ("Hop limit", "\(frame[ip + 7])"), ("Next header", "\(next)"),
            ]))
            transport(frame, at: ip + 40, end: frame.count, proto: next, into: &out)
        default: break
        }
        return out
    }

    private static func transport(_ f: [UInt8], at p: Int, end: Int, proto: Int, into out: inout [Layer]) {
        switch proto {
        case 6:
            guard p + 20 <= end else { return }
            let header = max(Int(f[p + 12] >> 4) * 4, 20)
            let names = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"]
            let flags = names.indices.filter { f[p + 13] & (1 << $0) != 0 }.map { names[$0] }
            out.append(layer("Transmission Control Protocol", [
                ("Source port", "\(u16(f, p))"), ("Destination port", "\(u16(f, p + 2))"),
                ("Sequence", "\(u32(f, p + 4))"), ("Acknowledgment", "\(u32(f, p + 8))"),
                ("Flags", flags.joined(separator: ", ")), ("Window", "\(u16(f, p + 14))"),
            ]))
            application(f, from: min(p + header, end), end: end, ports: [u16(f, p), u16(f, p + 2)], udp: false, into: &out)
        case 17:
            guard p + 8 <= end else { return }
            out.append(layer("User Datagram Protocol", [
                ("Source port", "\(u16(f, p))"), ("Destination port", "\(u16(f, p + 2))"), ("Length", "\(u16(f, p + 4))"),
            ]))
            application(f, from: p + 8, end: end, ports: [u16(f, p), u16(f, p + 2)], udp: true, into: &out)
        case 1, 58:
            guard p + 2 <= end else { return }
            out.append(layer(proto == 1 ? "ICMP" : "ICMPv6", [
                ("Type", icmpName(f[p], proto == 1 ? "ICMP" : "ICMPv6")), ("Code", "\(f[p + 1])"),
            ]))
        default: break
        }
    }

    private static func application(_ f: [UInt8], from: Int, end: Int, ports: [UInt16], udp: Bool, into out: inout [Layer]) {
        guard from < end, end <= f.count else { return }
        let payload = f[from ..< end]
        if ports.contains(53) || ports.contains(5353) {
            let message = Data(udp ? Array(payload) : Array(payload.dropFirst(2)))
            if let answer = DNSMessage.answers(in: message) {
                out.append(layer("Domain Name System", [("Response for", answer.name)] + answer.addresses.map { ("Address", $0) }))
            } else if let query = DNSMessage.query(in: message) {
                out.append(layer("Domain Name System", [("Query", query.name)]))
            }
            return
        }
        guard !udp else { return }
        if let hello = TlsFingerprint.clientHello(payload) {
            var fields = [("Message", "Client Hello"), ("Version", hello.versionAbbrev)]
            if let sni = hello.sni { fields.append(("Server name", sni)) }
            if !hello.alpnProtocols.isEmpty { fields.append(("ALPN", hello.alpnProtocols.joined(separator: ", "))) }
            fields += [("Cipher suites", "\(hello.ciphers.count)"), ("JA3", hello.ja3)]
            out.append(layer("Transport Layer Security", fields))
        } else if TlsFingerprint.looksLikeTLSRecordHeader(payload) {
            out.append(layer("Transport Layer Security", [("Record", "Encrypted data")]))
        } else if let http = http(payload) {
            out.append(layer("Hypertext Transfer Protocol", [("Line", http.line)] + http.headers.map { ($0.label, $0.value) }))
        }
    }

    /// The first line and headers of an HTTP/1 message that starts this payload.
    static func http(_ payload: ArraySlice<UInt8>) -> (line: String, host: String?, headers: [Field])? {
        let text = String(decoding: payload.prefix(4096), as: UTF8.self)
        guard text.hasPrefix("HTTP/1") || PcapSignals.httpMethods.contains(where: { text.hasPrefix($0) }) else { return nil }
        let lines = text.components(separatedBy: "\r\n")
        guard let first = lines.first, first.contains("HTTP/") else { return nil }
        var headers: [Field] = []
        for line in lines.dropFirst().prefix(40) {
            guard let colon = line.firstIndex(of: ":") else { break }
            headers.append(Field(label: String(line[..<colon]), value: line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)))
        }
        let host = headers.first { $0.label.lowercased() == "host" }?.value
        return (String(first.prefix(300)), host, headers)
    }

    static func icmpName(_ type: UInt8, _ transport: String) -> String {
        let v6 = transport == "ICMPv6"
        return switch (v6, type) {
        case (false, 8), (true, 128): "Echo request"
        case (false, 0), (true, 129): "Echo reply"
        case (false, 3), (true, 1): "Destination unreachable"
        case (false, 11), (true, 3): "Time exceeded"
        case (true, 135): "Neighbor solicitation"
        case (true, 136): "Neighbor advertisement"
        default: "Type \(type)"
        }
    }

    /// Offset, sixteen bytes in hex and the same bytes as text.
    public static func hex(_ bytes: [UInt8], maximum: Int = 4096) -> [String] {
        let shown = bytes.prefix(maximum)
        var lines = stride(from: 0, to: shown.count, by: 16).map { offset in
            let row = shown[offset ..< min(offset + 16, shown.count)]
            let hex = row.map { String(format: "%02x", $0) }.joined(separator: " ")
            let text = String(row.map { (32 ..< 127).contains($0) ? Character(UnicodeScalar($0)) : "." })
            return String(format: "%04x  ", offset) + hex.padding(toLength: 47, withPad: " ", startingAt: 0) + "  " + text
        }
        if bytes.count > maximum { lines.append("\(bytes.count - maximum) more bytes") }
        return lines
    }

    private static func layer(_ name: String, _ fields: [(String, String)]) -> Layer {
        Layer(name: name, fields: fields.map { Field(label: $0.0, value: $0.1) })
    }

    private static func u16(_ f: [UInt8], _ i: Int) -> UInt16 { UInt16(f[i]) << 8 | UInt16(f[i + 1]) }
    private static func u32(_ f: [UInt8], _ i: Int) -> UInt32 { UInt32(u16(f, i)) << 16 | UInt32(u16(f, i + 2)) }
    private static func mac(_ b: ArraySlice<UInt8>) -> String { b.map { String(format: "%02x", $0) }.joined(separator: ":") }
    private static func ipv6(_ b: ArraySlice<UInt8>) -> String {
        let bytes = Array(b)
        return stride(from: 0, to: 16, by: 2).map { String(u16(bytes, $0), radix: 16) }.joined(separator: ":")
    }
}
