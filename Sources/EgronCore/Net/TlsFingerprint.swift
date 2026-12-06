import CryptoKit
import Foundation

// MARK: - Parsed handshake

/// A TLS ClientHello reduced to exactly the fields JA3 and JA4-lite are computed from.
///
/// Produced by `TlsFingerprint.clientHello(_:)`; every field is what the wire said, with
/// RFC 8701 GREASE values removed (they change every session and would make the fingerprint
/// useless, which is precisely their purpose).
public struct TlsClientHello: Sendable, Hashable {
    /// The `legacy_version` field of the ClientHello body. JA3 hashes **this** number, not the
    /// highest version offered, because that is what every published JA3 table was built from.
    public let legacyVersion: UInt16
    /// Contents of the `supported_versions` (43) extension, GREASE-filtered. Empty for ≤ TLS 1.2.
    public let supportedVersions: [UInt16]
    /// Cipher suites in the order the client sent them, GREASE-filtered. JA3 keeps that order.
    public let ciphers: [UInt16]
    /// Extension type numbers in wire order, GREASE-filtered.
    public let extensions: [UInt16]
    /// `supported_groups` (10) values, GREASE-filtered.
    public let curves: [UInt16]
    /// `ec_point_formats` (11) values.
    public let pointFormats: [UInt8]
    /// `signature_algorithms` (13) pairs, GREASE-filtered. Not used by JA3 or by JA4-lite here —
    /// kept because a future full-JA4 `b` half needs it, and because it is cheap to carry.
    public let signatureAlgorithms: [UInt16]
    /// `protocol_names` from the ALPN (16) extension, first one first.
    public let alpnProtocols: [String]
    /// The `host_name` of the server_name (0) extension — the only one Egron reads.
    public let sni: String?
    /// The unhashed JA3 field string, kept because a hash alone cannot be debugged.
    public let ja3String: String
    /// JA3: MD5 hex of `ja3String`. MD5 is the identifier the public C2 tables use; see
    /// `TlsFingerprint.md5Hex` for why that is not a security decision.
    public let ja3: String

    public init(legacyVersion: UInt16, supportedVersions: [UInt16], ciphers: [UInt16],
                extensions: [UInt16], curves: [UInt16], pointFormats: [UInt8],
                signatureAlgorithms: [UInt16], alpnProtocols: [String], sni: String?,
                ja3String: String, ja3: String) {
        self.legacyVersion = legacyVersion; self.supportedVersions = supportedVersions
        self.ciphers = ciphers; self.extensions = extensions; self.curves = curves
        self.pointFormats = pointFormats; self.signatureAlgorithms = signatureAlgorithms
        self.alpnProtocols = alpnProtocols; self.sni = sni
        self.ja3String = ja3String; self.ja3 = ja3
    }

    /// Egron's JA4-lite — see `TlsFingerprint.ja4Lite(_:)` for what it is and is not.
    /// Computed rather than stored so the parser never has to build the value twice.
    public var ja4Lite: String { TlsFingerprint.ja4Lite(self) }

    /// The highest version the client actually offers: `supported_versions` overrides the
    /// legacy field, which TLS 1.3 clients pin at 0x0303 for middlebox compatibility.
    public var version: UInt16 { supportedVersions.max() ?? legacyVersion }

    /// Two-character version tag used by JA4-lite ("13", "12", "10", "s3", "00").
    public var versionAbbrev: String { TlsFingerprint.versionAbbrev(version) }

    /// JA4's two-character ALPN code: first char + last char of the first protocol
    /// ("h2" → "h2", "http/1.1" → "h1"), first char + "0" for a one-character protocol,
    /// "00" when ALPN is absent. Wiretap's parser uses the same rule.
    public var alpnCode: String { TlsFingerprint.alpnCode(alpnProtocols.first) }
}

// MARK: - Parser

/// Parses one TLS record out of a packet payload and computes the JA3 / JA4-lite
/// fingerprints — the payload-side half of Egron's detection, which the network extension
/// can never do because it sees flow metadata only. This runs on pcap bytes instead.
///
/// Ported from Wiretap `backend/capture/parser.py::parse_tls_client_hello` (AGPL-3.0-or-later, Wiretap
/// project), so the JA3 values here are comparable with that project's shipped C2 table. The
/// field offsets — including RFC 6066's 2-byte `host_name` length inside the 2-byte ServerNameList —
/// were checked by running that parser over the fixtures in `TlsFingerprintTests`.
///
/// Two deliberate deviations, both verified against that parser:
///
/// * **A truncated record yields no fingerprint instead of a partial one.** Every length field
///   must fit inside the captured bytes. Wiretap clamps them, which turns a snaplen-cut
///   ClientHello into a confidently wrong hash — and that hash gets looked up against a C2
///   table, so a wrong one is worse than none.
/// * **JA4's second and third parts are readable, not hashed** — see `ja4Lite(_:)`, which says
///   plainly that the result is not FoxIO JA4.
///
/// Not parsed, honestly: SSLv2-style hellos (the record version gate rejects them), ClientHellos
/// split across TCP segments (single-segment assumption, as in Wiretap), and everything after
/// the ServerHello — TLS 1.3 application data is encrypted and stays opaque.
public enum TlsFingerprint {
    // MARK: Public entry points

    /// `nil` unless the payload starts with a complete, well-formed TLS ClientHello record.
    public static func clientHello(_ payload: ArraySlice<UInt8>) -> TlsClientHello? {
        guard var record = boundedRecord(payload, expecting: 0x16) else { return nil }
        guard let handshakeType = record.u8(), handshakeType == 0x01,
              let handshakeLength = record.u24(),
              let helloBody = record.take(Int(handshakeLength)) else { return nil }

        var helloReader = Reader(helloBody)
        guard let legacyVersion = helloReader.u16(),
              // The 32-byte hello random is not used by any fingerprint; skip it by reading it
              // so a short record fails here rather than silently mis-aligning the fields.
              helloReader.take(32) != nil,
              let sessionIDLength = helloReader.u8(), helloReader.skip(Int(sessionIDLength)),
              // A legacy SSLv2 ClientHello has no session-id octet and no cipher list in this
              // shape; the bounds checks above simply fail on it, which is the honest answer.
              let cipherLength = helloReader.u16(), cipherLength % 2 == 0,
              let cipherBytes = helloReader.take(Int(cipherLength)),
              let compressionLength = helloReader.u8(), helloReader.skip(Int(compressionLength)),
              let extensionsLength = helloReader.u16(),
              let extensionBytes = helloReader.take(Int(extensionsLength)) else { return nil }

        let ciphers = u16List(cipherBytes, greaseFiltered: true)

        var extensions: [UInt16] = []
        var curves: [UInt16] = []
        var pointFormats: [UInt8] = []
        var signatureAlgorithms: [UInt16] = []
        var supportedVersions: [UInt16] = []
        var alpnProtocols: [String] = []
        var sni: String?

        var extensionReader = Reader(extensionBytes)
        while let type = extensionReader.u16(),
              let length = extensionReader.u16(),
              let data = extensionReader.take(Int(length)) {
            if !isGREASE(Int(type)) { extensions.append(type) }
            switch Int(type) {
            case 0:   sni = sni ?? serverName(data)                    // server_name
            case 10:  curves = u16List(lengthPrefixed(data, width: 2), greaseFiltered: true)  // supported_groups
            case 11:  pointFormats = u8List(lengthPrefixed(data, width: 1))                   // ec_point_formats
            case 16:  alpnProtocols = protocolNames(data)                            // ALPN
            case 13:  signatureAlgorithms = u16List(lengthPrefixed(data, width: 2), greaseFiltered: true)
            case 43:  supportedVersions = u16List(lengthPrefixed(data, width: 1), greaseFiltered: true)
            default:  break                                            // everything else: counted, not read
            }
        }

        let ja3String = ja3String(legacyVersion: legacyVersion, ciphers: ciphers, extensions: extensions,
                                  curves: curves, pointFormats: pointFormats)
        return TlsClientHello(legacyVersion: legacyVersion, supportedVersions: supportedVersions,
                              ciphers: ciphers, extensions: extensions, curves: curves,
                              pointFormats: pointFormats, signatureAlgorithms: signatureAlgorithms,
                              alpnProtocols: alpnProtocols, sni: sni,
                              ja3String: ja3String, ja3: md5Hex(ja3String))
    }

    /// `[UInt8]` convenience so callers holding an array need not slice it first.
    public static func clientHello(_ payload: [UInt8]) -> TlsClientHello? {
        clientHello(payload[0 ..< payload.count])
    }

    /// Cheap gate used before any parsing: a TLS record starts `0x16 0x03`.
    /// Wiretap's parser uses the same two-byte test, so the two agree on what is TLS.
    public static func looksLikeTLSRecord(_ payload: ArraySlice<UInt8>) -> Bool {
        payload.count >= 2 && payload[payload.startIndex] == 0x16 && payload[payload.startIndex + 1] == 0x03
    }

    /// Any TLS record header: content type 20...23 (ChangeCipherSpec, alert, handshake,
    /// application data) followed by major version 3. Used to keep encrypted records out of the
    /// cleartext rules; `looksLikeTLSRecord` stays the narrower handshake gate.
    public static func looksLikeTLSRecordHeader(_ payload: ArraySlice<UInt8>) -> Bool {
        payload.count >= 2 && (0x14 ... 0x17).contains(payload[payload.startIndex])
            && payload[payload.startIndex + 1] == 0x03
    }

    /// `[UInt8]` convenience, as for `clientHello`.
    public static func looksLikeTLSRecord(_ payload: [UInt8]) -> Bool {
        looksLikeTLSRecord(payload[0 ..< payload.count])
    }

    /// `[UInt8]` convenience, as for `clientHello`.
    public static func serverHelloVersion(_ payload: [UInt8]) -> UInt16? {
        serverHelloVersion(payload[0 ..< payload.count])
    }

    /// The version a ServerHello settles on: `supported_versions` when present (TLS 1.3 pins the
    /// legacy field at 0x0303), otherwise the legacy field. `nil` for anything that is not a
    /// complete ServerHello — including TLS 1.3 traffic past the handshake, which is opaque.
    public static func serverHelloVersion(_ payload: ArraySlice<UInt8>) -> UInt16? {
        guard var record = boundedRecord(payload, expecting: 0x16) else { return nil }
        guard let handshakeType = record.u8(), handshakeType == 0x02,
              let handshakeLength = record.u24(),
              let body = record.take(Int(handshakeLength)) else { return nil }
        var r = Reader(body)
        guard let legacyVersion = r.u16(), r.take(32) != nil,
              let sessionIDLength = r.u8(), r.skip(Int(sessionIDLength)),
              r.u16() != nil,                                   // chosen cipher suite, unused
              let compressionLength = r.u8(), r.skip(Int(compressionLength)),
              let extensionsLength = r.u16(),
              let extensionBytes = r.take(Int(extensionsLength)) else { return nil }

        var extensionReader = Reader(extensionBytes)
        while let type = extensionReader.u16(),
              let length = extensionReader.u16(),
              let data = extensionReader.take(Int(length)) {
            if Int(type) == 43, let first = u16List(lengthPrefixed(data, width: 1), greaseFiltered: true).first {
                return first
            }
        }
        return legacyVersion
    }

    // MARK: Fingerprint strings

    /// JA3's field string: `version,ciphers,extensions,curves,point-formats`, each field a
    /// `-`-joined list of **decimal** values in wire order.
    ///
    /// The parent-facing spec note in this task said "4-digit hex joined by `,`" — that is not
    /// JA3. The shipped C2 table's hashes come from public OSINT produced by JA3-conformant
    /// tooling (and Wiretap's own parser uses this exact decimal/`-` form), so decimal is what
    /// makes lookups hit. Known answer: the string
    /// `771,49199-49200,0-10-11-16,29-23,0` hashes to `543aeeb4a8f94c3d9a5ab55233bc0d21`,
    /// which Wiretap's reference parser produces for the same ClientHello.
    public static func ja3String(legacyVersion: UInt16, ciphers: [UInt16], extensions: [UInt16],
                                 curves: [UInt16], pointFormats: [UInt8]) -> String {
        "\(legacyVersion),\(decimal(ciphers)),\(decimal(extensions)),\(decimal(curves)),\(decimal(pointFormats))"
    }

    /// MD5 hex, lowercase.
    ///
    /// JA3 mandates MD5 as an *identifier*, not as a security control: nothing here is being
    /// authenticated. Foundation's `CC_MD5` is deprecated in the macOS SDK, so this goes through
    /// CryptoKit's `Insecure.MD5` rather than hand-rolled crypto that would have to be reviewed.
    public static func md5Hex(_ text: String) -> String {
        Insecure.MD5.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// Placeholder for "no SNI" in JA4-lite's second part (12 characters, to keep the field width
    /// of a real JA4 hash so dashboards column-align).
    public static let noSNIPlaceholder = "000000000000"
    /// Placeholder for "no ALPN" in the third part.
    public static let noALPNPlaceholder = "000000"
    /// Longest SNI label kept in the second part.
    public static let maxSNILabel = 12
    /// Longest ALPN name kept in the third part.
    public static let maxALPNPrefix = 6

    /// Egron's **JA4-lite**: `t<ver><sniFlag><cipherCount><extCount><alpnCode>_<sniLabel>_<alpnPrefix>`.
    ///
    /// Part 1 is Wiretap's JA4 first part verbatim (`t` + version tag + `d`/`i` SNI flag +
    /// 2-digit cipher count + 2-digit extension count + 2-char ALPN code). Parts 2 and 3 are
    /// readable, not hashed: the first SNI label (or `000000000000`) and the first six characters
    /// of the first ALPN protocol (or `000000`).
    ///
    /// **This is not FoxIO JA4.** Full JA4's second and third parts are SHA-256 halves over the
    /// extension/signature lists, so a third-party JA4 table will never match this string. It is
    /// honest as a stable, human-readable label for one capture, and it is what the shipped
    /// `C2Fingerprints` table indexes today (that table currently carries JA3 values only, so a
    /// JA4 lookup simply never hits).
    public static func ja4Lite(_ hello: TlsClientHello) -> String {
        let sniFlag = hello.sni.map { isIPAddressLiteral($0) ? "i" : "d" } ?? "i"
        let cipherCount = String(format: "%02d", min(hello.ciphers.count, 99))
        let extensionCount = String(format: "%02d", min(hello.extensions.count, 99))
        let part1 = "t\(hello.versionAbbrev)\(sniFlag)\(cipherCount)\(extensionCount)\(hello.alpnCode)"

        let sniLabel = hello.sni.flatMap { name in
            name.split(separator: ".").first.map { String($0).lowercased() }
        } ?? noSNIPlaceholder
        let alpnPrefix = hello.alpnProtocols.first.map { proto in
            String(proto.lowercased().replacingOccurrences(of: ".", with: "-").prefix(maxALPNPrefix))
        } ?? noALPNPlaceholder
        return "\(part1)_\(sniLabel.prefix(maxSNILabel))_\(alpnPrefix)"
    }

    /// RFC 8701 GREASE: `0x?a?a` with equal bytes. Filtered out of every fingerprint field.
    public static func isGREASE(_ value: Int) -> Bool {
        (value & 0x0F0F) == 0x0A0A && ((value >> 8) & 0xFF) == (value & 0xFF)
    }

    /// Two-character version tag, Wiretap's mapping; unknown versions become "00" rather than
    /// inventing a label for a draft version.
    public static func versionAbbrev(_ version: UInt16) -> String {
        switch version {
        case 0x0304: "13"; case 0x0303: "12"; case 0x0302: "11"; case 0x0301: "10"; case 0x0300: "s3"
        default: "00"
        }
    }

    /// JA4's ALPN code (see `TlsClientHello.alpnCode`).
    public static func alpnCode(_ firstProtocol: String?) -> String {
        guard let proto = firstProtocol, let first = proto.first else { return "00" }
        guard proto.count >= 2 else { return "\(first)0" }
        return "\(first)\(proto.last!)"
    }

    /// True when the SNI is a dotted address rather than a name — Wiretap's JA4 `i` flag rule
    /// (an IP in SNI means the client is not naming a host, which is itself unusual).
    public static func isIPAddressLiteral(_ sni: String) -> Bool {
        IPAddress(sni.trimmingCharacters(in: .whitespaces).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))) != nil
    }

    // MARK: - Reading primitives

    /// Forward-only, bounds-checked reader. Every read fails instead of running past the slice,
    /// which is the whole reason this parser can be trusted on hostile pcap bytes.
    private struct Reader {
        let bytes: ArraySlice<UInt8>
        var at: Int

        init(_ slice: ArraySlice<UInt8>) { bytes = slice; at = slice.startIndex }
        var remaining: Int { bytes.endIndex - at }

        mutating func u8() -> UInt8? {
            guard remaining >= 1 else { return nil }
            defer { at += 1 }
            return bytes[at]
        }

        mutating func u16() -> UInt16? {
            guard remaining >= 2 else { return nil }
            defer { at += 2 }
            return (UInt16(bytes[at]) << 8) | UInt16(bytes[at + 1])
        }

        mutating func u24() -> UInt32? {
            guard remaining >= 3 else { return nil }
            defer { at += 3 }
            return (UInt32(bytes[at]) << 16) | (UInt32(bytes[at + 1]) << 8) | UInt32(bytes[at + 2])
        }

        mutating func take(_ count: Int) -> ArraySlice<UInt8>? {
            guard count >= 0, remaining >= count else { return nil }
            defer { at += count }
            return bytes[at ..< (at + count)]
        }

        @discardableResult
        mutating func skip(_ count: Int) -> Bool {
            guard count >= 0, remaining >= count else { return false }
            at += count
            return true
        }
    }

    /// Steps over the 5-byte TLS record header and returns the record body, or `nil` when the
    /// record does not start with `type`/`0x03xx` or the capture cut it short.
    private static func boundedRecord(_ payload: ArraySlice<UInt8>, expecting type: UInt8) -> Reader? {
        var probe = Reader(payload)
        guard let recordType = probe.u8(), recordType == type,
              let recordVersion = probe.u16(), recordVersion >> 8 == 3,
              let recordLength = probe.u16(),
              probe.remaining >= Int(recordLength) else { return nil }
        return Reader(probe.take(Int(recordLength))!)
    }

    /// The body of a length-prefixed sub-block. `width` is 2 for `supported_groups`,
    /// `signature_algorithms`, ALPN and the ServerNameList, and 1 for `ec_point_formats` and
    /// `supported_versions` — RFC 8446 §4.4.1.1 uses a one-octet length for those two, and reading
    /// them as two octets mis-aligns the whole field (a 2-byte read of `01 00` asks for 256 bytes
    /// and yields nothing). A lying length yields an **empty** block: an untrustworthy field is
    /// reported as absent rather than filled with borrowed bytes.
    private static func lengthPrefixed(_ data: ArraySlice<UInt8>, width: Int) -> ArraySlice<UInt8> {
        var r = Reader(data)
        let length: Int?
        switch width {
        case 1: length = r.u8().map(Int.init)
        case 2: length = r.u16().map(Int.init)
        default: length = nil
        }
        guard let length, let block = r.take(length) else { return data[data.startIndex ..< data.startIndex] }
        return block
    }

    private static func u16List(_ block: ArraySlice<UInt8>, greaseFiltered: Bool) -> [UInt16] {
        var r = Reader(block)
        var out: [UInt16] = []
        while let value = r.u16() {
            if greaseFiltered && isGREASE(Int(value)) { continue }
            out.append(value)
        }
        return out
    }

    private static func u8List(_ block: ArraySlice<UInt8>) -> [UInt8] {
        var r = Reader(block)
        var out: [UInt8] = []
        while let value = r.u8() { out.append(value) }
        return out
    }

    /// RFC 6066 ServerNameList: 2-byte list length, then entries of
    /// `name_type(1) + host_name_length(2) + host_name`. Only `host_name` (0) is read; the first
    /// one wins. Same layout Wiretap's parser reads (`edata[2] == 0`, length at `edata[3:5]`),
    /// verified against it on the fixtures in `TlsFingerprintTests`.
    private static func serverName(_ data: ArraySlice<UInt8>) -> String? {
        var entries = Reader(lengthPrefixed(data, width: 2))
        while let nameType = entries.u8(), let length = entries.u16(), let name = entries.take(Int(length)) {
            if Int(nameType) == 0, !name.isEmpty {
                // SNI arrives IDNA-encoded on the wire. Decoding it to Unicode here would add a
                // dependency for a case Egron's tables never match anyway, so the ASCII form is
                // reported as-is.
                return String(decoding: name, as: UTF8.self)
            }
        }
        return nil
    }

    /// ALPN: 2-byte list length, then `len(1) + name`. Names are kept in preference order.
    private static func protocolNames(_ data: ArraySlice<UInt8>) -> [String] {
        var r = Reader(lengthPrefixed(data, width: 2))
        var out: [String] = []
        while let length = r.u8(), let name = r.take(Int(length)), length > 0 {
            out.append(String(decoding: name, as: UTF8.self))
        }
        return out
    }

    private static func decimal<T: BinaryInteger>(_ values: [T]) -> String {
        values.map { String($0) }.joined(separator: "-")
    }
}
