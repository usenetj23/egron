import Foundation
import Testing
@testable import EgronCore

// MARK: - Test-side wire bytes

/// The ClientHello records below are hex, not builders: the expected JA3 hashes were produced by
/// Wiretap's reference parser (`backend/capture/parser.py`) over exactly these bytes, so pinning
/// the bytes is what makes the hash a known answer instead of a restatement of my own parser.
private func hex(_ string: String) -> [UInt8] {
    var out: [UInt8] = []
    var index = string.startIndex
    while index < string.endIndex {
        let next = string.index(index, offsetBy: 2)
        out.append(UInt8(string[index ..< next], radix: 16) ?? 0)
        index = next
    }
    return out
}

private func ascii(_ text: String) -> [UInt8] { Array(text.utf8) }

@Suite("TLS ClientHello → JA3 / JA4-lite")
struct TlsFingerprintTests {
    // The hex below was emitted from the same generator that produced the expected hashes:
    // `scratch/ja3/gen3.py` builds these records, `backend/capture/parser.py` (Wiretap, AGPL-3.0-or-later)
    // reads them, and `fixtures.json` carries both sides. Each comment states what the reference
    // parser returned, so a hash here is an external answer rather than a restatement of this
    // parser's own behaviour.

    /// TLS 1.2, SNI `c2.adversary.org`, 2 ciphers, extensions 0/10/11/16, curves x25519+secp256r1.
    static let hello12 = hex("160301006b010000670303aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        + "aaaaaaaaaaaaaaaaaaaaaa000004c02fc03000003b0000001500130000106332"
        + "2e6164766572736172792e6f7267000a00060004001d0017000b000201000010"
        + "000e000c02683208687474702f312e31")
    /// Same as `hello12` without SNI and without ALPN.
    static let helloNoSNI = hex("16030100400100003c0303aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        + "aaaaaaaaaaaaaaaaaaaaaa000004c02fc030000010000a00060004001d001700"
        + "0b00020100")
    /// TLS 1.3: legacy version pinned at 0x0303, supported_versions 0x0304+0x0303, 3 ciphers.
    static let hello13 = hex("1603010087010000830303aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        + "aaaaaaaaaaaaaaaaaaaaaa000006130113031302000055000000150013000010"
        + "63322e6164766572736172792e6f7267000a00080006001d00170018000b0002"
        + "010000100011000f02683302683208687474702f312e31000d00080006040308"
        + "040401002b00050403040303")
    /// `hello12` with GREASE cipher 0x0a0a, extension 0x1a1a and curve 0x2a2a inserted.
    static let helloGrease = hex("16030100730100006f0303aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        + "aaaaaaaaaaaaaaaaaaaaaa000006c02fc0300a0a0000411a1a00000000001500"
        + "1300001063322e6164766572736172792e6f7267000a00080006001d00172a2a"
        + "000b000201000010000e000c02683208687474702f312e31")
    /// SNI carries an IP address (198.51.100.7) rather than a name.
    static let helloIPSNI = hex("1603010067010000630303aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        + "aaaaaaaaaaaaaaaaaaaaaa000004c02fc03000003700000011000f00000c3139"
        + "382e35312e3130302e37000a00060004001d0017000b000201000010000e000c"
        + "02683208687474702f312e31")
    /// ALPN offers the single-character protocol "q"; point formats are 2,0,1.
    static let helloOneCharALPN = hex("16030100630100005f0303aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        + "aaaaaaaaaaaaaaaaaaaaaa000004c02fc0300000330000001500130000106332"
        + "2e6164766572736172792e6f7267000a00060004001d0017000b000403020001"
        + "0010000400020171")
    /// A TLS 1.0 hello: no supported_versions, no supported_groups — the curve field is empty.
    static let helloTLS10 = hex("160301004e0100004a0301aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        + "aaaaaaaaaaaaaaaaaaaaaa000004002f003500001e00000014001200000f6f6c"
        + "642e6578616d706c652e6e6574000b00020100")
    /// ServerHello, TLS 1.2 (no supported_versions) and TLS 1.3 (supported_versions 0x0304).
    static let serverHello12 = hex("160303002c020000280303bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        + "bbbbbbbbbbbbbbbbbbbbbb00c02f000000")
    static let serverHello13 = hex("16030300330200002f0303bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        + "bbbbbbbbbbbbbbbbbbbbbb001303000007002b0003020304")

    // MARK: Known answers, verified against the reference parser

    @Test("The TLS 1.2 ClientHello hashes to the reference JA3, with the field string kept alongside")
    func knownAnswerTLS12() throws {
        let hello = try #require(TlsFingerprint.clientHello(TlsFingerprintTests.hello12))
        #expect(hello.ja3String == "771,49199-49200,0-10-11-16,29-23,0")
        #expect(hello.ja3 == "543aeeb4a8f94c3d9a5ab55233bc0d21")
        #expect(hello.sni == "c2.adversary.org")
        #expect(hello.ciphers == [0xC02F, 0xC030])
        #expect(hello.extensions == [0, 10, 11, 16])
        #expect(hello.curves == [0x001D, 0x0017])
        #expect(hello.pointFormats == [0])
        #expect(hello.alpnProtocols == ["h2", "http/1.1"])
        #expect(hello.version == 0x0303 && hello.versionAbbrev == "12")
        // JA4-lite part 1 is Wiretap's formula; parts 2/3 are the readable SNI label and ALPN.
        #expect(hello.ja4Lite == "t12d0204h2_c2_h2")
    }

    @Test("JA3 fields are decimal values joined by '-', not hex joined by ','")
    func ja3FieldFormatting() {
        let string = TlsFingerprint.ja3String(legacyVersion: 771, ciphers: [49199, 49200],
                                              extensions: [0, 10, 11, 16], curves: [29, 23], pointFormats: [0])
        #expect(string == "771,49199-49200,0-10-11-16,29-23,0")
        #expect(TlsFingerprint.md5Hex(string) == "543aeeb4a8f94c3d9a5ab55233bc0d21")
    }

    @Test("MD5 is the standard digest: the textbook vectors hold")
    func md5Vectors() {
        #expect(TlsFingerprint.md5Hex("") == "d41d8cd98f00b204e9800998ecf8427e")
        #expect(TlsFingerprint.md5Hex("abc") == "900150983cd24fb0d6963f7d28e17f72")
        #expect(TlsFingerprint.md5Hex(String(repeating: "a", count: 64)) == "014842d480b571495a4a0363793f7367")
    }

    @Test("A TLS 1.3 hello reports version 13 from supported_versions while JA3 keeps the legacy 771")
    func tls13Versions() throws {
        let hello = try #require(TlsFingerprint.clientHello(TlsFingerprintTests.hello13))
        #expect(hello.legacyVersion == 0x0303)
        #expect(hello.supportedVersions == [0x0304, 0x0303])
        #expect(hello.version == 0x0304 && hello.versionAbbrev == "13")
        #expect(hello.ja3String == "771,4865-4867-4866,0-10-11-16-13-43,29-23-24,0")
        #expect(hello.ja3 == "080d4ae5e65d1e4b40bef62e7a47c658")
        #expect(hello.signatureAlgorithms == [0x0403, 0x0804, 0x0401])
        #expect(hello.ja4Lite == "t13d0306h3_c2_h3")
    }

    @Test("A TLS 1.0 hello leaves the curve field empty, and JA3 keeps the empty field")
    func legacyVersionAndEmptyField() throws {
        let hello = try #require(TlsFingerprint.clientHello(TlsFingerprintTests.helloTLS10))
        #expect(hello.legacyVersion == 0x0301 && hello.supportedVersions.isEmpty)
        #expect(hello.curves.isEmpty)
        #expect(hello.ja3String == "769,47-53,0-11,,0", "an absent field stays empty between commas")
        #expect(hello.ja3 == "8152cf5d66425fc3e9ecc107c01c46a4")
        #expect(hello.sni == "old.example.net")
        #expect(hello.ja4Lite == "t10d020200_old_000000")
    }

    @Test("GREASE ciphers, extensions and curves are filtered, so the fingerprint stays stable")
    func greaseIsFilteredOut() throws {
        let clean = try #require(TlsFingerprint.clientHello(TlsFingerprintTests.hello12))
        let grease = try #require(TlsFingerprint.clientHello(TlsFingerprintTests.helloGrease))
        #expect(grease.ja3 == clean.ja3, "GREASE must not move JA3")
        #expect(grease.ja4Lite == clean.ja4Lite)
        #expect(grease.ciphers == clean.ciphers)
        #expect(grease.curves == clean.curves)
        #expect(TlsFingerprint.isGREASE(0x1a1a) && TlsFingerprint.isGREASE(0x0a0a) && TlsFingerprint.isGREASE(0x2a2a))
        #expect(!TlsFingerprint.isGREASE(0xc02f))
    }

    @Test("No SNI and no ALPN fall back to the placeholder halves of JA4-lite")
    func absentSNIandALPN() throws {
        let hello = try #require(TlsFingerprint.clientHello(TlsFingerprintTests.helloNoSNI))
        #expect(hello.sni == nil)
        #expect(hello.alpnProtocols.isEmpty)
        #expect(hello.ja3 == "e4b7d22de660762a660917bc575d312a")
        #expect(hello.ja4Lite == "t12i020200_000000000000_000000")
        #expect(hello.extensions == [10, 11])
    }

    @Test("An IP address in SNI switches JA4-lite's flag to `i` and labels part 2 by its first label")
    func ipLiteralSNI() throws {
        let hello = try #require(TlsFingerprint.clientHello(TlsFingerprintTests.helloIPSNI))
        #expect(hello.sni == "198.51.100.7")
        #expect(hello.ja4Lite == "t12i0204h2_198_h2")
        #expect(TlsFingerprint.isIPAddressLiteral("198.51.100.7"))
        #expect(TlsFingerprint.isIPAddressLiteral("[::1]"))
        #expect(!TlsFingerprint.isIPAddressLiteral("c2.adversary.org"))
    }

    @Test("A one-character ALPN name gets the `first + 0` code, so the count columns stay aligned")
    func singleCharacterALPN() throws {
        let hello = try #require(TlsFingerprint.clientHello(TlsFingerprintTests.helloOneCharALPN))
        #expect(hello.alpnProtocols == ["q"])
        #expect(hello.pointFormats == [2, 0, 1])
        #expect(hello.ja3String == "771,49199-49200,0-10-11-16,29-23,2-0-1")
        #expect(hello.ja3 == "25ff1d62ee290867da10be854092c13d")
        #expect(hello.ja4Lite == "t12d0204q0_c2_q")
    }

    // MARK: Refusals — what the parser must not do

    @Test("A ClientHello the capture cut short produces no fingerprint at all")
    func truncatedRecordIsRefused() {
        let cut = Array(TlsFingerprintTests.hello12.prefix(40))
        #expect(TlsFingerprint.clientHello(cut) == nil, "a half record must not yield a confident wrong hash")
        #expect(TlsFingerprint.clientHello([UInt8]()) == nil)
        #expect(TlsFingerprint.clientHello(ascii("GET /index.html HTTP/1.1\r\n")) == nil)
    }

    @Test("A record that is not a ClientHello is refused by type, not misread")
    func wrongHandshakeType() {
        var bytes = TlsFingerprintTests.hello12
        bytes[5] = 0x02                                  // ServerHello masquerading in a ClientHello slot
        #expect(TlsFingerprint.clientHello(bytes) == nil)
        var otherRecord = TlsFingerprintTests.hello12
        otherRecord[0] = 0x17                            // application data
        #expect(TlsFingerprint.clientHello(otherRecord) == nil)
    }

    @Test("A single forged byte cannot make the parser read out of bounds")
    func lyingLengthFieldsAreSafe() {
        var bytes = TlsFingerprintTests.hello12
        bytes[3] = 0xff                                  // record length 65 295, far past the record
        #expect(TlsFingerprint.clientHello(bytes) == nil)
        bytes = TlsFingerprintTests.hello12
        bytes[6] = 0xff                                  // handshake length beyond the record
        #expect(TlsFingerprint.clientHello(bytes) == nil)
        for probe in stride(from: 0, to: TlsFingerprintTests.hello12.count, by: 7) {
            var mutant = TlsFingerprintTests.hello12
            mutant[probe] = 0xff
            _ = TlsFingerprint.clientHello(mutant)       // must return, never trap
        }
    }

    // MARK: ServerHello

    @Test("ServerHello version: TLS 1.3 comes from supported_versions, 1.2 from the legacy field")
    func serverHelloVersions() {
        // Not reference answers: Wiretap's `parse_tls_client_hello` refuses anything that is not
        // handshake type 1, so these two records only pin down this parser's own reading of the
        // version fields it documents.
        #expect(TlsFingerprint.serverHelloVersion(TlsFingerprintTests.serverHello13) == 0x0304)
        #expect(TlsFingerprint.serverHelloVersion(TlsFingerprintTests.serverHello12) == 0x0303)
        #expect(TlsFingerprint.serverHelloVersion(TlsFingerprintTests.hello12) == nil, "a ClientHello is not a ServerHello")
        #expect(TlsFingerprint.serverHelloVersion(ascii("hello")) == nil)
        #expect(TlsFingerprint.serverHelloVersion(Array(TlsFingerprintTests.serverHello13.prefix(12))) == nil)
    }

    // MARK: Cross-checks against the reference values

    @Test("JA4-lite's first segment is exactly Wiretap's JA4_a, so the two tools agree on half the string")
    func ja4FirstSegmentMatchesReference() throws {
        // Values in the right column are `parse_tls_client_hello`'s JA4 first segment for the
        // record on the left, taken from the same run that produced the JA3 hashes.
        let references: [([UInt8], String)] = [
            (TlsFingerprintTests.hello12, "t12d0204h2"),
            (TlsFingerprintTests.helloNoSNI, "t12i020200"),
            (TlsFingerprintTests.hello13, "t13d0306h3"),
            (TlsFingerprintTests.helloGrease, "t12d0204h2"),
            (TlsFingerprintTests.helloIPSNI, "t12i0204h2"),
            (TlsFingerprintTests.helloOneCharALPN, "t12d0204q0"),
            (TlsFingerprintTests.helloTLS10, "t10d020200"),
        ]
        for (record, reference) in references {
            let hello = try #require(TlsFingerprint.clientHello(record))
            #expect(String(hello.ja4Lite.split(separator: "_").first!) == reference)
        }
    }

    // MARK: Small helpers

    @Test("Version tags and ALPN codes follow Wiretap's mapping; unknown versions are \"00\", not invented")
    func versionAndALPNCodes() {
        #expect(TlsFingerprint.versionAbbrev(0x0304) == "13")
        #expect(TlsFingerprint.versionAbbrev(0x0303) == "12")
        #expect(TlsFingerprint.versionAbbrev(0x0300) == "s3")
        #expect(TlsFingerprint.versionAbbrev(0x0305) == "00")
        #expect(TlsFingerprint.alpnCode("h2") == "h2")
        #expect(TlsFingerprint.alpnCode("http/1.1") == "h1")
        #expect(TlsFingerprint.alpnCode("q") == "q0")
        #expect(TlsFingerprint.alpnCode(nil) == "00")
        #expect(TlsFingerprint.looksLikeTLSRecord(ascii("\u{16}\u{03}\u{01}")) == true)
        #expect(TlsFingerprint.looksLikeTLSRecord(ascii("\u{17}\u{03}\u{01}")) == false)
    }
}
