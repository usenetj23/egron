import Foundation

// MARK: - Profile shape

/// One shipped C2 TLS-fingerprint profile. Every field is copied verbatim from Wiretap's
/// `backend/detection/c2_fingerprints.json` (see the attribution on `C2Fingerprints`), including
/// the provenance text, so a reader can tell where a hit came from instead of trusting a hash.
public struct C2Profile: Sendable, Hashable {
    public let name: String
    /// The framework the profile is attributed to ("Cobalt Strike", "Sliver", …).
    public let framework: String
    /// Wiretap's taxonomy word, currently `botnet_cc` for every profile.
    public let threatType: String
    /// MD5 hex JA3, lowercase, or `nil` when the entry only pins a JA4.
    public let ja3: String?
    /// `nil` for every profile shipped today: the reference table populates JA4 only once
    /// authentic implant captures are published, and inventing hashes would be fiction.
    public let ja4: String?
    /// The reference's own confidence percentage — its judgement of how exclusive the fingerprint
    /// is, not a probability that this specific connection is malicious.
    public let confidence: Int
    /// Severity word as the table spells it ("critical"); map with `alertSeverity` rather than
    /// comparing strings at the call site.
    public let severity: String
    public let source: String
    public let provenance: String
    public let description: String

    public init(name: String, framework: String, threatType: String, ja3: String?, ja4: String?,
                confidence: Int, severity: String, source: String, provenance: String, description: String) {
        self.name = name; self.framework = framework; self.threatType = threatType
        self.ja3 = ja3; self.ja4 = ja4; self.confidence = confidence; self.severity = severity
        self.source = source; self.provenance = provenance; self.description = description
    }

    /// Bridge to Egron's severity ladder. `nil` when the table uses a word Egron does not model —
    /// honest about an unmapped value instead of silently downgrading it to `.info`.
    public var alertSeverity: AlertSeverity? { AlertSeverity(rawValue: severity) }
}

/// A table hit: which profile matched and by which half of the fingerprint.
public struct C2Hit: Sendable, Hashable {
    public enum MatchedBy: String, Sendable, Hashable { case ja3, ja4 }

    public let profile: C2Profile
    public let matchedBy: MatchedBy

    public init(profile: C2Profile, matchedBy: MatchedBy) {
        self.profile = profile; self.matchedBy = matchedBy
    }

    public var name: String { profile.name }
    public var framework: String { profile.framework }
    public var confidence: Int { profile.confidence }
    public var severity: String { profile.severity }
    public var description: String { profile.description }
}

// MARK: - Index

/// Case-insensitive hash index over a profile list.
///
/// The shipped table is indexed once (`C2Fingerprints.index`); building an index over a different
/// list is what lets a caller — or a test — exercise exactly the matching rules `lookup` documents
/// against a table of its own. `PcapSignals.scan` takes one for that reason: no pcap fixture can be
/// crafted to hash to a real-world OSINT JA3 (MD5 is not invertible), so the only honest way to
/// test the parser → table → signal pipeline end to end is a profile built from a hello the test
/// itself can parse.
public struct C2Index: Sendable {
    private let byJA3: [String: C2Profile]
    private let byJA4: [String: C2Profile]

    public init(profiles: [C2Profile]) {
        byJA3 = Dictionary(profiles.compactMap { profile in profile.ja3.map { ($0.lowercased(), profile) } },
                           uniquingKeysWith: { first, _ in first })
        byJA4 = Dictionary(profiles.compactMap { profile in profile.ja4.map { ($0.lowercased(), profile) } },
                           uniquingKeysWith: { first, _ in first })
    }

    /// Same order and matching rules as `C2Fingerprints.lookup`: JA3 wins when both would hit.
    public func lookup(ja3: String?, ja4: String?) -> C2Hit? {
        if let ja3 {
            let key = ja3.trimmingCharacters(in: .whitespaces).lowercased()
            if let profile = byJA3[key] { return C2Hit(profile: profile, matchedBy: .ja3) }
        }
        if let ja4 {
            let key = ja4.trimmingCharacters(in: .whitespaces).lowercased()
            if let profile = byJA4[key] { return C2Hit(profile: profile, matchedBy: .ja4) }
        }
        return nil
    }

    public var ja3ProfileCount: Int { byJA3.count }
    public var ja4ProfileCount: Int { byJA4.count }
}

// MARK: - Table

/// Passive TLS ClientHello → C2 framework lookup.
///
/// The values are copied programmatically (not retyped) from
/// Wiretap `backend/detection/c2_fingerprints.json` — **CC0-1.0, Wiretap project** (the file's own
/// `license` field reads "Public Domain / CC0 / Apache-2.0"; it is a public-OSINT compilation with
/// per-entry `source`/`provenance` notes, which are preserved below). The surrounding Swift is
/// Egron's own AGPL-3 code.
///
/// A static dictionary, deliberately not a downloaded feed: Egron's network extension is sandboxed
/// and this table's whole point is that it works with the network off. Refreshing it means editing
/// this file — keep `tableVersion` and `tableUpdatedUTC` honest when you do.
///
/// What this is **not**: a verdict. Every entry is a default profile of a framework whose operators
/// can and do change it, and legitimate tools occasionally share a stock TLS stack with an implant.
/// The `confidence` numbers are the reference's own estimate of how exclusive each fingerprint is.
public enum C2Fingerprints {
    public static let tableVersion = "1.0"
    /// Timestamp of the reference table these values came from.
    public static let tableUpdatedUTC = "2026-11-08T14:50:00Z"

    /// The shipped profiles, in reference order.
    public static let profiles: [C2Profile] = [
        C2Profile(name: "Cobalt Strike Beacon (Default)", framework: "Cobalt Strike", threatType: "botnet_cc", ja3: "a0e9f5d64349fb13191bc781f81f42e1", ja4: nil,
                    confidence: 95, severity: "critical", source: "Fox-IT Cobalt Strike C2 research / Salesforce JA3 repository / abuse.ch",
                    provenance: "Public OSINT (Fox-IT C2 tracking & Salesforce JA3 community)",
                    description: "Cobalt Strike default malleable HTTPS beacon profile"),
        C2Profile(name: "Cobalt Strike Beacon (Malleable Cloudflare/Amazon)", framework: "Cobalt Strike", threatType: "botnet_cc", ja3: "72a589da586844d7f0818ce684948eea", ja4: nil,
                    confidence: 90, severity: "critical", source: "Mandiant Threat Intelligence C2 reports / abuse.ch",
                    provenance: "Public OSINT (Mandiant APT tracking)",
                    description: "Cobalt Strike malleable C2 profile mimicking common CDN TLS parameters"),
        C2Profile(name: "Cobalt Strike Java HTTPS Stager", framework: "Cobalt Strike", threatType: "botnet_cc", ja3: "b32309a26951912be7dba376398aaa3b", ja4: nil,
                    confidence: 90, severity: "critical", source: "Fox-IT Cobalt Strike C2 research / Salesforce JA3 repository",
                    provenance: "Public OSINT (Salesforce JA3 community)",
                    description: "Cobalt Strike Java-based stager / beacon ClientHello"),
        C2Profile(name: "Cobalt Strike WinINet Client", framework: "Cobalt Strike", threatType: "botnet_cc", ja3: "1cfa8a2308cf22529cb6ccad3b2be5c1", ja4: nil,
                    confidence: 85, severity: "critical", source: "JPCERT/CC Cobalt Strike analysis & Indicators",
                    provenance: "Public OSINT (JPCERT/CC technical report)",
                    description: "Cobalt Strike beacon running over WinINet transport"),
        C2Profile(name: "Sliver C2 Go crypto/tls Default", framework: "Sliver", threatType: "botnet_cc", ja3: "857e4e1124b89b4391e605d8f3ec1bf7", ja4: nil,
                    confidence: 90, severity: "critical", source: "BishopFox Sliver C2 documentation & abuse.ch telemetry",
                    provenance: "Public OSINT (BishopFox Sliver open-source release)",
                    description: "Sliver C2 framework default Go crypto/tls ClientHello profile"),
        C2Profile(name: "Sliver C2 mTLS Implant", framework: "Sliver", threatType: "botnet_cc", ja3: "3eb7e099a80e15264b1842831f13b567", ja4: nil,
                    confidence: 95, severity: "critical", source: "BishopFox Sliver C2 mutual TLS telemetry",
                    provenance: "Public OSINT (Sliver mTLS listener default)",
                    description: "Sliver C2 mutual-TLS (mTLS) listener connection profile"),
        C2Profile(name: "Havoc C2 Demon Agent", framework: "Havoc", threatType: "botnet_cc", ja3: "6525167667d4f9b4fb9b4c0b46487e8e", ja4: nil,
                    confidence: 95, severity: "critical", source: "Sekoia.io Threat Intelligence Havoc C2 analysis",
                    provenance: "Public OSINT (Sekoia.io C2 research)",
                    description: "Havoc C2 Demon agent default ClientHello fingerprint"),
        C2Profile(name: "Mythic C2 Agent Profile", framework: "Mythic", threatType: "botnet_cc", ja3: "24b455b55239a5893a743c3a9366e435", ja4: nil,
                    confidence: 90, severity: "critical", source: "Mythic C2 open-source agent documentation",
                    provenance: "Public OSINT (Mythic framework agent profiles)",
                    description: "Mythic C2 agent standard HTTPS payload egress profile"),
        C2Profile(name: "Metasploit Meterpreter reverse_https", framework: "Metasploit", threatType: "botnet_cc", ja3: "e7d705a3286e19ea42f587b344ee6865", ja4: nil,
                    confidence: 95, severity: "critical", source: "Salesforce JA3 repository / SANS Internet Storm Center",
                    provenance: "Public OSINT (Salesforce JA3 community database)",
                    description: "Metasploit Meterpreter reverse_https default stager ClientHello"),
        C2Profile(name: "Metasploit Windows HTTPS Stager", framework: "Metasploit", threatType: "botnet_cc", ja3: "51c64c77e60f3980eea90869b68c58a8", ja4: nil,
                    confidence: 90, severity: "critical", source: "Salesforce JA3 repository",
                    provenance: "Public OSINT (Salesforce JA3 community database)",
                    description: "Metasploit legacy Windows HTTPS stager ClientHello"),
        C2Profile(name: "AsyncRAT / QuasarRAT C2 Client", framework: "AsyncRAT", threatType: "botnet_cc", ja3: "0cce74b019b5bfb18861f10d73809618", ja4: nil,
                    confidence: 90, severity: "critical", source: "abuse.ch MalwareBazaar / ThreatFox C2 indicator reports",
                    provenance: "Public OSINT (abuse.ch threat feed)",
                    description: "AsyncRAT / QuasarRAT .NET SslStream default ClientHello"),
        C2Profile(name: "PoshC2 Agent Profile", framework: "PoshC2", threatType: "botnet_cc", ja3: "595bf7c83f9829f00a0e98031d2ccbf6", ja4: nil,
                    confidence: 90, severity: "critical", source: "Nettitude PoshC2 documentation & research",
                    provenance: "Public OSINT (Nettitude open-source research)",
                    description: "PoshC2 PowerShell / C# implant egress profile"),
        C2Profile(name: "Brute Ratel C4 Badger", framework: "Brute Ratel", threatType: "botnet_cc", ja3: "d860d5e1ff7b30f3ab71df27f6daec98", ja4: nil,
                    confidence: 95, severity: "critical", source: "Palo Alto Networks Unit 42 Brute Ratel C4 analysis",
                    provenance: "Public OSINT (Palo Alto Unit 42 research)",
                    description: "Brute Ratel C4 badger payload default HTTPS egress profile"),
    ]

    /// Case-insensitive lookup against the shipped table, JA3 first — the same order and matching
    /// rules as Wiretap's `lookup_c2`. Both arguments are optional so a caller that only has one
    /// half of the fingerprint can still ask.
    public static func lookup(ja3: String?, ja4: String?) -> C2Hit? {
        index.lookup(ja3: ja3, ja4: ja4)
    }

    /// The shipped table, pre-indexed for `PcapSignals.scan`.
    public static let index = C2Index(profiles: profiles)

    /// Profiles that can be hit by JA3 / by JA4 today. The JA4 count is zero because the reference
    /// table has no JA4 values yet — a JA4-only caller gets nothing, and should say so rather than
    /// implying the lookup is covered.
    public static var ja3ProfileCount: Int { index.ja3ProfileCount }
    public static var ja4ProfileCount: Int { index.ja4ProfileCount }
}
