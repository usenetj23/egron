import Foundation

// MARK: - Types

public enum AlertSeverity: String, Sendable, Codable, Hashable, CaseIterable, Comparable {
    case info, warning, critical
    public var title: String { switch self { case .info: "Info"; case .warning: "Warning"; case .critical: "Critical" } }
    private var rank: Int { switch self { case .info: 0; case .warning: 1; case .critical: 2 } }
    public static func < (lhs: AlertSeverity, rhs: AlertSeverity) -> Bool { lhs.rank < rhs.rank }
}

/// The detection families Egron can raise from flow metadata. This mirrors the
/// Wiretap taxonomy; payload-level families (entropy, protocol mismatch) are
/// deliberately absent — the network extension only sees flow metadata.
public enum SecurityAlertKind: String, Sendable, Codable, Hashable, CaseIterable {
    case newHost, beacon, suspiciousPort, portScan, uploadSpike, cleartext
    case watchlistHit, threatHit, dnsTunnel, repeatedBlock, dga, mlAnomaly, killchain
    case flowDrift, dualUse, shadowAI, aiSpike, unattendedEgress, custom
    // Attack-pattern families (Alerts/AttackPatterns.swift): the detector names
    // them separately so alerts and auto-block rules keep an honest label.
    case connectionBurst, bruteForce, exfiltrationBurst, volumeDeviation
    // Tripwires (Security/Tripwire.swift) and local-network spoofing (Net/LanBaseline.swift).
    case canaryTampered, honeyPortProbe, arpSpoof, wifiTwin

    public var title: String {
        switch self {
        case .newHost: "New Host"; case .beacon: "Beaconing"; case .suspiciousPort: "Suspicious Port"
        case .portScan: "Port Scan"; case .uploadSpike: "Upload Spike"; case .cleartext: "Cleartext"
        case .watchlistHit: "Watchlist Country"; case .threatHit: "Threat Intel"; case .dnsTunnel: "DNS Tunnel"
        case .repeatedBlock: "Repeated Block"; case .dga: "Generated Domain"; case .mlAnomaly: "ML Anomaly"
        case .killchain: "Kill Chain"
        case .flowDrift: "Flow Drift"; case .dualUse: "Dual-Use Tool"; case .shadowAI: "Shadow AI"
        case .aiSpike: "AI Upload Spike"; case .unattendedEgress: "Unattended Egress"
        case .custom: "Custom Rule"
        case .connectionBurst: "Connection Burst"
        case .bruteForce: "Credential-Guessing Flood"
        case .exfiltrationBurst: "Exfiltration Burst"
        case .canaryTampered: "Canary File Tampered"
        case .honeyPortProbe: "Honeyport Probe"
        case .arpSpoof: "ARP Spoofing"
        case .wifiTwin: "Wi-Fi Twin"
        case .volumeDeviation: "Volume deviation"
        }
    }

    /// Whether this kind's `entity` names a remote host (Block/Ignore-host semantics) or a process.
    public var entityIsHost: Bool {
        switch self {
        case .dualUse, .shadowAI, .aiSpike, .unattendedEgress, .flowDrift, .killchain, .volumeDeviation: false
        // A file path, a loopback sender, a LAN neighbour or a network name: blocking any
        // of them as a remote host would be wrong (blocking the gateway cuts the Mac off).
        case .canaryTampered, .honeyPortProbe, .arpSpoof, .wifiTwin: false
        default: true
        }
    }

    /// The first concrete step this finding deserves — the suggestion layer the
    /// alert row shows with or without a local model configured, derived from
    /// the same reasoning as `builtInExplanation`. Volume-only or uncorrelated
    /// findings never suggest blocking: a block needs either an external
    /// reputation signal (threat intel) or a correlated kill chain.
    public var suggestedAction: AIRecommendation {
        switch self {
        case .threatHit, .killchain: .block
        case .exfiltrationBurst, .beacon, .dnsTunnel, .dga, .mlAnomaly, .flowDrift, .dualUse,
             .unattendedEgress, .portScan, .connectionBurst, .bruteForce, .suspiciousPort,
             .uploadSpike, .watchlistHit, .aiSpike, .volumeDeviation: .monitor
        // A file path, a loopback sender, the router or a network name: never something to block.
        case .canaryTampered, .honeyPortProbe, .arpSpoof, .wifiTwin: .monitor
        case .newHost, .shadowAI, .cleartext, .repeatedBlock: .log
        case .custom: .none
        }
    }

    /// Wiretap's alert cards always carry a plain-language explanation box —
    /// the local model is the optional extra, never the baseline. These texts
    /// are built in, offline, and name what to do next.
    public var builtInExplanation: String {
        switch self {
        case .newHost: """
        First contact. Your Mac talked to this destination for the first time in the recent window. \
        Almost every app meets new servers sometimes, so this is context, not an accusation; \
        read it together with the app that made the call. If the app or destination surprises you, \
        open the connection in Monitor and inspect ports and volumes.
        """
        case .beacon: """
        Regularity, not volume. The connections to this destination repeat with an unusually steady \
        interval: malware "calls home" on a timer, so a clockwork pattern is suspicious even when \
        each flow is small. Legitimate push channels and update checkers beacon too; check whether \
        the sending app should be doing this, and ignore the host once confirmed.
        """
        case .suspiciousPort: """
        A port historically tied to backdoors, shells or botnets was used. The service name is a \
        hint from old incident reports, not proof: some apps legitimately use these ports. Correlate \
        with the process and destination; block the IP if the app has no reason to be there.
        """
        case .portScan: """
        One app reached many distinct ports on a single host in a short burst: the fingerprint of \
        probing what is listening. Admin tools and dev servers do this legitimately; nothing \
        ordinary should sweep ports on an internet host.
        """
        case .uploadSpike: """
        One connection pushed an unusually large amount of data outward. Backups, sync clients, \
        video uploads and updates trigger this honestly; the same shape is also how exfiltration \
        looks. Check the app and destination: a spike from an app that never uploads is the one \
        to act on.
        """
        case .cleartext: """
        Traffic that is unencrypted by design (FTP, Telnet, plain HTTP and similar). Anyone on the \
        same network can read it. Modern apps avoid this; move to the encrypted variant (SFTP, SSH, \
        HTTPS) wherever possible.
        """
        case .watchlistHit: """
        The destination resolved to a country on your watchlist. Geography alone is weak evidence \
        (CDNs host content worldwide), but combined with other signals it matters. Confirm who owns \
        the IP and whether the app has a reason to be there.
        """
        case .threatHit: """
        An opt-in threat-intelligence provider flagged this address. Reputation feeds make mistakes \
        (shared hosting, recycled IPs), so weigh the provider's detail line; a malicious verdict on \
        an address your important app talks to deserves a quick manual look before blocking.
        """
        case .dnsTunnel: """
        DNS names this host queried are abnormally long or densely labelled. Tunnelled data hides in \
        DNS because resolvers are rarely blocked. Some analytics and CDN schemes use long labels \
        honestly; compare query volume with what the app normally sends.
        """
        case .repeatedBlock: """
        A destination you block keeps retrying. Something has a schedule: a persistent app, a \
        launcher relaunching it, or malware calling home. Find the process in Monitor's history; if \
        it is unknown, inspect the app before deciding between block-harder or uninstall.
        """
        case .dga: """
        The domain name looks machine-generated: high character entropy and an unnatural letter \
        shape, like the throwaway domains malware derives from an algorithm. Real brands are words; \
        DGAs are noise. Block the destination unless you recognise the exact domain.
        """
        case .mlAnomaly: """
        This flow is unlike this machine's own recent traffic. An isolation forest (unsupervised \
        model, trained only on your recorded flows, nothing leaves the Mac) scored it as an outlier \
        on port, volume, connection count and interval. Outlier ≠ malicious: new software changes \
        the baseline. Look for a second signal on the same app before acting.
        """
        case .killchain: """
        Several independent detectors fired on the same process inside 15 minutes. One weak signal \
        is noise; three different families is how an intrusion reads in sequence. The families are: \
        c2 (beaconing, generated domains, threat-intel hits, ML anomalies), exfil (upload spikes), \
        dns (tunnelling), recon (port scans, backdoor ports), transport (cleartext), denial (blocked \
        retries). The timeline in the alert names the exact order. Treat this as the strongest \
        signal Egron produces: identify the process, then isolate it.
        """
        case .flowDrift: """
        This process's own traffic "metabolism" (flows per hour, the out:in byte ratio, destination
        spread and burstiness) changed shape against the baseline Egron learned from its first days
        on this Mac. Nothing about the destination was bad; the behaviour was. Processes that change
        habits after an update do this harmlessly; malware that gained a new job does it too. Check
        whether the app updated recently, and what it may have started sending.
        """
        case .dualUse: """
        A tool admins and penetration testers use legitimately ran and talked to the network on your
        Mac: tunnels, remote shells, credential tools. That is not an attack by itself, but nobody
        installs ngrok or mimikatz by accident. If you did not run it: name the process, find what
        launched it, and treat it as an intrusion until proven otherwise.
        """
        case .shadowAI: """
        A process contacted a hosted AI provider (OpenAI, Anthropic, DeepSeek…) that Egron had not
        seen from that process before. People paste work into chatbots from whatever app is nearest,
        which quietly ships source code, client data or credentials off the machine. Not malware;
        a data-hygiene finding. Check what was sent and whether policy allows it.
        """
        case .aiSpike: """
        More than 50 MB went out to AI providers in the last hour. Small prompts are kilobytes; tens
        of megabytes means documents, datasets or code archives. Confirm the uploads are yours;
        an account compromise or an over-eager assistant app both fit.
        """
        case .unattendedEgress: """
        Something uploaded while the Mac sat untouched: no keyboard or mouse for minutes, so no human
        was driving it. The bytes went out on their own schedule. That fits sync jobs and backup
        daemons, but it also fits exfiltration, which prefers exactly these quiet hours. Compare the
        volume with what this process normally moves when you are asleep.
        """
        case .custom: """
        Your own alert rule matched: you defined this condition (fields like process, host, port,
        size) and Egron found traffic fitting it. First rule in list order wins, so a connection
        raises at most one custom alert. If the rule fires too often, widen or disable it in the
        Custom rules section.
        """
        case .connectionBurst: """
        One destination received an unusual number of connections from this Mac inside a short
        window. Scan-like behaviour and runaway update loops both look like this; the difference
        is usually the app that made the calls. Check which process is bursting before blocking
        anything: the auto-block, when enabled, is temporary on purpose.
        """
        case .bruteForce: """
        Repeated connection attempts against well-known credential ports (SSH, RDP, SQL, SMB and
        friends) in a short window. From the outside this is someone guessing passwords at your
        Mac or your services; from inside it can also be a misconfigured retry loop on your own
        machine. Either way the source deserves a look in Monitor.
        """
        case .exfiltrationBurst: """
        An unusually large amount of data left the Mac towards one destination in a short window.
        Backups, video uploads and large syncs do this legitimately: the alert exists so the
        destination and the app are recognised by you, not assumed. If it is not yours, block it
        from the alert and check what the app was doing.
        """
        case .canaryTampered: """
        A decoy file Egron placed in your folders was changed, renamed or deleted. Nobody opens \
        these files on purpose, and ransomware rewrites every document it reaches, so this is the \
        earliest warning Egron can give. If you did not touch the file yourself, disconnect the Mac \
        from the network, stop unknown apps, and check whether real documents still open. If it was \
        you, reset the canaries in Settings.
        """
        case .honeyPortProbe: """
        Something sent a packet to Egron's decoy port, a listener no legitimate program uses. \
        Local port sweeps by malware or by a tool someone installed reach it; normal apps never do. \
        Run a scan of the processes you do not recognise, and check what was running at the time.
        """
        case .arpSpoof: """
        A device on your network answered for an address with a different hardware (MAC) address \
        than before. When that address is your router, another machine may be placing itself \
        between you and the internet to read or alter traffic (ARP spoofing). A replaced router or \
        a device that changed its private Wi-Fi address explains it too. Use encrypted connections \
        and a VPN until you know which it is.
        """
        case .wifiTwin: """
        A Wi-Fi network with the name you trust is now served by a different access point than \
        the one Egron first saw. Mesh systems and extenders do this honestly; an "evil twin" that \
        copies a network name to intercept traffic does it too. If you have a single router, \
        forget the network and reconnect only when you can verify it.
        """
        case .volumeDeviation: """
        This app moved far more data in one minute than it normally does. The baseline is learned
        on this machine, from this app's own per-minute history (not from anyone else's numbers),
        so it adapts to what the app usually does. Backups, syncs and video calls look like this
        sometimes; an app uploading heavily on a schedule it has never had before does not. Check
        what the app was doing and which destination it reached; if it repeats while the machine
        sits idle, treat it seriously.
        """
        }
    }
}

/// A detected security event. `id` is deterministic (`kind|entity`) so AI
/// explanations and ignores survive a recompute.
public struct SecurityAlert: Sendable, Codable, Hashable, Identifiable {
    public var id: String
    public var kind: SecurityAlertKind
    public var severity: AlertSeverity
    public var message: String
    /// The remote host or IP this alert is about — the handle for Block/Ignore.
    public var entity: String
    public var appNames: [String]
    public var occurredAt: Date

    public init(kind: SecurityAlertKind, severity: AlertSeverity, message: String, entity: String, appNames: [String], occurredAt: Date) {
        self.id = "\(kind.rawValue)|\(entity)"
        self.kind = kind; self.severity = severity; self.message = message
        self.entity = entity; self.appNames = appNames; self.occurredAt = occurredAt
    }

    /// One alert per id, in first-seen order: the most severe wins (latest on a tie)
    /// and the applications of every merged alert are kept.
    public static func uniqued(_ alerts: [SecurityAlert]) -> [SecurityAlert] {
        var order: [String] = []
        var byID: [String: SecurityAlert] = [:]
        for alert in alerts {
            guard let existing = byID[alert.id] else {
                order.append(alert.id)
                byID[alert.id] = alert
                continue
            }
            var winner = (alert.severity, alert.occurredAt) > (existing.severity, existing.occurredAt) ? alert : existing
            winner.appNames = Array(Set(existing.appNames + alert.appNames)).sorted()
            byID[alert.id] = winner
        }
        return order.compactMap { byID[$0] }
    }
}

// MARK: - Engine

/// Pure detector over the recorded connection history — Wiretap's thresholds
/// (backend/detection/anomaly.py) adapted to Egron's aggregated flows.
public enum SecurityAlertEngine {
    // Wiretap's backdoor/botnet ports (8080/5900 deliberately excluded there).
    public static let suspiciousPorts: [UInt16: String] = [
        4444: "Metasploit shell", 4445: "Metasploit shell", 1337: "Hacker port", 31337: "Back Orifice",
        6666: "IRC botnet", 6667: "IRC botnet", 1080: "SOCKS proxy", 9001: "Tor relay", 9050: "Tor SOCKS",
    ]
    public static let cleartextPorts: [UInt16: String] = [
        21: "FTP", 23: "Telnet", 25: "SMTP", 80: "HTTP", 110: "POP3", 143: "IMAP", 389: "LDAP",
    ]
    public static let watchlistCountries: Set<String> = ["RU", "KP", "IR", "BY", "CU", "SY", "AF", "MM", "VE", "NI"]

    // Wiretap beacon thresholds. Egron has per-flow connection counts and the
    // total span, so regularity is graded by the mean interval landing in the
    // plausible C2 band (1 s – 10 min) with enough samples.
    static let beaconMinSamples = 12
    static let beaconMinInterval = 1.0, beaconMaxInterval = 600.0, beaconMinSpan = 60.0
    static let beaconWhitelist: Set<String> = [
        "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
        "208.67.222.222", "208.67.220.220", "4.2.2.1", "4.2.2.2",
        "216.239.35.0", "216.239.35.4", "216.239.35.8", "216.239.35.12", "129.6.15.28", "129.6.15.29",
    ]
    static let resolverPorts: Set<UInt16> = [53, 853, 123]

    // Infrastructure that legitimately pings home at fixed intervals (push,
    // updates, telemetry). Beaconing to these is graded `info`, not raised.
    static let benignInfraSuffixes: [String] = [
        "apple.com", "icloud.com", "mzstatic.com", "apple-dns.net", "pushapple.net",
        "google.com", "googleapis.com", "gvt1.com", "gvt2.com", "gstatic.com",
        "googleusercontent.com", "googlemail.com", "gmail.com", "youtube.com",
        "microsoft.com", "live.com", "microsoftonline.com", "office.com", "office365.net",
        "windowsupdate.com", "mp.microsoft.com", "amazonaws.com", "aaplimg.com",
        "cloudflare-dns.com", "cdnjs.com", "github.com", "githubusercontent.com",
        "mozilla.com", "mozilla.net", "firefox.com", "slack-edge.com", "discord.gg", "discord.com",
    ]
    // Curated service prefixes (Apple's whole /8, Google's public service blocks,
    // Microsoft's telemetry range). Deliberately excludes shared cloud (34.x,
    // 35.x…) where real C2 also lives.
    static let benignInfraIPPrefixes: [String] = [
        "17.", "64.233.", "66.102.", "66.249.", "72.14.", "74.125.", "108.177.",
        "142.250.", "142.251.", "172.217.", "173.194.", "216.58.", "216.239.", "13.107.",
    ]

    static let scanWindow: TimeInterval = 3600, scanThreshold = 20
    static let uploadThresholdBytes: UInt64 = 50 * 1024 * 1024
    static let repeatedBlockThreshold = 5
    static let newHostWindow: TimeInterval = 3600
    static let dnsNameMax = 60, dnsLabelMax = 40

    /// Hosts/IPs of infrastructure that legitimately phones home on a schedule
    /// (push, updates, telemetry) — beaconing to them is graded `info`.
    static func isBenignInfrastructure(_ endpoint: Endpoint) -> Bool {
        if let host = endpoint.host?.lowercased() {
            for suffix in benignInfraSuffixes where host == suffix || host.hasSuffix("." + suffix) { return true }
        }
        return benignInfraIPPrefixes.contains { endpoint.ip.hasPrefix($0) }
    }

    public static func evaluate(connections: [Connection],
                                threatVerdicts: [String: ThreatIntelVerdict] = [:],
                                ignoredKinds: Set<SecurityAlertKind> = [],
                                ignoredHosts: Set<String> = [],
                                now: Date = Date()) -> [SecurityAlert] {
        var alerts: [SecurityAlert] = []
        func isLocal(_ c: Connection) -> Bool {
            c.endpoint.geo?.isLocal == true || c.endpoint.onLocalSubnet == true || IPAddress(c.endpoint.ip)?.isLocalNetwork == true
        }
        func remote(_ c: Connection) -> Bool { c.direction == .outgoing && !isLocal(c) && !c.endpoint.ip.isEmpty }

        // Group by remote host so an alert names one entity with all its apps.
        struct HostFacts { var conns: [Connection] = []; var last = Date.distantPast; var first = Date.distantFuture }
        var byHost: [String: HostFacts] = [:]
        for c in connections where remote(c) {
            var f = byHost[c.endpoint.displayHost] ?? HostFacts()
            f.conns.append(c); f.last = max(f.last, c.lastSeen); f.first = min(f.first, c.firstSeen)
            byHost[c.endpoint.displayHost] = f
        }

        func apps(_ conns: [Connection]) -> [String] { Array(Set(conns.map(\.app.name))).sorted() }
        func label(_ host: String) -> String { host }

        func add(_ kind: SecurityAlertKind, _ severity: AlertSeverity, _ message: String, _ entity: String,
                 _ conns: [Connection], _ at: Date) {
            guard !ignoredKinds.contains(kind), !ignoredHosts.contains(entity) else { return }
            alerts.append(SecurityAlert(kind: kind, severity: severity, message: message, entity: entity, appNames: apps(conns), occurredAt: at))
        }

        for (host, facts) in byHost {
            let conns = facts.conns

            if facts.first >= now.addingTimeInterval(-newHostWindow) {
                add(.newHost, .info, "New host contacted: \(label(host))", host, conns, facts.first)
            }

            // Beaconing: one flow with enough periodic connections. Wiretap
            // grades it `warning` — volume-regularity alone is not proof of C2.
            for c in conns where c.connectionCount >= beaconMinSamples {
                let span = c.lastSeen.timeIntervalSince(c.firstSeen)
                let mean = span / Double(max(1, c.connectionCount - 1))
                let whitelisted = beaconWhitelist.contains(c.endpoint.ip) || resolverPorts.contains(c.endpoint.port)
                if span >= beaconMinSpan, mean >= beaconMinInterval, mean <= beaconMaxInterval, !whitelisted {
                    let benign = Self.isBenignInfrastructure(c.endpoint)
                    add(.beacon, benign ? .info : .warning,
                        "Beaconing: \(c.app.name) → \(label(host)) every ~\(Int(mean)) s (\(c.connectionCount) connections)",
                        host, conns, c.lastSeen)
                }
            }

            // Suspicious ports — critical when the host is fresh, else warning.
            for c in conns {
                guard let reason = suspiciousPorts[c.endpoint.port] else { continue }
                let fresh = c.firstSeen >= now.addingTimeInterval(-newHostWindow)
                add(.suspiciousPort, fresh ? .critical : .warning,
                    "\(reason) port \(c.endpoint.port): \(c.app.name) → \(label(host))", host, conns, c.lastSeen)
            }

            // Cleartext protocols by design (Wiretap raises these as info).
            for c in conns {
                guard let proto = cleartextPorts[c.endpoint.port], c.bytesSent + c.bytesReceived > 0 else { continue }
                add(.cleartext, .info, "Unencrypted \(proto) connection to \(label(host)) by \(c.app.name)", host, conns, c.lastSeen)
            }

            // High-risk countries (Wiretap WATCHLIST_HIT).
            if let cc = conns.first(where: { watchlistCountries.contains($0.endpoint.geo?.countryCode ?? "") })?.endpoint.geo?.countryCode {
                add(.watchlistHit, .warning, "Watchlist hit: \(cc) (\(label(host)))", host, conns, facts.last)
            }

            // Threat intel verdicts from the opt-in checks.
            let verdict = conns.lazy.compactMap { threatVerdicts[$0.endpoint.ip] }.first { $0.status == .malicious }
                ?? conns.lazy.compactMap { threatVerdicts[$0.endpoint.ip] }.first { $0.isBad }
            if let verdict, verdict.isBad {
                add(.threatHit, verdict.status == .malicious ? .critical : .warning,
                    "Threat intel: \(verdict.provider.title) flags \(label(host)): \(verdict.detail)", host, conns, facts.last)
            }

            // DNS tunnelling heuristic: absurdly long names or labels (port 53 traffic).
            for c in conns where c.endpoint.port == 53 {
                guard let h = c.endpoint.host,
                      h.count > dnsNameMax || h.split(separator: ".").contains(where: { $0.count > dnsLabelMax }) else { continue }
                add(.dnsTunnel, .warning, "Possible DNS tunnel via \(label(host)) (over-long name)", host, conns, c.lastSeen)
                break
            }

            // Repeatedly blocked destination — something keeps calling home.
            let denied = conns.filter { $0.isDenied }
            let deniedCount = denied.reduce(0) { $0 + $1.connectionCount }
            if deniedCount >= repeatedBlockThreshold {
                add(.repeatedBlock, .warning, "Blocked destination still retried: \(label(host)) (\(deniedCount) attempts)", host, denied, facts.last)
            }
        }

        // Port scan: one application touching many distinct ports quickly.
        var byAppPorts: [String: Set<UInt16>] = [:]
        var byAppTime: [String: Date] = [:]
        for c in connections where remote(c) && !resolverPorts.contains(c.endpoint.port)
            && c.firstSeen >= now.addingTimeInterval(-scanWindow) {
            byAppPorts[c.app.name, default: []].insert(c.endpoint.port)
            byAppTime[c.app.name] = max(byAppTime[c.app.name] ?? .distantPast, c.lastSeen)
        }
        for (app, ports) in byAppPorts where ports.count >= scanThreshold {
            let entity = "app:\(app)"
            guard !ignoredKinds.contains(.portScan) else { continue }
            alerts.append(SecurityAlert(kind: .portScan, severity: .warning,
                                        message: "Port scan: \(app) touched \(ports.count) distinct ports in the last hour",
                                        entity: entity, appNames: [app], occurredAt: byAppTime[app] ?? now))
        }

        // Upload spike: a hard per-flow ceiling (Wiretap UPLOAD_SPIKE).
        for c in connections where remote(c) && c.bytesSent >= uploadThresholdBytes {
            let host = c.endpoint.displayHost
            add(.uploadSpike, .warning, "Upload spike: \(c.app.name) sent \(c.bytesSent / 1_048_576) MB to \(label(host))", host, [c], c.lastSeen)
        }

        // Algorithmically generated domains (Wiretap dga.py): entropy + shape
        // heuristics catch C2-style random labels without any blocklist.
        for (host, facts) in byHost {
            guard !host.contains(":"), let report = DGADetector.score(host: host) else { continue }
            add(.dga, .warning, "Generated domain: \(label(host)) (\(report.reasons.prefix(2).joined(separator: ", ")))",
                host, facts.conns, facts.last)
        }

        // ML anomaly: an isolation forest over this machine's own recent flows
        // (Wiretap iforest.py), plus a robust modified z-score over the same
        // eight-feature population (the half that needs no model). Either signal
        // raises one alert; the message names whichever evidence fired.
        var vectors: [[Double]] = []
        var vectorHosts: [String] = []
        var vectorGeoFloors: [Bool] = []
        for c in connections where remote(c) {
            vectors.append(FlowFeatures.extract(from: c).vector)
            vectorHosts.append(c.endpoint.displayHost)
            vectorGeoFloors.append(watchlistCountries.contains(c.endpoint.geo?.countryCode ?? ""))
        }
        if vectors.count >= mlMinFlows {
            var forest = IsolationForest(nTrees: 64, subsample: 256, seed: 0x5EED)
            _ = forest.fit(vectors)
            let population = AnomalyPopulation(vectors: vectors)
            struct Evidence { var forest: Double?; var z: (feature: Int, score: Double)? }
            var flagged: [String: Evidence] = [:]
            for (i, v) in vectors.enumerated() {
                let s = forest.score(v)
                let z = population.worstDeviation(of: v)
                // Policy floor: watchlist-geo flows get a lower
                // anomaly gate — the model must never bury geo-risky weirdness
                // under the noise floor.
                let gate = vectorGeoFloors[i] ? mlGeoScoreThreshold : mlScoreThreshold
                guard s >= gate || z != nil else { continue }
                var e = flagged[vectorHosts[i]] ?? Evidence()
                if s > (e.forest ?? 0) { e.forest = s }
                if let z, e.z == nil || abs(z.score) > abs(e.z!.score) { e.z = z }
                flagged[vectorHosts[i]] = e
            }
            for (host, e) in flagged where !ignoredKinds.contains(.mlAnomaly) {
                var parts: [String] = []
                if let f = e.forest { parts.append("forest score \(String(format: "%.2f", f))") }
                if let z = e.z { parts.append("\(FlowFeatures.names[z.feature]) \(String(format: "%.1f", abs(z.score)))σ from the population") }
                add(.mlAnomaly, .warning,
                    "ML anomaly: flow to \(label(host)) differs from this machine's own pattern (\(parts.joined(separator: "; ")))",
                    host, byHost[host]?.conns ?? [], byHost[host]?.last ?? now)
            }
        }

        return SecurityAlert.uniqued(alerts).sorted { ($0.severity, $0.occurredAt) > ($1.severity, $1.occurredAt) }
    }

    static let mlMinFlows = 40, mlScoreThreshold = 0.62
    /// The lowered gate for watchlist-geo flows. It stays above the ~0.5 an ordinary
    /// inlier scores in an isolation forest, so geography alone never makes a flow an anomaly.
    static let mlGeoScoreThreshold = 0.57
}
