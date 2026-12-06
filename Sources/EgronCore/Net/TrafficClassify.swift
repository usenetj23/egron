import Foundation

/// What kind of traffic a flow is, for the graph and the detail views.
///
/// Ported from Wiretap `backend/classifier/traffic.py`. `rawValue` is the stable wire
/// form (it also keys the UI's colour/risk lookup), never the display string.
public enum TrafficCategory: String, Sendable, Hashable, CaseIterable {
    case safe, tracking, cdn, dns, admin, unknown
}

/// Everything a node needs to render: a service label, its category, a risk level and a
/// hex colour. Ported from Wiretap's `TrafficCategory` dataclass (renamed here, because
/// `TrafficCategory` is the category enum in this module).
public struct TrafficClassification: Sendable, Hashable {
    public enum Risk: String, Sendable, Hashable, CaseIterable {
        case low, medium, high
    }

    /// "HTTPS", "DNS", "SSH", "QUIC/HTTP3"…
    public let label: String
    public let category: TrafficCategory
    public let risk: Risk
    /// Hex colour for the graph, exactly the palette Wiretap ships.
    public let hexColor: String

    public init(label: String, category: TrafficCategory, risk: Risk, hexColor: String) {
        self.label = label; self.category = category; self.risk = risk; self.hexColor = hexColor
    }
}

/// Heuristic labeller for flow metadata: known tracker/CDN domains first, well-known
/// ports second, `unknown` last.
///
/// Ported from Wiretap `backend/classifier/traffic.py`. It deliberately makes no claim
/// about what is inside the tunnel — Egron is a content filter and never sees payloads, so
/// a "safe" verdict means "this is the port and name you would expect", not " inspected".
public enum TrafficClassifier {
    // MARK: Palette (Wiretap's exact hexes)

    static let trackingHex = "#f59e0b"   // amber
    static let cdnHex = "#6366f1"        // indigo
    static let httpsHex = "#22c55e"      // green
    static let httpHex = "#84cc16"       // light green
    static let dnsHex = "#38bdf8"        // sky
    static let adminHex = "#fb923c"      // orange
    static let unknownHex = "#94a3b8"    // slate

    // MARK: Domain lists
    //
    // EN/FR: Copied verbatim (registrable-domain entries, source order) from Wiretap
    // `backend/classifier/lists/trackers.txt` and `cdns.txt`. Those lists come from Wiretap (AGPL-3.0-or-later)
    // licensed by the Wiretap project; the surrounding code here is Egron's own AGPL-3
    // code. Wiretap loads them from disk so users can override them — Egron is a
    // sandboxed app whose network extension must not read user files, so the lists are
    // compiled in. Extend by editing this file, not by parsing a user path.

    /// Analytics/ad/tracking endpoints — flagged `tracking` (amber). A few entries are
    /// hostnames rather than registrable domains (`ads.twitter.com`); suffix matching
    /// handles both, they just never match anything above themselves.
    public static let trackerDomains: [String] = [
        "doubleclick.net", "googlesyndication.com", "google-analytics.com", "googletagmanager.com",
        "facebook.com", "fbcdn.net", "facebook.net", "amazon-adsystem.com",
        "scorecardresearch.com", "quantserve.com", "hotjar.com", "mixpanel.com",
        "segment.io", "segment.com", "ads.twitter.com", "analytics.twitter.com",
        "ads.linkedin.com", "snap.licdn.com", "bat.bing.com", "clarity.ms",
        "newrelic.com", "nr-data.net", "sentry.io", "app-measurement.com",
        "demdex.net", "omtrdc.net", "2o7.net", "matomo.cloud",
        "plausible.io", "criteo.com", "criteo.net", "taboola.com",
        "outbrain.com", "moatads.com", "adsrvr.org", "adnxs.com",
        "rubiconproject.com", "pubmatic.com", "openx.net", "smartadserver.com",
        "tealiumiq.com", "branch.io", "appsflyer.com", "adjust.com",
        "kochava.com", "flurry.com", "umeng.com", "count.ly",
        "optimizely.com", "fullstory.com", "mouseflow.com", "crazyegg.com",
        "luckyorange.com", "pendo.io", "heap.io", "amplitude.com",
        "logrocket.com", "datadoghq.com", "intercom.io", "intercomcdn.com",
        "zdassets.com", "bugsnag.com", "onetrust.com", "cookielaw.org",
        "trustarc.com", "quantcast.com", "exelator.com", "bluekai.com",
        "rlcdn.com", "tapad.com", "liveramp.com", "mediamath.com",
        "bidswitch.net", "casalemedia.com", "indexww.com", "spotxchange.com",
        "sharethrough.com", "yieldmo.com", "triplelift.com", "33across.com",
        "adform.net", "serving-sys.com", "flashtalking.com", "sizmek.com",
        "chartbeat.com", "parsely.com", "comscore.com", "ns1.com",
        "imrworldwide.com", "nielsen.com", "waardex.com", "advertising.com",
        "adcolony.com", "inmobi.com", "vungle.com", "unity3d.com",
        "ironsrc.com", "applovin.com", "moloco.com", "singular.net",
        "tiktok.com", "byteoversea.com", "analytics.yahoo.com", "yahooapis.com",
        "scorecardresearch.net", "cxense.com", "tiqcdn.com", "permutive.com",
        "graphql.facebook.com", "connect.facebook.net", "pixel.facebook.com", "ads-api.twitter.com",
        "ads.snapchat.com", "tr.snapchat.com", "business-api.tiktok.com", "analytics.tiktok.com",
        "ads.pinterest.com", "widgets.pinterest.com", "ads-api.reddit.com", "alb.reddit.com",
        "events.reddit.com", "metrics.roku.com", "ads.hulu.com", "ads.netflix.com",
        "metrics.apple.com", "metrics.icloud.com", "analytics.edgekey.net", "airbrake.io",
        "analytics.google.com", "braze.com", "cdninstagram.com", "crashlytics.com",
        "dc.services.microsoft.com", "graph.instagram.com", "iubenda.com", "klaviyo.com",
        "launchdarkly.com", "metrics.samsung.com", "mopub.com", "oca.name",
        "oca.online", "oca.us", "oca.world", "openreplay.com",
        "rollbar.com", "sc-static.net", "settings-win.data.microsoft.com", "statsig.io",
        "telemetry.mozilla.org", "vortex-win.data.microsoft.com", "vortex.data.microsoft.com",
    ]

    /// Delivery networks — flagged `cdn` (indigo). Not dangerous, but the graph reads much
    /// better once infrastructure is visibly separate from real endpoints.
    public static let cdnDomains: [String] = [
        "cloudflare.com", "cloudflare.net", "cloudfront.net", "akamaiedge.net", "akamai.net",
        "akamaized.net", "edgekey.net", "edgesuite.net", "fastly.net", "fastlylb.net",
        "edgecastcdn.net", "azureedge.net", "cdn77.org", "stackpathdns.com",
        "incapdns.net", "impervadns.net", "gcdn.co", "cdnhwc1.com",
        "b-cdn.net", "jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com",
        "googleapis.com", "gstatic.com", "googlevideo.com", "ytimg.com",
        "ggpht.com", "windows.net", "msecnd.net", "licdn.com",
        "pinimg.com", "twimg.com", "cdninstagram.com", "fbcdn.net",
        "netflix.com", "nflxvideo.net", "nflximg.net", "nflximg.com",
        "nflxext.com", "spotifycdn.com", "scdn.co", "videodelivery.net",
        "vod-adaptive.akamaized.net", "live.net", "office.net", "apple-mapkit.apple.com",
        "icloud-content.com", "mzstatic.com", "cdn-apple.com", "aaplimg.com",
        "digicert.com", "verisign.com", "akadns.net", "cloudflare-dns.com",
        "dns.google", "quad9.net", "opendns.com", "llnwd.net",
        "hwcdn.net", "kxcdn.com", "footprint.net", "edgecast.net",
        "ecscdn.net",
    ]

    /// Sets built from the lists above: `classify` runs per flow per UI refresh, so suffix
    /// lookups must be O(labels), not O(list).
    static let trackerSet: Set<String> = Set(trackerDomains)
    static let cdnSet: Set<String> = Set(cdnDomains)

    /// Human-readable service names for common destination ports (Wiretap's `PORT_LABELS`).
    public static let portLabels: [UInt16: String] = [
        80: "HTTP", 443: "HTTPS", 53: "DNS", 22: "SSH", 21: "FTP", 25: "SMTP",
        3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB",
    ]

    // MARK: - Classify

    /// Priority order, mirroring the Python:
    /// 1. host under a known tracker domain → `tracking` (medium/amber)
    /// 2. host under a known CDN domain → `cdn` (low/indigo)
    /// 3. well-known destination port → `safe` / `dns` / `admin`
    /// 4. anything else → `unknown` (low/slate)
    ///
    /// `-` `host` may be nil (a flow the resolver never named); `ip` exists because callers
    /// often pass `endpoint.displayHost`, which falls back to the address — an IP can never
    /// suffix-match a domain, and scoring it as if it could is how substring bugs are born.
    ///
    /// Note `cdninstagram.com`/`fbcdn.net` appear on both lists; trackers are checked first,
    /// so a Meta edge host reads as tracking, which is the honest reading.
    public static func classify(host: String?, ip: String, port: UInt16, transport: TransportProtocol) -> TrafficClassification {
        // UDP/443 is QUIC (HTTP/3): the SNI lives inside the encrypted QUIC Initial, so it
        // cannot be read here. Labelling the flow is the honest middle ground between
        // pretending it is HTTPS and ignoring it. `.quic` flows reach Egron with their own
        // transport value, so both spellings count.
        let isQUIC = port == 443 && (transport == .udp || transport == .quic)
        let label = isQUIC ? "QUIC/HTTP3" : (portLabels[port] ?? PortServices.name(for: port)?.uppercased() ?? transport.title)

        if let host, host != ip, IPAddress(host) == nil {
            if matches(host: host, domains: trackerSet) {
                return TrafficClassification(label: label, category: .tracking, risk: .medium, hexColor: trackingHex)
            }
            if matches(host: host, domains: cdnSet) {
                return TrafficClassification(label: label, category: .cdn, risk: .low, hexColor: cdnHex)
            }
        }

        switch port {
        case 443: return TrafficClassification(label: label, category: .safe, risk: .low, hexColor: httpsHex)
        case 80: return TrafficClassification(label: label, category: .safe, risk: .low, hexColor: httpHex)
        case 53: return TrafficClassification(label: label, category: .dns, risk: .low, hexColor: dnsHex)
        case 22: return TrafficClassification(label: label, category: .admin, risk: .medium, hexColor: adminHex)
        default: return TrafficClassification(label: label, category: .unknown, risk: .low, hexColor: unknownHex)
        }
    }

    /// Registrable-domain SUFFIX match: `cdn.api.example.com` matches `example.com`, but
    /// `notexample.com` does not. Equivalent to `DomainName.matches(host:domain:)` for every
    /// entry, rewritten as a label-suffix walk against a Set so a 150-entry list costs four
    /// hash lookups instead of 150 string comparisons.
    static func matches(host: String, domains: Set<String>) -> Bool {
        let labels = DomainName.normalize(host).split(separator: ".")
        guard !labels.isEmpty else { return false }
        for start in 0 ..< labels.count where domains.contains(labels[start...].joined(separator: ".")) {
            return true
        }
        return false
    }
}
