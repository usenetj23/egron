import Foundation
import AppKit
import Observation
import EgronCore
import os

/// The one object screens talk to. It owns the `Store`, the `FilterBackend` and the rule engine configuration,
/// and exposes everything the UI shows as synchronous, observable state.
@MainActor @Observable
public final class AppModel {
    // MARK: - Data

    public internal(set) var rules: [Rule] = [] {
        didSet {
            analysisRevision &+= 1
            replaceInOrder(rulesChangingAutomaticSection(from: oldValue))
            reconcileOrder()
        }
    }
    public internal(set) var groups: [RuleGroup] = [] { didSet { analysisRevision &+= 1 } }
    public internal(set) var appGroups: [AppGroup] = [] { didSet { analysisRevision &+= 1 } }
    /// Named server lists (`AppModel+HostGroups.swift`).
    public internal(set) var hostGroups: [HostGroup] = [] { didSet { analysisRevision &+= 1 } }
    public internal(set) var portGroups: [PortGroup] = [] { didSet { analysisRevision &+= 1 } }
    public internal(set) var schedules: [Schedule] = []
    public internal(set) var hostsProfiles: [HostsProfile] = []
    /// What /etc/hosts held before Egron first wrote it.
    var hostsOriginal: String?
    public internal(set) var hostsApplying = false
    /// Counts applications, so a screen reading the system file reads it again.
    public internal(set) var hostsRevision = 0
    public internal(set) var portIntel: [UInt16: PortIntel] = [:]
    public internal(set) var portIntelBusy: Set<UInt16> = []
    public internal(set) var portIntelFailed: Set<UInt16> = []
    /// The profile a schedule switched on and that has not ended yet; nil outside every window.
    var scheduledProfileID: UUID?
    /// Sections of the All Rules list (`AppModel+Separators.swift`). A switched off one takes its rules out of force.
    public internal(set) var ruleSeparators: [RuleSeparator] = [] {
        didSet {
            reconcileOrder()
            guard suspension(of: oldValue) != suspension(of: ruleSeparators) else { return }
            analysisRevision &+= 1
            // While loading, `start` applies the whole configuration once everything is read.
            if isLoaded { pushConfiguration() }
        }
    }
    /// Rule and blocklist ids, first to last, while rules are read top to bottom (`AppModel+Order.swift`).
    public internal(set) var evaluationOrder: [UUID]? {
        didSet {
            guard evaluationOrder != oldValue else { return }
            analysisRevision &+= 1
            guard isLoaded else { return }
            let json = evaluationOrder.flatMap { try? JSONEncoder().encode($0) }.map { String(decoding: $0, as: UTF8.self) }
            persist(.setting(StoreKey.evaluationOrder, json ?? ""))
            pushConfiguration()
        }
    }
    /// Earlier orders of this run, for undoing a move.
    var orderHistory: [OrderSnapshot] = []
    /// Separator id to the entry it stands above (`AppModel.endOfList` for the end), kept for while it is empty.
    var separatorPlaces: [UUID: UUID] = [:]
    /// When each throttled rule extra last ran.
    @ObservationIgnored var extraRuns: [String: Date] = [:]
    /// The rule the next rule saved in the editor goes above, in top to bottom evaluation.
    @ObservationIgnored var newRuleAnchor: UUID?
    public internal(set) var profiles: [Profile] = []
    public internal(set) var blocklists: [Blocklist] = [] {
        didSet { reconcileOrder() }
    }
    /// Newest activity first (`lastSeen` descending, then `id`). Refreshed at most once a second.
    public internal(set) var connections: [Connection] = []
    public var pendingAlerts: [PendingAlert] { alertQueue?.alerts ?? [] }
    public var alertIndex: Int { alertQueue?.currentIndex ?? 0 }

    /// Packet captures, saved beside the database.
    public var captures: CaptureCenter {
        if let captureCenter { return captureCenter }
        let base = store.url?.deletingLastPathComponent()
            ?? FileManager.default.temporaryDirectory.appendingPathComponent("egron-\(UUID().uuidString)")
        let center = CaptureCenter(directory: base.appendingPathComponent("Captures"))
        captureCenter = center
        return center
    }
    @ObservationIgnored private var captureCenter: CaptureCenter?

    /// Openings not yet written to the log.
    @ObservationIgnored var pendingLog: [LogEntry] = []
    @ObservationIgnored var logFilterWrite: Task<Void, Never>?
    /// Bumped when entries were written, so an open log refreshes.
    public internal(set) var logRevision = 0

    // MARK: - Filter state

    public internal(set) var status: FilterStatus = .unavailable(reason: "Filter extension not installed")
    /// What the user wants; `status` reports whether it happened.
    public internal(set) var filterEnabled = true
    /// IDS mode (Stormshield-style): rules are still evaluated and their matches recorded, but every
    /// connection is allowed. See `RuleEngine.Configuration.monitorOnly`.
    public internal(set) var monitorOnly = false
    /// Set while protection is paused; cleared when it ends (`pauseProtection(for:)`).
    public internal(set) var pause: FilterPause?
    /// Panic mode: only Allow rules and the local network pass (see `RuleEngine.Configuration.lockdown`).
    public internal(set) var lockdown = false
    /// True once the user authenticated to change settings while `settingsEditingProtected` is on; cleared again
    /// by `lockSettings()`. Session state only, never persisted: every launch starts locked.
    public internal(set) var settingsUnlocked = false
    public internal(set) var mode: OperatingMode = .alert
    public internal(set) var activeProfileID: UUID?
    public internal(set) var network = NetworkContext()
    /// Where "You" is drawn: from the region, Location Services or a pin, as `settings.homeLocationSource` says.
    /// Updated by `refreshHomeLocation()`.
    public internal(set) var homeLocation: GeoLocation?
    public var worldMap: WorldMap = .empty
    public var countryFlags: CountryFlagLibrary = .empty
    /// Finer outlines for a zoomed-in map, loaded on first use from `detailedWorldMapURL`.
    public internal(set) var detailedWorldMap: WorldMap?
    @ObservationIgnored public var detailedWorldMapURL: URL?
    @ObservationIgnored var detailedWorldMapLoading = false
    /// Called after settings load and after every change, so the app shell can reconfigure the backend.
    @ObservationIgnored public var onSettingsChanged: ((AppSettings) -> Void)?
    /// The GeoIP database in use; nil when none could be loaded.
    public internal(set) var geoDatabase: GeoIPLibrary.Info?
    public internal(set) var cityDatabaseActivity: CityDatabaseActivity = .idle
    /// Why the last background monthly update failed, until one succeeds.
    public internal(set) var cityDatabaseUpdateError: String?
    /// Why the last background blocklist refresh failed, until one succeeds.
    public internal(set) var blocklistUpdateError: String?
    /// What Location Services last reported; nil while it is not the chosen source for the map.
    public internal(set) var homeLocationState: HomeLocatorState?
    /// The country of the system region, drawn at its centre. Derived offline; nothing is looked up online.
    public func setRegionHomeLocation(_ location: GeoLocation?) {
        regionHomeLocation = location
        refreshHomeLocation()
    }
    public internal(set) var settings = AppSettings()

    // MARK: - Live traffic

    public internal(set) var liveInRate: Double = 0
    public internal(set) var liveOutRate: Double = 0
    public internal(set) var appRates: [String: Double] = [:]
    /// Per-second byte rates attributed to individual rules, rebuilt every tick. Rules with
    /// no traffic in the current second are absent. View state only — never persisted.
    public internal(set) var ruleRates: [UUID: RuleRate] = [:]
    /// The last `MenuBarItemImage.historyLength` seconds of whole system rates, oldest first, for the menu bar
    /// graph. Recorded only while the menu bar draws one.
    public internal(set) var speedHistory: [RatePoint] = []
    /// Bucketed history. Not observed because it changes on every sample; read it through `trafficSeries(for:)` and
    /// `trafficReport(...)`, which refresh observers once a second.
    @ObservationIgnored public internal(set) var ledger = TrafficLedger() { didSet { dataVersion &+= 1 } }
    /// Bumped once a second when traffic or flows changed or the 10-second bucket rolled over; traffic queries
    /// read it so views refresh without polling.
    public internal(set) var trafficRevision = 0
    public internal(set) var wifiNameAccess: WiFiNameAccess = .notDetermined
    public internal(set) var loginItemStatus: LoginItemStatus = .disabled
    /// An existing user has not yet been asked whether to turn on the built-in Apple Services group.
    public internal(set) var appleServicesOfferPending = false
    /// An existing user has not yet been asked whether to turn on the built-in Known Trackers list.
    public internal(set) var trackerListOfferPending = false
    public internal(set) var refreshingBlocklistIDs: Set<UUID> = []
    /// The known trackers bundled with the app. Set once at launch, before `start()`; empty in previews and tests
    /// that do not load the bundled file.
    @ObservationIgnored public var trackerCatalog: TrackerCatalog = .empty

    // MARK: - UI state

    public var route: Route = .networkMonitor
    /// Cleared when the section changes; set by `navigate(to:search:)`.
    public var searchText = ""
    public var searchFocusToken = 0
    public var selectedConnectionID: String?
    public var selectedRuleID: UUID?
    /// Which rule group the Rules screen is narrowed to. The sidebar's group rows and the Rules
    /// screen share this; view state only, never persisted.
    var rulesScope: RulesScope = .all
    /// The application group the Applications screen is narrowed to, picked in the sidebar.
    var applicationsGroupID: UUID?
    /// `rulesScope`, but a group that no longer exists reads as "All Rules".
    var effectiveRulesScope: RulesScope {
        if case .group(let id) = rulesScope, group(id: id) == nil { return .all }
        return rulesScope
    }
    public var selectedProfileID: UUID?
    public var selectedBlocklistID: UUID?
    public var selectedCountryCode: String? {
        didSet { if selectedCountryCode != oldValue { selectedCityID = nil } }
    }
    /// A city (`GeoLocation.id`) inside `selectedCountryCode`; set after the country.
    public var selectedCityID: String?
    public var monitorRange: TrafficRange = .h1
    public var monitorFilter = MonitorFilter()
    /// The condition being built or changed in the monitor's filter sheet.
    public var monitorConditionEditor: MonitorCondition?
    public var monitorGrouping: ConnectionGrouping = .apps
    /// When set, the monitor shows only connections from this application (set from the rules list via the
    /// binoculars on an application section). Cleared by any navigation and by "Show All Apps" in the monitor.
    public var monitorFocusApp: AppRef? = nil
    /// When set, the monitor shows only connections decided by what this separator holds (its binoculars). Cleared
    /// like the application focus.
    var monitorFocusSeparator: UUID? = nil
    public var monitorExpanded: Set<String> = []
    public var ruleEditorRequest: RuleEditorRequest?
    public var lastError: ModelError?
    public internal(set) var license: LicenseState = .notRequired
    public internal(set) var licenseBusy = false
    public var proPrompt: ProFeature?
    /// RootView presents the subscribe sheet off this flag, like `ruleEditorRequest`; a view-local sheet in the
    /// NavigationSplitView detail silently failed to appear on macOS.
    public var blocklistSubscribeRequested = false
    public internal(set) var isLoaded = false
    @ObservationIgnored public var windowOpener: (@MainActor () -> Void)?
    /// The scene's raw `openWindow(id:)` action, installed from a real window scene only.
    /// Views hosted in `MenuBarExtra` must NOT read `@Environment(\.openWindow)` themselves —
    /// that environment lacks the key and SwiftUI traps when updating the property (crash
    /// Egron-2026-12-04-072651: `EnvironmentValues.subscript.getter` assertion failure).
    @ObservationIgnored public var openWindowByID: (@MainActor (String) -> Void)?
    /// Set once at launch, before any view reads it; nil when this build has no updater.
    @ObservationIgnored public var softwareUpdater: (any SoftwareUpdater)?

    // MARK: - Internals

    @ObservationIgnored let backend: (any FilterBackend)?
    @ObservationIgnored let evaluator: (any RuleEvaluating)?
    @ObservationIgnored let geoIP: (any GeoIPResolving)?
    @ObservationIgnored var geoLibrary: GeoIPLibrary?
    @ObservationIgnored var cityDownload: Task<Void, Never>?
    @ObservationIgnored var lastCityUpdateCheck: Date?
    @ObservationIgnored var lastCountryUpdateCheck: Date?
    /// Names the operators of remote networks on alerts. Empty until the network owner database is downloaded.
    @ObservationIgnored let ownerDatabase = NetworkOwnerDatabase()
    /// Replaced in tests.
    @ObservationIgnored var reverseLookup: @Sendable (String) async -> String? = { await ReverseDNS.lookup(ip: $0) }
    @ObservationIgnored var countryDownload: Task<Void, Never>?
    /// Downloads this month's (or, with no month, the newest) country database into the folder. Replaced in tests.
    @ObservationIgnored var fetchCountryDatabase: @Sendable (URL, String?) async throws -> Void = { folder, month in
        _ = try await CityDatabase.download(into: folder, edition: .country, onlyMonth: month)
        _ = try await CityDatabase.download(into: folder, edition: .asn, onlyMonth: month)
    }
    /// Told which country database location rules should be evaluated with, at once and after every change.
    @ObservationIgnored public var onCountryDatabaseChanged: ((URL?) -> Void)? {
        didSet { onCountryDatabaseChanged?(geoLibrary?.countryDatabaseURL) }
    }
    public internal(set) var countryDatabaseError: String?
    public internal(set) var countryDatabaseDate: Date?
    @ObservationIgnored var subscriptionUpdates: [UUID: Task<Void, Never>] = [:]
    /// API keys of credentialed blocklist feeds. In memory until `live()` installs the Keychain store.
    @ObservationIgnored public var feedCredentials: any FeedCredentialStore = InMemoryFeedCredentialStore()
    @ObservationIgnored var lastSubscriptionFailure: [UUID: Date] = [:]
    @ObservationIgnored var threatIntelFetcher = ThreatIntelFetcher()
    @ObservationIgnored var threatIntelChecks: [String: Task<Void, Never>] = [:]
    /// Back-off and expiry bookkeeping for threat-intel checks.
    @ObservationIgnored var threatIntelSchedule = ThreatIntelSchedule()
    /// Persisted verdicts and the day's request count.
    var threatIntelCache = ThreatIntelCache()
    /// True while a LAN neighbour-table refresh is running, so refreshes never pile up.
    @ObservationIgnored var lanRefreshInFlight = false
    @ObservationIgnored var aiExplainer = AlertExplainer()
    /// API keys of the hosted AI providers. In memory until `live()` installs the Keychain store.
    @ObservationIgnored var aiCredentials: any FeedCredentialStore = InMemoryFeedCredentialStore()
    /// Which providers have a key saved, so views need not ask the Keychain.
    var aiKeyed: Set<AIProvider> = []
    var aiModelChoices: [AIProvider: [String]] = [:]
    var aiModelProblem: String?
    /// Opt-in reputation verdicts, keyed by IP.
    public var threatVerdicts: [String: ThreatIntelVerdict] = [:]
    /// VirusTotal answers asked for by hand this session, keyed by the address, host name or URL checked.
    public var virusTotalReports: [String: VirusTotalReport] = [:]
    public var virusTotalBusy: Set<String> = []
    /// What every set-up provider said about an address when asked by hand, by provider.
    public var reputationAnswers: [String: [ThreatIntelProvider: ThreatIntelVerdict]] = [:]
    public var reputationBusy: Set<String> = []
    /// Shodan lookups made by hand this session, by address.
    public var shodanReports: [String: ShodanReport] = [:]
    public var shodanBusy: Set<String> = []
    public var shodanProblems: [String: String] = [:]
    public var censysReports: [String: CensysReport] = [:]
    public var censysBusy: Set<String> = []
    public var censysProblems: [String: String] = [:]
    /// Tranco popularity lookups made by hand this session, by base domain.
    public var trancoRanks: [String: TrancoRank] = [:]
    public var trancoBusy: Set<String> = []
    public var trancoProblems: [String: String] = [:]
    public var virusTotalProblems: [String: String] = [:]
    /// AI explanations, keyed by the subject id (alert id or host).
    public var aiExplanations: [String: String] = [:]
    public var aiRecommendations: [String: AIRecommendation] = [:]
    public var aiBusyIDs: Set<String> = []
    /// Best-effort reverse-DNS names for external IPs that the kernel left
    /// unnamed, filled lazily by housekeeping (see AppModel+Security).
    public var resolvedHosts: [String: String] = [:]
    /// The security feed recomputed by housekeeping over the last 24 h:
    /// detected alerts, the hardening audit and the privacy score.
    public internal(set) var securityAlerts: [SecurityAlert] = []
    public internal(set) var securityAudit: SecurityAudit?
    public internal(set) var privacyScore: PrivacyScore?
    /// Kill-chain correlator (Wiretap port): escalation lives across housekeeping
    /// passes, so it is stateful and deliberately not observed.
    @ObservationIgnored var killChain = KillChainCorrelator()
    /// Last occurredAt fed per alert id: the feed is recomputed each pass and the
    /// correlator must not double-count the same finding.
    @ObservationIgnored var killChainFed: [String: Date] = [:]
    /// Per-process traffic-metabolism baselines (Wiretap's FlowDNA) and the
    /// unattended-egress gate; both learn across housekeeping passes in one run.
    @ObservationIgnored var flowDNA = FlowDNAStore()
    @ObservationIgnored var presence = PresenceGate()
    /// (process, provider) pairs already reported as first AI contacts.
    public internal(set) var aiSeenContacts: Set<String> = []
    /// Per-app EWMA volume baselines and the last minute bucket
    /// already folded in; learned across housekeeping passes, persisted as JSON.
    @ObservationIgnored var volumeBaselines: [String: TrafficBaseline] = [:]
    @ObservationIgnored var baselineLastBucket: Int = 0
    /// Apps whose current deviation episode already raised an alert, so a
    /// sustained deviation alerts once, not once per minute.
    @ObservationIgnored var volumeDeviationAlerted: Set<String> = []
    /// False-positive marks: a (kind, entity) pair marked
    /// `suppressAfter` times stops surfacing until unmarked in Settings.
    /// Filled while the Local Services screen is open.
    var localServices: [LocalService] = []
    var localSockets: [LocalSocket] = []
    var mcpServers: [MCPServer] = []
    var runningMCP: Set<String> = []
    /// Programs and addresses seen connected to a listening service since launch, by service id.
    var seenClients: [String: [String: Date]] = [:]
    var modelAnswers: [String: LocalModelProbe.Answer] = [:]
    var alertFeedback = AlertFeedbackLedger()
    var detectionPolicies: [String: DetectionPolicy] = [:]
    @ObservationIgnored var handledReactions: [String: Date] = [:]
    /// Alert-fatigue snapshot for the current feed, recomputed with it.
    var alertFatigue = AlertFatigue()
    /// Offense history for auto-block escalation tiers. Persisted as JSON.
    @ObservationIgnored var offenseLedger = OffenseLedger()
    /// User-defined alert rules (Wiretap's customrules + Sigma imports). First match wins.
    public var customRules = CustomAlertRuleSet()
    /// Neighbouring devices from the system ARP/NDP tables (Wiretap's LAN map), refreshed by housekeeping.
    public internal(set) var lanDevices: [LanDevice] = []
    /// Live Bonjour/mDNS browsing (printers, Apple TV, HomeKit, Chromecast…). Feed-only:
    /// observations merge into `lanDevices`; browsing windows rotate from housekeeping.
    @ObservationIgnored var lanBonjour = BonjourWatcher()
    @ObservationIgnored var lanBonjourTask: Task<Void, Never>?
    /// LAN trust baseline (drifter-mac port, see Net/LanBaseline.swift): blessed devices and
    /// the new-comer window. `refreshLANDevices` folds live observations in and carries the
    /// trust state back onto the shown devices; the store itself persists under `lanBaseline`.
    @ObservationIgnored var lanBaseline = LanBaselineStore()
    /// LAN device addresses already announced through Notification Center, so a newcomer is
    /// notified once per run instead of once per housekeeping pass.
    @ObservationIgnored var notifiedNewLANDevices: Set<String> = []
    /// Attack-pattern engine (Alerts/AttackPatterns.swift): port scans, connection bursts,
    /// credential-guessing floods, exfiltration bursts. Stateful across housekeeping passes,
    /// so deliberately not observed.
    @ObservationIgnored var patternEngine = PatternEngine()
    /// Outbound alert webhooks: dispatcher + per-(kind, entity) dedup so a
    /// flapping detector sends one message, not one per refresh pass.
    @ObservationIgnored let webhookDispatcher = WebhookDispatcher()
    /// The hash chained record of changes and findings. Set once at launch; nil in previews and tests.
    @ObservationIgnored public var auditLog: AuditLog?
    @ObservationIgnored var auditedRules: [UUID: String]?
    /// Findings already audited and forwarded, with when.
    @ObservationIgnored var recordedFindings: [String: Date] = [:]
    /// Where captures for the analyzer go. Set once at launch; nil in previews and tests.
    @ObservationIgnored public var detonationFolder: URL?
    /// Captures made in this run, by finding.
    public var handoffs: [String: Handoff] = [:]
    @ObservationIgnored var sentSinkholeDomains: [String] = []
    /// Where `egronctl` connects. Set once at launch; nil in previews and tests.
    @ObservationIgnored public var controlSocketPath: String?
    @ObservationIgnored var controlServer: ControlServer?
    /// Results of the checks run from Settings.
    public var diagnostics: [DiagnosticCheck: DiagnosticOutcome] = [:]
    @ObservationIgnored var testAlertIDs: Set<UUID> = []
    @ObservationIgnored var redundancyIndex: (key: [String], index: BlocklistIndex)?
    /// Replaced in tests.
    @ObservationIgnored var sendSyslog: @Sendable (SyslogTarget, [String]) -> Void = { $0.send($1) }
    @ObservationIgnored var webhookLastDispatch: [String: Date] = [:]
    /// Per-flow cursors for the pattern engine: each pass feeds only the connections and
    /// bytes a flow record gained since the previous pass.
    @ObservationIgnored var patternCursors: [String: PatternFeedCursor] = [:]
    /// Critical findings that already engaged auto-lockdown, notified and went to the
    /// webhook (alert id to its `occurredAt`). Persisted, pruned after 24 hours, so a
    /// finding acts once instead of on every housekeeping pass.
    @ObservationIgnored var handledCriticals: [String: Date] = [:]
    /// Findings a detector reports only on the pass it fires (kill chains, flow drift,
    /// custom-rule hits), kept by id so they stay in the 24-hour feed.
    @ObservationIgnored var stickyAlerts: [String: SecurityAlert] = [:]
    /// Ransomware canaries (Security/Tripwire.swift). Nil while the setting is off.
    @ObservationIgnored var canaryMonitor: TripwireMonitor?
    /// The folder canaries are placed under. Tests point it at a temporary directory.
    @ObservationIgnored var canaryHome = FileManager.default.homeDirectoryForCurrentUser
    /// The canary files Egron currently maintains, for the Settings footer.
    public internal(set) var canaryPaths: [String] = []
    /// Loopback decoy listener. Nil while the setting is off or the port could not be bound.
    @ObservationIgnored var honeyPort: HoneyPortMonitor?
    /// The port Settings shows; nil while not listening.
    public internal(set) var honeyPortListening: UInt16?
    /// The honeyport tries this port first and falls back to an ephemeral one. Tests use 0.
    @ObservationIgnored var honeyPortPreferredPort: UInt16 = HoneyPortMonitor.defaultPort
    /// ARP-spoof and Wi-Fi twin detection, fed from the LAN refresh and the Wi-Fi state.
    @ObservationIgnored var spoofDetector = SpoofDetector()
    /// The current Wi-Fi access point's BSSID; reading it needs the same location
    /// permission as the network name. Tests replace it.
    @ObservationIgnored var currentWiFiBSSID: @MainActor () -> String? = { WiFiState.currentBSSID() }
    /// Local DNS resolver. Nil while DNS protection is off or could not start;
    /// `refreshDNSResolver` starts, restarts and stops it to match the settings.
    @ObservationIgnored var dnsResolver: DNSResolver?
    /// True while the local DNS resolver is listening. Observed, so Settings can tell "on" from "on but
    /// not running" (no valid upstream, port in use).
    public internal(set) var dnsResolverRunning = false
    /// Whether the filter extension answers the system's DNS queries.
    public internal(set) var dnsProxyState: DNSProxyState = .inactive
    /// What the filter extension's heartbeat says. `notConnected` in builds without it.
    public var extensionHealth = ExtensionHealth()
    /// Sends the rules and lists to the filter extension again. Unset in builds without one.
    @ObservationIgnored public var resyncFilter: (() -> Void)?
    /// Hands the DNS settings to the filter extension, nil when protection is off. Unset in builds without one.
    @ObservationIgnored public var onDNSProxyChanged: ((DNSProxySettings?) -> Void)?
    /// The port the resolver binds. Tests use 0 (an ephemeral port).
    @ObservationIgnored var dnsResolverPort: UInt16 = DNSResolver.defaultPort
    /// Latest security checkup report; nil until the user runs one from Settings.
    public var securityCheckupReport: SecurityCheckupReport?
    /// True while a checkup runs so its button can disable itself.
    public var checkupRunning = false
    /// Per (rule|entity|connection-end) hit accounting: the counters move once per real
    /// connection update, not once per housekeeping recompute over the same window.
    @ObservationIgnored var customFed: [String: Date] = [:]
    @ObservationIgnored var locationRefresh: Task<Void, Never>?
    @ObservationIgnored let alertQueue: (any AlertQueueing)?
    @ObservationIgnored let store: Store
    @ObservationIgnored var appInstalled: @Sendable (AppRef) -> Bool = RuleAnalyzer.defaultAppInstalled
    /// The installed application with a bundle identifier, for service blocking.
    @ObservationIgnored var installedServiceApp: (String) -> AppRef? = AppModel.defaultInstalledApp
    @ObservationIgnored var flows: [String: Connection] = [:]
    @ObservationIgnored var dirtyFlowIDs: Set<String> = []
    @ObservationIgnored var dirtyRuleIDs: Set<UUID> = []
    @ObservationIgnored var dirtyBlocklistIDs: Set<UUID> = []
    @ObservationIgnored var flowChanges = FlowChanges()
    @ObservationIgnored var analysisRevision = 0
    @ObservationIgnored var undecidedCache = UndecidedCache()
    @ObservationIgnored var analysisCache = AnalysisCache()
    @ObservationIgnored var dataVersion = 0
    @ObservationIgnored var trafficCache = TrafficCache()
    @ObservationIgnored var trackerCache = TrackerReportCache()
    @ObservationIgnored var reevaluation: Task<Void, Never>?
    @ObservationIgnored var verdictsStale = false
    @ObservationIgnored var overflowNoticed = false
    @ObservationIgnored var alertSound: @MainActor () -> Void = { NSSound.beep() }
    @ObservationIgnored var lastAlertSoundAt: Date = .distantPast
    static let alertSoundInterval: TimeInterval = 2
    @ObservationIgnored var loginItem: any LoginItemControlling = SystemLoginItem()
    @ObservationIgnored var licenseService: (any LicenseService)?
    @ObservationIgnored var licenseVault: (any LicenseVault)?
    @ObservationIgnored var monitorExpansionSeeded = false
    @ObservationIgnored var watchesNetwork = true
    @ObservationIgnored var networkWatcher: NetworkWatcher?
    /// Runs only while the user chose Location Services for the map (and `watchesNetwork` is on).
    @ObservationIgnored var homeLocator: HomeLocator?
    @ObservationIgnored var regionHomeLocation: GeoLocation?
    /// The last Location Services position, rounded to about a kilometre. Held in memory only, never stored.
    @ObservationIgnored var homeLocationFix: GeoPoint?
    /// Ends "Until Quit" rules when the app's last process exits, command-line tools included (set by `start()`).
    @ObservationIgnored var exitWatcher: ProcessExitWatcher?
    /// Clears `pause` when a timed pause runs out.
    @ObservationIgnored var pauseExpiry: Task<Void, Never>?
    @ObservationIgnored var networkReported = false
    @ObservationIgnored var blockedTodayStart: Int?
    @ObservationIgnored var clock: () -> Date = { Date() }
    /// When the Mac started (`kern.boottime`), which unlike `now - systemUptime` does not move while it sleeps.
    @ObservationIgnored var systemBoot: () -> Date = SystemBoot.time
    @ObservationIgnored var loginSession: () -> Int? = LoginSession.id
    /// The routers and DNS servers in use, which are never blocked automatically.
    @ObservationIgnored var infrastructureAddresses: () -> Set<String> = { NetworkInfrastructure.addresses() }
    @ObservationIgnored var accumulatedIn: Double = 0
    @ObservationIgnored var accumulatedOut: Double = 0
    @ObservationIgnored var accumulatedByApp: [String: Double] = [:]
    /// Per-rule byte accumulators for `secondTick`, fed from `ConnectionEvent.traffic`.
    @ObservationIgnored var accumulatedRuleIn: [UUID: Double] = [:]
    @ObservationIgnored var accumulatedRuleOut: [UUID: Double] = [:]
    @ObservationIgnored var lastTick = Date()
    @ObservationIgnored var tickedDataVersion = -1
    @ObservationIgnored var tickedBucket = -1
    @ObservationIgnored var started = false
    @ObservationIgnored var tasks: [Task<Void, Never>] = []
    @ObservationIgnored var persistence: AsyncStream<PersistOp>.Continuation
    @ObservationIgnored var persistenceWriter: Task<Void, Never>?
    @ObservationIgnored let log = Logger(subsystem: "io.egron.app", category: "model")

    // MARK: - Construction

    /// Without a backend the status is `.unavailable`; `start()` loads persisted state.
    public init(store: Store, backend: (any FilterBackend)? = nil, evaluator: (any RuleEvaluating)? = nil,
                geoIP: (any GeoIPResolving)? = nil, alertQueue: (any AlertQueueing)? = nil) {
        self.store = store
        self.backend = backend
        self.evaluator = evaluator
        self.geoIP = geoIP
        self.alertQueue = alertQueue
        let (stream, continuation) = AsyncStream<PersistOp>.makeStream(bufferingPolicy: .unbounded)
        self.persistence = continuation
        self.persistenceWriter = Task { [weak self] in
            for await op in stream {
                guard let store = self?.store else { break }
                do { try await op.apply(to: store) }
                catch { self?.persistenceFailed(error) }
            }
        }
    }

    /// Falls back to an in-memory store, reported through `lastError`, if the database cannot be opened.
    static let lastRouteKey = "lastRoute"

    public static func live(backend: (any FilterBackend)? = nil, evaluator: (any RuleEvaluating)? = nil,
                            geoIP: (any GeoIPResolving)? = nil, alertQueue: (any AlertQueueing)? = nil) -> AppModel {
        var startupError: ModelError?
        let store: Store
        do { store = try Store(location: .file(Store.defaultURL())) }
        catch {
            startupError = ModelError(title: "Can’t open the Egron database",
                                      message: "Changes will not be saved. \(error.localizedDescription)")
            store = (try? Store(location: .memory)) ?? { fatalError("in-memory SQLite unavailable") }()
        }
        let model = AppModel(store: store, backend: backend, evaluator: evaluator, geoIP: geoIP, alertQueue: alertQueue)
        model.feedCredentials = KeychainFeedCredentialStore()
        model.useAIKeys(KeychainFeedCredentialStore(service: "io.egron.app.ai", label: "Egron AI provider key"))
        if let raw = UserDefaults.standard.string(forKey: lastRouteKey), let last = Route(rawValue: raw) { model.route = last }
        model.lastError = startupError
        return model
    }

    public static var preview: AppModel {
        let store = (try? Store(location: .memory)) ?? { fatalError("in-memory SQLite unavailable") }()
        let model = AppModel(store: store)
        model.bootstrapDefaults()
        model.isLoaded = true
        return model
    }
}

// MARK: - Derived state

extension AppModel {
    public var activeProfile: Profile? { profiles.first { $0.id == activeProfileID } }

    public var statusText: String { status.text }

    public var statusSubtitle: String {
        var s = mode.longTitle
        if let p = activeProfile { s += ", Profile “\(p.name)”" }
        return s
    }

    /// The menu bar header text, short enough for two lines so the panel never changes height.
    public var menuBarStatusText: String {
        if status == .active && !filterEnabled { return "Protection is off" }
        if status.isFiltering, lockdown { return "Lockdown is on" }
        if status.isFiltering, let pause { return pause.until.map { "Paused until \($0.formatted(date: .omitted, time: .shortened))" } ?? "Paused until restart" }
        return status.isFiltering ? "\(status.text), \(mode.longTitle)" : status.text
    }

    public var connectionCount: Int { connectionsSince(Date().addingTimeInterval(-monitorRange.duration)).count }
    public var ruleCount: Int { rules.count }

    public var currentAlert: PendingAlert? {
        pendingAlerts.indices.contains(alertIndex) ? pendingAlerts[alertIndex] : nil
    }

    public var engineConfiguration: RuleEngine.Configuration {
        RuleEngine.Configuration(rules: enforcedRules, groups: groups, blocklists: enforcedBlocklists, appGroups: appGroups,
                                 profile: activeProfile, mode: mode, filterEnabled: filterEnabled,
                                 allowIncomingFromLocalNetwork: settings.allowIncomingFromLocalNetwork, pause: pause,
                                 lockdown: lockdown, monitorOnly: monitorOnly, order: evaluationOrder, hostGroups: hostGroups, portGroups: portGroups)
    }

    public func evaluate(_ flow: FlowDescriptor, now: Date = Date()) -> Verdict? {
        evaluator?.evaluate(flow, configuration: engineConfiguration, now: now)
    }
}

// MARK: - Persistence pipeline

enum PersistOp: Sendable {
    case rules([Rule]), deleteRules([UUID])
    case groups([RuleGroup]), deleteGroup(UUID)
    case appGroups([AppGroup]), deleteAppGroup(UUID)
    case profiles([Profile]), deleteProfile(UUID)
    case blocklist(Blocklist, withEntries: Bool), deleteBlocklist(UUID)
    case connections([Connection])
    case log([LogEntry])
    case traffic([TrafficLedger.Row])
    case apps([AppIdentity])
    case setting(String, String)
    case appSettings(AppSettings)
    case clearHistory
    case prune(now: Date, retentionDays: Int, cutoffs: [TrafficResolution: Int])
    case replaceRules(groups: [RuleGroup], rules: [Rule])
    case barrier(CheckedContinuation<Void, Never>)

    func apply(to store: Store) async throws {
        switch self {
        case .rules(let r): try await store.save(rules: r)
        case .deleteRules(let ids): try await store.deleteRules(ids: ids)
        case .groups(let g): try await store.save(groups: g)
        case .deleteGroup(let id): try await store.deleteGroup(id: id)
        case .appGroups(let g): try await store.save(appGroups: g)
        case .deleteAppGroup(let id): try await store.deleteAppGroup(id: id)
        case .profiles(let p): try await store.save(profiles: p)
        case .deleteProfile(let id): try await store.deleteProfile(id: id)
        case .blocklist(let b, let withEntries): try await store.save(blocklist: b, replacingEntries: withEntries)
        case .deleteBlocklist(let id): try await store.deleteBlocklist(id: id)
        case .connections(let c): try await store.save(connections: c)
        case .log(let entries): try await store.append(log: entries)
        case .traffic(let rows): try await store.save(trafficRows: rows)
        case .apps(let a): try await store.saveApps(a)
        case .setting(let k, let v): try await store.setSetting(k, v)
        case .appSettings(let s): try await store.saveAppSettings(s)
        case .clearHistory: try await store.clearHistory()
        case .prune(let now, let days, let cutoffs): try await store.pruneHistory(now: now, connectionRetentionDays: days, ledgerCutoffs: cutoffs)
        case .replaceRules(let g, let r): try await store.replaceRules(groups: g, rules: r)
        case .barrier(let c): c.resume()
        }
    }
}

extension AppModel {
    func persist(_ op: PersistOp) { persistence.yield(op) }

    func persistenceFailed(_ error: Error) {
        log.error("persistence failed: \(String(describing: error), privacy: .public)")
        lastError = ModelError(title: "Couldn’t save changes", message: error.localizedDescription)
    }

    public func flushPersistence() async {
        await settleVerdicts()
        flushDirtyState()
        await withCheckedContinuation { persist(.barrier($0)) }
    }

    func flushDirtyState() {
        if !pendingLog.isEmpty {
            persist(.log(pendingLog))
            pendingLog.removeAll()
            logRevision &+= 1
        }
        if !dirtyFlowIDs.isEmpty {
            persist(.connections(dirtyFlowIDs.compactMap { flows[$0] }))
            dirtyFlowIDs.removeAll()
        }
        if !dirtyRuleIDs.isEmpty {
            let changed = rules.filter { dirtyRuleIDs.contains($0.id) }
            persist(.rules(changed))
            dirtyRuleIDs.removeAll()
        }
        for id in dirtyBlocklistIDs { if let b = blocklists.first(where: { $0.id == id }) { persist(.blocklist(b, withEntries: false)) } }
        dirtyBlocklistIDs.removeAll()
        if ledger.hasDirtyRows {
            persist(.traffic(ledger.takeDirty()))
            persist(.apps(Array(ledger.apps.values)))
        }
    }
}
