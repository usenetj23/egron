import Foundation

/// User preferences, persisted as one JSON value in the store.
public struct AppSettings: Sendable, Codable, Hashable {

    /// Where the ransomware canary files go, relative to the user's home folder.
    public enum CanaryLocation: String, Sendable, Codable, CaseIterable {
        case documentsAndDesktop, documents, desktop

        public var title: String {
            switch self {
            case .documentsAndDesktop: "Documents and Desktop"
            case .documents: "Documents"
            case .desktop: "Desktop"
            }
        }

        /// Folder names inside the home folder.
        public var folders: [String] {
            switch self {
            case .documentsAndDesktop: ["Documents", "Desktop"]
            case .documents: ["Documents"]
            case .desktop: ["Desktop"]
            }
        }
    }

    public var showMenuBarIcon: Bool = true
    /// What the menu bar item shows besides, or instead of, the mark.
    public var menuBarItem = MenuBarItemStyle()
    /// Keep the Dock icon even with no window open. It also shows while a window is open, or the menu bar icon is hidden.
    public var showDockIcon: Bool = false
    public var launchAtLogin: Bool = false
    public var showAlerts: Bool = true
    public var playAlertSound: Bool = false
    public var historyRetentionDays: Int = 90
    public var switchProfilesAutomatically: Bool = true
    public var showLocations: Bool = true
    public var defaultAlertScope: AlertDecision.ServerScope = .domain
    public var defaultAlertRemember: AlertDecision.Remember = .forever
    /// Monitoring-only mode sees addresses, not names. When on, Egron resolves the host name of each new remote address with a reverse DNS query to the configured DNS server. Off by default.
    public var resolveHostNames: Bool = false
    /// Asks the SANS Internet Storm Center about a port when the person clicks Look Up. Off by default.
    public var lookUpPorts: Bool = false
    /// Incoming connections no rule decides are allowed from the local network.
    public var allowIncomingFromLocalNetwork: Bool = true
    /// Fetch the new DB-IP City Lite release each month. Only applies once the user downloaded it. Off by default.
    public var updateCityDatabaseMonthly: Bool = false
    /// Fetch the new DB-IP Country Lite release each month, which location rules are evaluated with. Off by default.
    public var updateCountryDatabaseMonthly: Bool = false
    /// Where "You" is drawn on the map. Region by default, which needs no permission and contacts nothing.
    public var homeLocationSource: HomeLocationSource = .region
    /// The spot the user chose with Set My Location Here; used while `homeLocationSource` is `.pinned`.
    public var pinnedHomeLocation: GeoPoint?
    /// ⌘Q and Quit in the menu bar panel ask before quitting.
    public var askBeforeQuitting: Bool = true
    /// Download subscribed blocklists again when their refresh interval passes. On by default.
    public var autoUpdateBlocklists: Bool = true
    /// Opt-in reputation checks for new remote addresses. Off by default; the IP alone goes to the provider.
    public var threatIntelProvider: ThreatIntelProvider = .none
    public var threatIntelAPIKey: String = ""
    /// Platform address when the provider is OpenCTI.
    public var threatIntelBaseURL: String = ""
    /// Key for looking up an address at Shodan by hand. Empty leaves Shodan off.
    public var shodanAPIKey: String = ""
    /// Personal access token and optional organization for looking up an address at Censys by hand.
    public var censysToken: String = ""
    public var censysOrganizationID: String = ""
    /// Providers tried when the main one has used up its quota or its key is refused, in this order. One per provider.
    public var threatIntelBackups: [ThreatIntelAccount] = []
    /// AbuseIPDB checks per day the account allows.
    public var abuseIPDBDailyLimit: Int = AppSettings.abuseIPDBPlans[0].limit
    /// The main provider and then the backups, those that are set up.
    public var threatIntelAccounts: [ThreatIntelAccount] {
        let main = ThreatIntelAccount(id: ThreatIntelAccount.primaryID, provider: threatIntelProvider, apiKey: threatIntelAPIKey,
                                      baseURL: threatIntelBaseURL,
                                      dailyLimit: threatIntelProvider == .abuseipdb ? abuseIPDBDailyLimit : nil)
        var seen = Set<ThreatIntelProvider>()
        return ([main] + threatIntelBackups).filter { $0.isConfigured && seen.insert($0.provider).inserted }
    }

    public static let abuseIPDBPlans: [(name: String, limit: Int)] = [
        ("Standard", 1_000), ("Webmaster", 3_000), ("Supporter", 5_000), ("Basic", 10_000), ("Premium", 50_000),
    ]
    /// Opt-in natural-language explanations from an OpenAI-compatible model. Off by default.
    public var aiExplanationsEnabled: Bool = false
    /// Loopback by default (OMLX, Ollama's /v1, llama.cpp server…).
    public var aiEndpointURL: String = "http://127.0.0.1:8000/v1"
    public var aiModel: String = ""
    public var aiProvider: AIProvider = .custom
    /// The model chosen for each provider other than the custom server, which keeps `aiModel`.
    public var aiProviderModels: [String: String] = [:]
    /// Security alerts the user chose to ignore: detection kinds and hosts.
    public var alertsIgnoredKinds: [String] = []
    public var alertsIgnoredHosts: [String] = []
    /// Learn per-app volume baselines (EWMA over minute buckets) and raise a
    /// "volume deviation" finding when an app exceeds its own learned normal.
    public var volumeBaselineEnabled: Bool = true
    /// Master switch for system notifications; the per-category switches below only apply while this is on.
    public var notificationsEnabled: Bool = true
    /// Notify when a connection prompt is waiting for an answer (Alert Mode off).
    public var notifyOnPrompts: Bool = true
    /// Notify on new high/critical security findings.
    public var notifyOnThreats: Bool = true
    /// Notify when a device appears on the local network that was never blessed.
    public var notifyOnDevices: Bool = true
    /// Require biometrics/password before settings and rules can be edited (the settings lock).
    public var settingsEditingProtected: Bool = false
    /// First-run onboarding was dismissed; the sheet only shows while this is false.
    public var hasCompletedOnboarding: Bool = false
    /// Local DNS protection (block/override/sinkhole) is on. The resolver itself is wired separately.
    public var dnsProtectionEnabled: Bool = false
    /// Upstream resolver URL for the local DNS protection: plain UDP (1.1.1.1), DoT (dns.cloudflare.com:853) or DoH (https://…/dns-query).
    public var dnsUpstreamURL: String = ""
    /// Domain suffixes the local DNS protection blocks, one per line in the settings UI.
    public var dnsBlockedSuffixes: [String] = []
    /// DNS record type numbers that DNS protection refuses.
    public var dnsBlockedTypes: [Int] = []
    /// Hosts file lines (address, then names) that DNS protection answers itself.
    public var dnsOverrides: [String] = []
    /// Where blocked names point; empty answers that they do not exist.
    public var dnsSinkholeAddress: String = ""
    /// Syslog server (`host` or `host:port`) findings are sent to over UDP; empty sends nothing.
    public var syslogTarget: String = ""
    /// DNS protection also answers the domains blocklists and blanket deny rules block.
    public var dnsSinkholeBlocklists: Bool = false
    /// The program findings' captures are handed to; empty hands them to nothing.
    public var detonationAnalyzerPath: String = ""
    /// `egronctl` may talk to the running app.
    public var commandLineEnabled: Bool = false
    public var syslogFormat: SyslogFormat = .rfc3164
    /// Mark rules the app auto-creates from an alert answer as unapproved, so they land in the review queue
    /// instead of silently joining the main list (LuLu's "Mark new rules as unapproved"). Rules the user makes
    /// in the editor are always approved.
    public var markAutoRulesUnapproved: Bool = true
    /// Auto-block rules created by the attack-pattern engine (Alerts/AttackPatterns.swift).
    /// Off by default: the engine then only raises alerts, and blocking stays a manual decision.
    public var attackPatternAutoBlockEnabled: Bool = false
    /// How long an auto-block rule created by the attack-pattern engine stays in force.
    public var attackPatternAutoBlockTTLMinutes: Int = 15
    /// Auto-response: flip Lockdown on when a new critical security finding lands.
    /// Off by default — taking the whole machine offline is a decision, not a default.
    public var autoLockdownOnCritical: Bool = false
    /// Outbound alert webhook (Discord/Slack accept the generic JSON POST; Telegram
    /// bot URLs are routed through sendMessage and need the chat id below).
    /// Empty = disabled. Only critical findings are dispatched.
    public var webhookURL: String = ""
    public var webhookTelegramChatID: String = ""
    /// Findings at or before this instant were cleared from the feed; detectors re-run over the same
    /// window without resurrecting them. Nil = never cleared.
    public var alertsClearedAt: Date?
    /// Ransomware canaries: decoy files Egron writes and watches. Off by default, because
    /// turning it on writes files into the user's folders.
    public var tripwireCanariesEnabled: Bool = false
    public var tripwireCanaryLocation: CanaryLocation = .documentsAndDesktop
    /// A loopback UDP decoy listener. Off by default: it opens a socket the user did not ask for.
    public var honeyPortEnabled: Bool = false
    /// ARP-spoof and Wi-Fi twin detection from tables and Wi-Fi state macOS already has.
    /// On by default: it is read-only and sends nothing on the network.
    public var spoofDetectionEnabled: Bool = true

    public init() {}

    private enum CodingKeys: String, CodingKey {
        case showMenuBarIcon, menuBarItem, showDockIcon, launchAtLogin, showAlerts, playAlertSound, historyRetentionDays
        case switchProfilesAutomatically, showLocations, defaultAlertScope, defaultAlertRemember, resolveHostNames, lookUpPorts
        case allowIncomingFromLocalNetwork, updateCityDatabaseMonthly, homeLocationSource, pinnedHomeLocation
        case updateCountryDatabaseMonthly
        case askBeforeQuitting
        case autoUpdateBlocklists
        case threatIntelProvider, threatIntelAPIKey, threatIntelBaseURL, shodanAPIKey, censysToken, censysOrganizationID, threatIntelBackups, abuseIPDBDailyLimit
        case aiExplanationsEnabled, aiEndpointURL, aiModel, aiProvider, aiProviderModels, alertsClearedAt
        case notificationsEnabled, notifyOnPrompts, notifyOnThreats, notifyOnDevices
        case settingsEditingProtected, hasCompletedOnboarding
        case dnsProtectionEnabled, dnsUpstreamURL, dnsBlockedSuffixes, dnsOverrides, dnsSinkholeAddress, dnsBlockedTypes, syslogTarget, syslogFormat, dnsSinkholeBlocklists, detonationAnalyzerPath, commandLineEnabled, markAutoRulesUnapproved,
             attackPatternAutoBlockEnabled, attackPatternAutoBlockTTLMinutes, autoLockdownOnCritical,
             webhookURL, webhookTelegramChatID
        case tripwireCanariesEnabled, tripwireCanaryLocation, honeyPortEnabled, spoofDetectionEnabled
        case alertsIgnoredKinds, alertsIgnoredHosts, volumeBaselineEnabled
    }

    /// Tolerant decoding: keys added in later versions fall back to their defaults.
    public init(from decoder: Decoder) throws {
        self.init()
        let c = try decoder.container(keyedBy: CodingKeys.self)
        showMenuBarIcon = try c.decodeIfPresent(Bool.self, forKey: .showMenuBarIcon) ?? showMenuBarIcon
        menuBarItem = try c.decodeIfPresent(MenuBarItemStyle.self, forKey: .menuBarItem)
            ?? MenuBarItemStyle(earlier: decoder.container(keyedBy: EarlierMenuBarKeys.self))
        showDockIcon = try c.decodeIfPresent(Bool.self, forKey: .showDockIcon) ?? showDockIcon
        launchAtLogin = try c.decodeIfPresent(Bool.self, forKey: .launchAtLogin) ?? launchAtLogin
        showAlerts = try c.decodeIfPresent(Bool.self, forKey: .showAlerts) ?? showAlerts
        playAlertSound = try c.decodeIfPresent(Bool.self, forKey: .playAlertSound) ?? playAlertSound
        historyRetentionDays = try c.decodeIfPresent(Int.self, forKey: .historyRetentionDays) ?? historyRetentionDays
        switchProfilesAutomatically = try c.decodeIfPresent(Bool.self, forKey: .switchProfilesAutomatically) ?? switchProfilesAutomatically
        showLocations = try c.decodeIfPresent(Bool.self, forKey: .showLocations) ?? showLocations
        defaultAlertScope = try c.decodeIfPresent(AlertDecision.ServerScope.self, forKey: .defaultAlertScope) ?? defaultAlertScope
        defaultAlertRemember = try c.decodeIfPresent(AlertDecision.Remember.self, forKey: .defaultAlertRemember) ?? defaultAlertRemember
        resolveHostNames = try c.decodeIfPresent(Bool.self, forKey: .resolveHostNames) ?? resolveHostNames
        lookUpPorts = try c.decodeIfPresent(Bool.self, forKey: .lookUpPorts) ?? lookUpPorts
        allowIncomingFromLocalNetwork = try c.decodeIfPresent(Bool.self, forKey: .allowIncomingFromLocalNetwork) ?? allowIncomingFromLocalNetwork
        updateCityDatabaseMonthly = try c.decodeIfPresent(Bool.self, forKey: .updateCityDatabaseMonthly) ?? updateCityDatabaseMonthly
        updateCountryDatabaseMonthly = try c.decodeIfPresent(Bool.self, forKey: .updateCountryDatabaseMonthly) ?? updateCountryDatabaseMonthly
        // A value written by a later version that this one does not know falls back to the region.
        homeLocationSource = (try? c.decodeIfPresent(HomeLocationSource.self, forKey: .homeLocationSource)) ?? homeLocationSource
        pinnedHomeLocation = try c.decodeIfPresent(GeoPoint.self, forKey: .pinnedHomeLocation)
        askBeforeQuitting = try c.decodeIfPresent(Bool.self, forKey: .askBeforeQuitting) ?? askBeforeQuitting
        autoUpdateBlocklists = try c.decodeIfPresent(Bool.self, forKey: .autoUpdateBlocklists) ?? autoUpdateBlocklists
        threatIntelProvider = try c.decodeIfPresent(ThreatIntelProvider.self, forKey: .threatIntelProvider) ?? threatIntelProvider
        threatIntelAPIKey = try c.decodeIfPresent(String.self, forKey: .threatIntelAPIKey) ?? threatIntelAPIKey
        threatIntelBaseURL = try c.decodeIfPresent(String.self, forKey: .threatIntelBaseURL) ?? threatIntelBaseURL
        abuseIPDBDailyLimit = try c.decodeIfPresent(Int.self, forKey: .abuseIPDBDailyLimit) ?? abuseIPDBDailyLimit
        shodanAPIKey = try c.decodeIfPresent(String.self, forKey: .shodanAPIKey) ?? shodanAPIKey
        censysToken = try c.decodeIfPresent(String.self, forKey: .censysToken) ?? censysToken
        censysOrganizationID = try c.decodeIfPresent(String.self, forKey: .censysOrganizationID) ?? censysOrganizationID
        threatIntelBackups = try c.decodeIfPresent([ThreatIntelAccount].self, forKey: .threatIntelBackups) ?? threatIntelBackups
        aiExplanationsEnabled = try c.decodeIfPresent(Bool.self, forKey: .aiExplanationsEnabled) ?? aiExplanationsEnabled
        aiEndpointURL = try c.decodeIfPresent(String.self, forKey: .aiEndpointURL) ?? aiEndpointURL
        aiModel = try c.decodeIfPresent(String.self, forKey: .aiModel) ?? aiModel
        aiProvider = (try? c.decodeIfPresent(AIProvider.self, forKey: .aiProvider)) ?? aiProvider
        aiProviderModels = try c.decodeIfPresent([String: String].self, forKey: .aiProviderModels) ?? aiProviderModels
        alertsClearedAt = try c.decodeIfPresent(Date.self, forKey: .alertsClearedAt)
        notificationsEnabled = try c.decodeIfPresent(Bool.self, forKey: .notificationsEnabled) ?? notificationsEnabled
        notifyOnPrompts = try c.decodeIfPresent(Bool.self, forKey: .notifyOnPrompts) ?? notifyOnPrompts
        notifyOnThreats = try c.decodeIfPresent(Bool.self, forKey: .notifyOnThreats) ?? notifyOnThreats
        notifyOnDevices = try c.decodeIfPresent(Bool.self, forKey: .notifyOnDevices) ?? notifyOnDevices
        settingsEditingProtected = try c.decodeIfPresent(Bool.self, forKey: .settingsEditingProtected) ?? settingsEditingProtected
        hasCompletedOnboarding = try c.decodeIfPresent(Bool.self, forKey: .hasCompletedOnboarding) ?? hasCompletedOnboarding
        dnsProtectionEnabled = try c.decodeIfPresent(Bool.self, forKey: .dnsProtectionEnabled) ?? dnsProtectionEnabled
        dnsUpstreamURL = try c.decodeIfPresent(String.self, forKey: .dnsUpstreamURL) ?? dnsUpstreamURL
        dnsBlockedSuffixes = try c.decodeIfPresent([String].self, forKey: .dnsBlockedSuffixes) ?? dnsBlockedSuffixes
        dnsOverrides = try c.decodeIfPresent([String].self, forKey: .dnsOverrides) ?? dnsOverrides
        dnsSinkholeAddress = try c.decodeIfPresent(String.self, forKey: .dnsSinkholeAddress) ?? dnsSinkholeAddress
        dnsBlockedTypes = try c.decodeIfPresent([Int].self, forKey: .dnsBlockedTypes) ?? dnsBlockedTypes
        syslogTarget = try c.decodeIfPresent(String.self, forKey: .syslogTarget) ?? syslogTarget
        dnsSinkholeBlocklists = try c.decodeIfPresent(Bool.self, forKey: .dnsSinkholeBlocklists) ?? dnsSinkholeBlocklists
        detonationAnalyzerPath = try c.decodeIfPresent(String.self, forKey: .detonationAnalyzerPath) ?? detonationAnalyzerPath
        commandLineEnabled = try c.decodeIfPresent(Bool.self, forKey: .commandLineEnabled) ?? commandLineEnabled
        syslogFormat = try c.decodeIfPresent(SyslogFormat.self, forKey: .syslogFormat) ?? syslogFormat
        markAutoRulesUnapproved = try c.decodeIfPresent(Bool.self, forKey: .markAutoRulesUnapproved) ?? markAutoRulesUnapproved
        attackPatternAutoBlockEnabled = try c.decodeIfPresent(Bool.self, forKey: .attackPatternAutoBlockEnabled) ?? attackPatternAutoBlockEnabled
        attackPatternAutoBlockTTLMinutes = try c.decodeIfPresent(Int.self, forKey: .attackPatternAutoBlockTTLMinutes) ?? attackPatternAutoBlockTTLMinutes
        autoLockdownOnCritical = try c.decodeIfPresent(Bool.self, forKey: .autoLockdownOnCritical) ?? autoLockdownOnCritical
        webhookURL = try c.decodeIfPresent(String.self, forKey: .webhookURL) ?? webhookURL
        webhookTelegramChatID = try c.decodeIfPresent(String.self, forKey: .webhookTelegramChatID) ?? webhookTelegramChatID
        tripwireCanariesEnabled = try c.decodeIfPresent(Bool.self, forKey: .tripwireCanariesEnabled) ?? tripwireCanariesEnabled
        // An unknown location (written by a newer version) falls back to the default instead of failing the decode.
        tripwireCanaryLocation = (try? c.decodeIfPresent(CanaryLocation.self, forKey: .tripwireCanaryLocation)) ?? tripwireCanaryLocation
        honeyPortEnabled = try c.decodeIfPresent(Bool.self, forKey: .honeyPortEnabled) ?? honeyPortEnabled
        spoofDetectionEnabled = try c.decodeIfPresent(Bool.self, forKey: .spoofDetectionEnabled) ?? spoofDetectionEnabled
        alertsIgnoredKinds = try c.decodeIfPresent([String].self, forKey: .alertsIgnoredKinds) ?? alertsIgnoredKinds
        alertsIgnoredHosts = try c.decodeIfPresent([String].self, forKey: .alertsIgnoredHosts) ?? alertsIgnoredHosts
        volumeBaselineEnabled = try c.decodeIfPresent(Bool.self, forKey: .volumeBaselineEnabled) ?? volumeBaselineEnabled
    }
}
