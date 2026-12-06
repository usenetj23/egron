import Foundation

/// What Egron does with a connection no rule decides.
public enum OperatingMode: String, Sendable, Codable, CaseIterable, Hashable, Identifiable {
    case alert, silentAllow, silentDeny

    public var id: String { rawValue }
    public var title: String {
        switch self { case .alert: "Alert"; case .silentAllow: "Silent Allow"; case .silentDeny: "Silent Deny" }
    }
    public var longTitle: String { self == .alert ? "Alert Mode" : title }
    public var summary: String {
        switch self {
        case .alert: "Ask me about connections that don’t match a rule. Existing rules always apply first."
        case .silentAllow: "Allow unknown connections silently and log them. Review them later in Network Monitor."
        case .silentDeny: "Deny unknown connections silently and log them. Only connections with an Allow rule go through."
        }
    }
    public var defaultAction: RuleAction {
        switch self { case .alert: .ask; case .silentAllow: .allow; case .silentDeny: .deny }
    }
    public var symbolName: String {
        switch self { case .alert: "bell.badge"; case .silentAllow: "checkmark.circle"; case .silentDeny: "xmark.circle" }
    }
}

/// Default for incoming connections that no rule decides (profiles set this independently of the mode).
public enum IncomingDefault: String, Sendable, Codable, CaseIterable, Hashable {
    case allow, deny
    public var title: String { self == .allow ? "Allow" : "Deny" }
    public var action: RuleAction { self == .allow ? .allow : .deny }
}

public struct NetworkContext: Sendable, Hashable, Codable {
    public var ssid: String?
    public var isEthernet: Bool
    public init(ssid: String? = nil, isEthernet: Bool = false) { self.ssid = ssid; self.isEthernet = isEthernet }
}

/// A named configuration: which rule groups and blocklists apply, the default behaviour, and when to switch to it.
public struct Profile: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var name: String
    public var symbolName: String
    public var mode: OperatingMode
    public var incomingDefault: IncomingDefault
    public var wifiNetworks: [String]
    public var activatesOnEthernet: Bool
    /// Used when no profile matches the network.
    public var isFallback: Bool
    public var autoSwitch: Bool
    public var enabledGroupIDs: Set<UUID>
    public var enabledBlocklistIDs: Set<UUID>
    public var sortOrder: Int
    /// When set, the profile switches on while the schedule is open.
    public var scheduleID: UUID?

    public init(id: UUID = UUID(), name: String, symbolName: String = "person.crop.circle", mode: OperatingMode = .alert,
                incomingDefault: IncomingDefault = .allow, wifiNetworks: [String] = [],
                activatesOnEthernet: Bool = false, isFallback: Bool = false, autoSwitch: Bool = true,
                enabledGroupIDs: Set<UUID> = [], enabledBlocklistIDs: Set<UUID> = [], sortOrder: Int = 0) {
        self.id = id; self.name = name; self.symbolName = symbolName; self.mode = mode
        self.incomingDefault = incomingDefault; self.wifiNetworks = wifiNetworks
        self.activatesOnEthernet = activatesOnEthernet; self.isFallback = isFallback; self.autoSwitch = autoSwitch
        self.enabledGroupIDs = enabledGroupIDs; self.enabledBlocklistIDs = enabledBlocklistIDs; self.sortOrder = sortOrder
    }

    public var subtitle: String {
        var parts: [String] = []
        if autoSwitch, !wifiNetworks.isEmpty { parts.append("Wi-Fi " + wifiNetworks.map { "“\($0)”" }.joined(separator: ", ")) }
        if autoSwitch, activatesOnEthernet { parts.append("Ethernet") }
        if isFallback { parts.insert("Fallback for unknown networks", at: 0) }
        if parts.isEmpty { parts.append("Manual only") }
        if mode != .alert && !isFallback { parts.append(mode.title) }
        return parts.joined(separator: ", ")
    }

    public func matches(_ network: NetworkContext) -> Bool {
        guard autoSwitch else { return false }
        if let ssid = network.ssid, wifiNetworks.contains(ssid) { return true }
        return network.isEthernet && activatesOnEthernet
    }
}

public enum ProfileSwitcher {
    /// First auto-switching profile that matches the network, else the fallback, else `nil` (keep the current profile).
    public static func select(from profiles: [Profile], for network: NetworkContext) -> Profile? {
        let ordered = profiles.sorted { $0.sortOrder < $1.sortOrder }
        return ordered.first { $0.matches(network) } ?? ordered.first { $0.isFallback }
    }
}
