import Foundation
@testable import EgronCore

enum Fx {
    static let slack = AppIdentity(name: "Slack", tileHex: "#5B2A86", bundleID: "com.tinyspeck.slackmacgap",
                                   path: "/Applications/Slack.app/Contents/MacOS/Slack", signing: .developer("Slack Technologies", team: "BQR82RBBHL"))
    static let safari = AppIdentity(name: "Safari", bundleID: "com.apple.Safari", path: "/Applications/Safari.app/Contents/MacOS/Safari", signing: .apple)
    static let node = AppIdentity(name: "node", path: "/opt/homebrew/bin/node", signing: .adHoc)
    static let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    static let group = RuleGroup(name: "My Rules")
    static let profileAll = Profile(name: "Home", enabledGroupIDs: [group.id])

    static func req(_ app: AppIdentity = slack, host: String? = "wss-primary.slack.com", ip: String? = "203.0.113.24",
                    port: UInt16 = 443, transport: TransportProtocol = .tcp, direction: TrafficDirection = .outgoing) -> ConnectionRequest {
        ConnectionRequest(app: app, host: host, ip: ip, port: port, transport: transport, direction: direction)
    }

    static func rule(_ action: RuleAction, app: AppMatcher = .any, server: ServerMatcher = .any, port: PortMatcher = .any,
                     transport: TransportMatcher = .any, direction: DirectionMatcher = .outgoing,
                     enabled: Bool = true, created: Date = t0, lifetime: RuleLifetime = .forever, group: RuleGroup = Fx.group) -> Rule {
        Rule(action: action, condition: RuleCondition(app: app, server: server, port: port, transport: transport, direction: direction),
             isEnabled: enabled, createdAt: created, lifetime: lifetime, groupID: group.id)
    }

    static func engine(_ rules: [Rule], groups: [RuleGroup]? = nil, blocklists: [Blocklist] = [], appGroups: [AppGroup] = [],
                       profile: Profile? = nil, mode: OperatingMode = .alert,
                       countryLookup: (@Sendable (String) -> String?)? = nil) -> RuleEngine {
        RuleEngine(rules: rules, groups: groups ?? [group], blocklists: blocklists, appGroups: appGroups, profile: profile, mode: mode,
                   countryLookup: countryLookup)
    }

    static func blocklist(_ entries: [String], name: String = "Trackers", enabled: Bool = true,
                          scope: BlocklistScope = .allApps) -> Blocklist {
        Blocklist(name: name, source: .imported(path: "/tmp/x.list"), isEnabled: enabled,
                  entries: entries.compactMap(BlocklistEntry.init), scope: scope)
    }
}
