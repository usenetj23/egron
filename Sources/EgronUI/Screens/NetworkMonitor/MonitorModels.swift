import SwiftUI
import EgronCore

/// One row of the monitor table: either a group (app, domain or country) or one server (flow) inside a group.
nonisolated struct MonitorRow: Identifiable, Sendable {
    enum Kind { case group, server }

    let id: String
    let kind: Kind
    let grouping: ConnectionGrouping
    let title: String
    /// Server rows outside the Apps grouping show which application made the connection.
    let subtitle: String?
    let app: AppIdentity?
    let countryCode: String?
    let verdict: RuleBadge.Kind
    let location: String
    let port: Int
    let portText: String
    let sent: UInt64
    let received: UInt64
    let lastSeen: Date
    let isLive: Bool
    let isIncoming: Bool
    let childCount: Int
    var servers: [MonitorRow] = []
    let connection: Connection?

    var ruleRank: Int {
        switch verdict { case .allowed: 0; case .mixed: 1; case .denied: 2 }
    }
    var isGroup: Bool { kind == .group }
}

enum MonitorEmptyReason: Equatable {
    case noConnections
    case outOfRange(TrafficRange)
    case noSearchResults(String)
    /// The monitor is focused on one application and that app has no connections in range.
    case focusedOnApp(AppRef)
    case filtered
}
