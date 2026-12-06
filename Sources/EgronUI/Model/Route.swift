import SwiftUI

/// The app's sections. `AppModel.route` decides what the main window shows.
public enum Route: String, CaseIterable, Hashable, Identifiable, Sendable {
    case networkMonitor, traffic, map, alerts, rules, applications, hostGroups, portGroups, schedules, hosts, profiles, blocklists, services, trackers, detections, localServices

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .networkMonitor: "Network Monitor"
        case .traffic: "Traffic"
        case .map: "Map"
        case .alerts: "Alerts"
        case .rules: "Rules"
        case .applications: "Applications"
        case .hostGroups: "Network Objects"
        case .portGroups: "Port Groups"
        case .schedules: "Schedules"
        case .hosts: "Hosts File"
        case .profiles: "Profiles"
        case .blocklists: "Blocklists"
        case .services: "Services"
        case .detections: "Detections"
        case .localServices: "Local Services"
        case .trackers: "Trackers"
        }
    }

    public var symbolName: String {
        switch self {
        case .networkMonitor: "waveform.path.ecg"
        case .traffic: "chart.bar.xaxis"
        case .map: "globe.americas"
        case .alerts: "bell.badge"
        case .rules: "list.bullet.rectangle"
        case .applications: "square.grid.2x2"
        case .hostGroups: "rectangle.3.group"
        case .portGroups: "rectangle.connected.to.line.below"
        case .schedules: "clock"
        case .hosts: "doc.text"
        case .profiles: "person.crop.circle"
        case .blocklists: "shield.lefthalf.filled"
        case .services: "nosign"
        case .detections: "scope"
        case .localServices: "server.rack"
        case .trackers: "eye.trianglebadge.exclamationmark"
        }
    }

    public var section: String {
        switch self {
        case .networkMonitor, .traffic, .map, .alerts, .trackers, .detections, .localServices: "Monitor"
        case .applications, .hostGroups, .portGroups, .schedules, .hosts: "Objects"
        case .rules, .profiles, .blocklists, .services: "Firewall"
        }
    }

    public var searchPrompt: String? {
        switch self {
        case .networkMonitor: "Apps, hosts, countries, ports…"
        case .rules: "Search rules"
        case .applications: "Search applications"
        case .blocklists: "Search lists"
        case .services: "Search services"
        case .detections: "Search detections"
        case .localServices: "Ports, programs and servers"
        case .trackers: "Apps, companies, hosts"
        default: nil
        }
    }

    public var shortcutKey: KeyEquivalent? {
        switch self {
        case .networkMonitor: "1"; case .traffic: "2"; case .map: "3"; case .rules: "4"
        case .applications: "5"; case .profiles: "6"; case .blocklists: "7"; case .alerts: "9"; case .trackers: "8"; case .services: "0"; case .detections, .localServices, .hostGroups, .portGroups, .schedules, .hosts: nil
        }
    }

    public static let monitorRoutes: [Route] = [.networkMonitor, .traffic, .map, .alerts, .detections, .trackers, .localServices]
    public static let objectRoutes: [Route] = [.applications, .hostGroups, .portGroups, .schedules, .hosts]
    public static let firewallRoutes: [Route] = [.rules, .profiles, .blocklists, .services]
}
