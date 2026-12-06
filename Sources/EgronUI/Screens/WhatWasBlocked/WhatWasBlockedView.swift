import SwiftUI
import EgronCore

extension AppModel {
    /// The scene id of the What Was Blocked window. The app's `Window(id:)` must use it.
    public static let whatWasBlockedWindowID = "what-was-blocked"

    /// Pausing needs an active filter that is switched on.
    var canPauseProtection: Bool { status.isFiltering && filterEnabled }
}

/// Everything denied in the last hour, grouped by app, with a way to allow each connection, or all of them at once.
public struct WhatWasBlockedView: View {
    @Environment(AppModel.self) private var model
    /// The rules made by the last "Allow All", so it can be undone.
    @State private var lastAllowAll: [UUID] = []

    public init() {}

    private struct AppGroup: Identifiable {
        let app: AppIdentity
        let connections: [Connection]
        var id: String { app.id }
    }

    /// Newest connection first; apps ordered by their newest connection.
    private func groups(of blocked: [Connection]) -> [AppGroup] {
        var order: [String] = []
        var byApp: [String: [Connection]] = [:]
        for c in blocked {
            if byApp[c.app.id] == nil { order.append(c.app.id) }
            byApp[c.app.id, default: []].append(c)
        }
        return order.compactMap { id in byApp[id].map { AppGroup(app: $0[0].app, connections: $0) } }
    }

    public var body: some View {
        // Ticks every minute so rows age out of the hour and "ago" stays right.
        TimelineView(.everyMinute) { context in
            let blocked = model.recentlyBlocked()
            VStack(spacing: 0) {
                header(blocked)
                notices
                Divider()
                if blocked.isEmpty {
                    ContentUnavailableView("Nothing was blocked in the last hour", systemImage: "checkmark.shield",
                                           description: Text("Connections Egron denies show up here."))
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    list(groups(of: blocked), now: context.date)
                }
                Divider()
                pauseBar
            }
        }
        .frame(minWidth: 520, idealWidth: 600, minHeight: 440, idealHeight: 580)
    }

    // MARK: - Header

    private func header(_ blocked: [Connection]) -> some View {
        HStack(alignment: .center, spacing: Theme.Spacing.m) {
            VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                Text("What Was Blocked").font(.title2.weight(.semibold))
                Text(blocked.isEmpty ? "The last hour" : "\(blocked.count) \(blocked.count == 1 ? "connection" : "connections") in the last hour")
                    .font(.callout).foregroundStyle(.secondary).tabularNumbers()
            }
            Spacer(minLength: Theme.Spacing.m)
            if !lastAllowAll.isEmpty {
                Button("Undo") {
                    model.removeRules(lastAllowAll)
                    lastAllowAll = []
                }
                .help("Remove the rules made by Allow All")
            }
            Button("Allow All") { lastAllowAll = model.allowAllBlocked(blocked) }
                .glassButton(prominent: true)
                .disabled(blocked.isEmpty)
                .help("Allow every connection listed here")
        }
        .padding(Theme.Spacing.l)
    }

    @ViewBuilder private var notices: some View {
        let waiting = model.pendingAlerts.count
        let alertsOff = model.mode == .alert && !model.settings.showAlerts
        if waiting > 0 || alertsOff {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                if waiting > 0 {
                    Label("\(waiting) \(waiting == 1 ? "connection is" : "connections are") waiting for your decision.", systemImage: "bell")
                }
                if alertsOff {
                    Label("Alerts are turned off, so connections without a rule are allowed.", systemImage: "bell.slash")
                }
            }
            .font(.callout).foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, Theme.Spacing.l)
            .padding(.bottom, Theme.Spacing.m)
            .accessibilityElement(children: .combine)
        }
    }

    // MARK: - List

    private func list(_ groups: [AppGroup], now: Date) -> some View {
        List {
            ForEach(groups) { group in
                Section {
                    ForEach(group.connections) { c in
                        BlockedRow(connection: c, now: now) { model.allowBlocked(c) }
                    }
                } header: {
                    HStack(spacing: Theme.Spacing.s) {
                        AppIconTile(app: group.app, size: 20)
                        Text(group.app.name).font(.egSectionTitle).foregroundStyle(.primary)
                    }
                    .accessibilityElement(children: .combine)
                }
            }
        }
        .listStyle(.inset)
    }

    // MARK: - Pause

    private var pauseBar: some View {
        HStack(spacing: Theme.Spacing.m) {
            VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                if let pause = model.pause {
                    Text("Protection is paused").font(.callout.weight(.semibold))
                    PauseTimeLeft(pause: pause).font(.caption).foregroundStyle(.secondary)
                } else {
                    Text("Pause protection").font(.callout.weight(.semibold))
                    Text("Allow every connection for a while. They are still logged.").font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer(minLength: Theme.Spacing.m)
            PauseControl()
                .menuStyle(.button).buttonStyle(.bordered).buttonBorderShape(.capsule)
        }
        .padding(Theme.Spacing.m)
        .padding(.horizontal, Theme.Spacing.xs)
    }
}

private struct BlockedRow: View {
    let connection: Connection
    let now: Date
    let allow: () -> Void
    @Environment(AppModel.self) private var model

    private var ago: String {
        let s = Formatting.relativeTime(from: connection.lastSeen, to: now, nowLabel: "just now")
        return s == "just now" ? s : "\(s) ago"
    }

    private var portText: String {
        connection.endpoint.port == 0 ? connection.endpoint.transport.title : "Port \(connection.endpoint.port), \(connection.endpoint.transport.title)"
    }

    var body: some View {
        HStack(alignment: .top, spacing: Theme.Spacing.m) {
            VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                Text(connection.endpoint.displayHost)
                    .font(.callout.weight(.medium)).lineLimit(1).truncationMode(.middle)
                Text("\(portText), \(ago)")
                    .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                Text(connection.verdict.reason)
                    .font(.caption).foregroundStyle(.secondary).lineLimit(2).fixedSize(horizontal: false, vertical: true)
                if model.aiConfigured {
                    if model.aiBusy(for: connection.id) {
                        Label("Asking the model…", systemImage: "sparkles").font(.caption).foregroundStyle(.secondary)
                    } else if let text = model.aiExplanation(for: connection.id) {
                        Text(text).font(.caption).foregroundStyle(.primary).fixedSize(horizontal: false, vertical: true)
                    } else {
                        Button("Explain with AI") { model.askAIAbout(connection: connection, id: connection.id) }
                            .buttonStyle(.link).font(.caption)
                    }
                }
            }
            Spacer(minLength: Theme.Spacing.s)
            Button("Allow", action: allow)
                .buttonStyle(.bordered).buttonBorderShape(.capsule).controlSize(.small)
                .accessibilityLabel("Allow \(connection.app.name) to connect to \(connection.endpoint.displayHost)")
        }
        .padding(.vertical, Theme.Spacing.xxs)
        .accessibilityElement(children: .contain)
    }
}

// MARK: - Pause controls, shared with the menu bar panel and Settings

/// The 15 minute, 1 hour and until restart choices, for inside a `Menu`.
struct PauseMenuItems: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Button("15 Minutes") { model.pauseProtection(for: 900, by: .user) }
        Button("1 Hour") { model.pauseProtection(for: 3600, by: .user) }
        Button("Until Restart") { model.pauseProtection(for: nil, by: .user) }
    }
}

/// A Pause menu while filtering, a Resume button while paused. Style it at the call site.
struct PauseControl: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.pause != nil {
            Button("Resume") { model.resumeProtection() }
                .help("Resume protection now")
        } else {
            Menu("Pause") { PauseMenuItems() }
                .fixedSize()
                .disabled(!model.canPauseProtection || model.isSettingsLocked)
                .help(model.canPauseProtection ? "Allow every connection for a while" : "Turn the network filter on to pause it")
        }
    }
}

/// Time left in a pause: minutes until the last minute, then seconds. "Until restart" has nothing to count.
struct PauseTimeLeft: View {
    let pause: FilterPause

    var body: some View {
        if let until = pause.until {
            TimelineView(PauseCountdownSchedule(until: until)) { context in
                Text(Self.text(remaining: until.timeIntervalSince(context.date))).tabularNumbers()
            }
            .id(until)
        } else {
            Text("Until restart")
        }
    }

    static func text(remaining: TimeInterval) -> String {
        guard remaining > 0 else { return "Resuming" }
        guard remaining > 60 else { return "\(Int(remaining.rounded(.up))) s left" }
        let minutes = Int((remaining / 60).rounded(.up))
        guard minutes >= 60 else { return "\(minutes) min left" }
        let hours = minutes / 60, rest = minutes % 60
        return rest == 0 ? "\(hours) h left" : "\(hours) h \(rest) min left"
    }
}

/// Once a minute, then every second for the last minute.
private struct PauseCountdownSchedule: TimelineSchedule {
    let until: Date

    func entries(from start: Date, mode: Mode) -> some Sequence<Date> {
        let until = until
        return sequence(first: start) { previous in
            guard previous < until else { return nil }
            let remaining = until.timeIntervalSince(previous)
            let step: TimeInterval = remaining > 60 ? min(60, remaining - 60) : min(1, remaining)
            return previous.addingTimeInterval(step)
        }
    }
}
