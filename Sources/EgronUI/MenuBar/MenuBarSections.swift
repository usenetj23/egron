import SwiftUI
import AppKit
import EgronCore

// MARK: - Shared chrome

private struct PanelCard<Content: View>: View {
    let height: CGFloat
    var padding = EdgeInsets(top: MenuBarMetrics.cardInsetTop, leading: 12, bottom: MenuBarMetrics.cardInsetBottom, trailing: 12)
    @ViewBuilder var content: Content

    var body: some View {
        content
            .padding(padding)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .frame(height: height)
            .background(.fill.quaternary, in: RoundedRectangle(cornerRadius: Theme.Radius.panel, style: .continuous))
    }
}

private func agoText(_ date: Date) -> String {
    let s = Formatting.relativeTime(from: date, nowLabel: "just now")
    return s == "just now" ? s : "\(s) ago"
}

// MARK: - Header

/// The status line reserves two lines so the header height never changes.
struct MenuBarHeader: View {
    @Environment(AppModel.self) private var model

    private var isProtecting: Bool { model.status.isFiltering && model.filterEnabled }

    private var detail: String? {
        switch model.status {
        case .unavailable: "Egron can’t filter connections right now. Your rules are saved and apply once the filter is available."
        case .monitoringOnly: "Connections are observed and logged, but none are blocked or asked about."
        case .off: "Connections are not being filtered. Rules are kept and apply again when you turn the filter back on."
        case .active: model.filterEnabled ? nil : "Connections are not being filtered. Rules are kept and apply again when you turn the filter back on."
        }
    }

    var body: some View {
        HStack(spacing: 10) {
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .fill(.background)
                .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(Theme.hairline.opacity(0.6)))
                .frame(width: 32, height: 32)
                .overlay { EgronMarkView(height: 15) }
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                Text("Egron").font(.headline)
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    statusIcon.frame(width: 12)
                    Text(model.menuBarStatusText)
                        .font(.caption).foregroundStyle(.secondary)
                        .lineLimit(2, reservesSpace: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .help(detail ?? model.menuBarStatusText)
                .accessibilityElement(children: .combine)
                .accessibilityHint(detail ?? "")
            }
            Spacer(minLength: 8)
            Toggle("Network filter", isOn: Binding(get: { model.filterEnabled }, set: { model.setFilterEnabled($0, by: .user) }))
                .disabled(model.isSettingsLocked && model.filterEnabled)
                .toggleStyle(.switch).labelsHidden()
                .help(model.filterEnabled ? "Turn the network filter off" : "Turn the network filter on")
        }
        .padding(.horizontal, 4)
        .frame(height: MenuBarMetrics.header)
    }

    @ViewBuilder private var statusIcon: some View {
        if isProtecting {
            LiveDot(isLive: true, size: 7)
        } else {
            Image(systemName: "exclamationmark.triangle.fill").font(.caption2).foregroundStyle(Theme.attention).accessibilityHidden(true)
        }
    }
}

// MARK: - Live traffic

struct MenuBarTrafficCard: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        PanelCard(height: MenuBarMetrics.traffic) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    RateLabel(rate: model.liveInRate, direction: "in", symbol: "arrow.down", color: Theme.incoming)
                    RateLabel(rate: model.liveOutRate, direction: "out", symbol: "arrow.up", color: Theme.outgoing)
                    Spacer(minLength: 0)
                    Text("Last 5 min").font(.caption).foregroundStyle(.secondary).lineLimit(1).fixedSize()
                }
                .frame(height: 20)
                TrafficSparkline(samples: model.trafficSeries(for: .m5), height: MenuBarMetrics.sparkline)
            }
        }
    }
}

private struct RateLabel: View {
    let rate: Double, direction: String, symbol: String, color: Color

    var body: some View {
        let parts = Formatting.rateParts(rate)
        HStack(alignment: .firstTextBaseline, spacing: 3) {
            Image(systemName: symbol).font(.system(size: 10, weight: .bold)).foregroundStyle(color).frame(width: 12)
            Text(parts.value)
                .font(.system(size: 15, weight: .bold)).tabularNumbers()
                .lineLimit(1).minimumScaleFactor(0.7)
                .frame(width: 38, alignment: .trailing)
            Text("\(parts.unit) \(direction)")
                .font(.caption).foregroundStyle(.secondary).tabularNumbers()
                .lineLimit(1).minimumScaleFactor(0.8)
                .frame(width: 44, alignment: .leading)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(parts.value) \(parts.unit), \(direction == "in" ? "incoming" : "outgoing")")
    }
}

// MARK: - Mode

struct MenuBarModeCard: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        PanelCard(height: MenuBarMetrics.mode, padding: EdgeInsets(top: 12, leading: 12, bottom: 12, trailing: 12)) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .top, spacing: 6) {
                    ForEach(OperatingMode.allCases) { mode in
                        ModeButton(mode: mode, isSelected: model.mode == mode) { model.setMode(mode, by: .user) }
                    }
                }
                .disabled(model.isSettingsLocked)
                .help(model.isSettingsLocked ? "Settings are locked. Unlock them in Settings to change the mode." : "")
                .accessibilityElement(children: .contain)
                .accessibilityLabel("Operating mode")
                Text(model.mode.summary)
                    .font(.caption).foregroundStyle(.secondary)
                    .lineLimit(2, reservesSpace: true)
                    .padding(.horizontal, 2)
            }
        }
    }
}

extension OperatingMode {
    var tint: Color {
        switch self { case .alert: Theme.accent; case .silentAllow: Theme.allowed; case .silentDeny: Theme.denied }
    }
}

private struct ModeButton: View {
    let mode: OperatingMode
    let isSelected: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            VStack(spacing: 6) {
                Image(systemName: mode.symbolName)
                    .font(.system(size: 19, weight: .medium))
                    .foregroundStyle(isSelected ? AnyShapeStyle(.white) : AnyShapeStyle(.primary))
                    .frame(width: 44, height: 44)
                    .background(Circle().fill(isSelected ? AnyShapeStyle(mode.tint) : AnyShapeStyle(.fill.tertiary)))
                    .shadow(color: isSelected ? mode.tint.opacity(0.35) : .clear, radius: 5, y: 2)
                Text(mode.title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
            }
            .frame(maxWidth: .infinity)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(mode.title)
        .accessibilityHint(mode.summary)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }
}

// MARK: - Profile

struct MenuBarProfileRow: View {
    @Environment(AppModel.self) private var model

    private var subtitle: String {
        guard let profile = model.activeProfile else { return model.profiles.isEmpty ? "Create one in Profiles" : "Choose a profile" }
        return model.settings.switchProfilesAutomatically ? profile.subtitle : "Automatic switching is off"
    }

    var body: some View {
        Menu {
            Picker("Profile", selection: Binding<UUID?>(get: { model.activeProfileID }, set: { if let id = $0 { model.switchProfile(id) } })) {
                ForEach(model.profiles) { profile in
                    Label(profile.name, systemImage: profile.symbolName).tag(Optional(profile.id))
                }
            }
            .pickerStyle(.inline)
        } label: {
            HStack(spacing: 10) {
                Image(systemName: model.activeProfile?.symbolName ?? "person.crop.circle")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(Theme.accent)
                    .frame(width: 28, height: 28)
                    .background(Circle().fill(Theme.accent.opacity(0.14)))
                VStack(alignment: .leading, spacing: 1) {
                    Text(model.activeProfile.map { "Profile: \($0.name)" } ?? (model.profiles.isEmpty ? "No profiles" : "No profile active"))
                        .font(.callout.weight(.semibold)).lineLimit(1)
                    Text(subtitle).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                }
                Spacer(minLength: 8)
                Image(systemName: "chevron.up.chevron.down").font(.caption2.weight(.semibold)).foregroundStyle(.secondary)
            }
            .padding(.horizontal, 12)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
            .background(.fill.quaternary, in: RoundedRectangle(cornerRadius: Theme.Radius.panel, style: .continuous))
            .contentShape(RoundedRectangle(cornerRadius: Theme.Radius.panel, style: .continuous))
        }
        .menuStyle(.button)
        .menuIndicator(.hidden)
        .buttonStyle(.plain)
        .disabled(model.profiles.isEmpty)
        .frame(height: MenuBarMetrics.profile)
        .help("Switch profile")
        .accessibilityLabel("Profile")
        .accessibilityValue(model.activeProfile?.name ?? "None")
    }
}

// MARK: - Pause

struct MenuBarPauseRow: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        PanelCard(height: MenuBarMetrics.pause, padding: EdgeInsets(top: 0, leading: 12, bottom: 0, trailing: 12)) {
            HStack(spacing: 10) {
                Image(systemName: model.pause == nil ? "pause" : "play.fill")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(model.pause == nil ? Theme.accent : Theme.attention)
                    .frame(width: 28, height: 28)
                    .background(Circle().fill((model.pause == nil ? Theme.accent : Theme.attention).opacity(0.14)))
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 1) {
                    if let pause = model.pause {
                        Text("Protection paused").font(.callout.weight(.semibold)).lineLimit(1)
                        PauseTimeLeft(pause: pause).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    } else {
                        Text("Pause protection").font(.callout.weight(.semibold)).lineLimit(1)
                        Text("Allow everything for a while").font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    }
                }
                Spacer(minLength: 8)
                PauseControl()
                    .menuStyle(.button).buttonStyle(.bordered).buttonBorderShape(.capsule).controlSize(.small)
            }
            .frame(maxHeight: .infinity)
        }
    }
}

// MARK: - Fixed-row list

/// Exactly `MenuBarMetrics.rowCount` slots; missing items leave their slot empty.
private struct FixedRows<Item: Identifiable, Row: View>: View {
    let items: [Item]
    let rowHeight: CGFloat
    let emptyText: String
    @ViewBuilder let row: (Item) -> Row

    var body: some View {
        VStack(spacing: 0) {
            ForEach(0..<MenuBarMetrics.rowCount, id: \.self) { index in
                Group {
                    if index < items.count { row(items[index]) } else { Color.clear }
                }
                .frame(height: rowHeight)
            }
        }
        .overlay {
            if items.isEmpty {
                Text(emptyText).font(.caption).foregroundStyle(.secondary).frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }
}

private struct CardTitle<Accessory: View>: View {
    let title: String
    @ViewBuilder let accessory: Accessory

    var body: some View {
        HStack {
            Text(title).font(.callout.weight(.semibold))
            Spacer(minLength: 0)
            accessory
        }
        .frame(height: MenuBarMetrics.cardTitle)
    }
}

// MARK: - Recently denied

struct MenuBarRecentlyDenied: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let denied = Array(model.recentlyDenied(limit: MenuBarMetrics.rowCount))
        PanelCard(height: MenuBarMetrics.denied) {
            VStack(alignment: .leading, spacing: 0) {
                CardTitle(title: "Recently Denied") {
                    HStack(spacing: 10) {
                        Button("What Was Blocked…") {
                            model.openWindow(id: AppModel.whatWasBlockedWindowID)
                        }
                        .help("Review what was denied in the last hour")
                        Button("Show all") { model.showDeniedInMonitor() }
                            .disabled(denied.isEmpty)
                    }
                    .buttonStyle(.plain).font(.caption.weight(.semibold)).foregroundStyle(Theme.accent)
                }
                FixedRows(items: denied, rowHeight: MenuBarMetrics.deniedRow, emptyText: "Nothing denied recently") { connection in
                    DeniedRow(connection: connection) { model.presentNewRuleEditor(for: connection) }
                }
            }
        }
    }
}

private struct DeniedRow: View {
    let connection: Connection
    let allow: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            AppIconTile(app: connection.app, size: 24)
            VStack(alignment: .leading, spacing: 1) {
                Text(connection.app.name).font(.callout.weight(.semibold)).lineLimit(1)
                Text("\(connection.endpoint.displayHost), \(agoText(connection.lastSeen))")
                    .font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
            Spacer(minLength: 6)
            Button("Allow…", action: allow)
                .buttonStyle(.bordered).buttonBorderShape(.capsule).controlSize(.small)
                .accessibilityLabel("Allow \(connection.app.name) to connect to \(connection.endpoint.displayHost)")
                .accessibilityHint("Opens the rule editor")
        }
        .accessibilityElement(children: .contain)
    }
}

// MARK: - Most active

struct MenuBarMostActive: View {
    @Environment(AppModel.self) private var model

    private struct Item: Identifiable {
        let app: AppIdentity, rate: Double, share: Double
        var id: String { app.id }
    }

    var body: some View {
        let items = model.mostActive(limit: MenuBarMetrics.rowCount).map { Item(app: $0.app, rate: $0.rate, share: $0.share) }
        PanelCard(height: MenuBarMetrics.mostActive) {
            VStack(alignment: .leading, spacing: 0) {
                CardTitle(title: "Most Active Now") { EmptyView() }
                FixedRows(items: items, rowHeight: MenuBarMetrics.activeRow, emptyText: "No activity right now") { item in
                    HStack(spacing: 10) {
                        AppIconTile(app: item.app, size: 20)
                        Text(item.app.name).font(.callout).lineLimit(1)
                        Spacer(minLength: 6)
                        Capsule().fill(.fill.tertiary)
                            .frame(width: 64, height: 5)
                            .overlay(alignment: .leading) {
                                Capsule().fill(Theme.accent).frame(width: 64 * min(1, max(0.04, item.share)), height: 5)
                            }
                            .accessibilityHidden(true)
                        Text(Formatting.rate(item.rate))
                            .font(.caption).foregroundStyle(.secondary).tabularNumbers().lineLimit(1)
                            .frame(width: 72, alignment: .trailing)
                    }
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel("\(item.app.name), \(Formatting.rate(item.rate))")
                }
            }
        }
    }
}

// MARK: - Footer

struct MenuBarFooter: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        HStack(spacing: 6) {
            footerButton(.networkMonitor)
            footerButton(.rules)
            Button {
                model.setLockdown(!model.lockdown, by: .user)
            } label: {
                Image(systemName: model.lockdown ? "lock.fill" : "lock.open")
                    .foregroundStyle(model.lockdown ? Theme.denied : Color.secondary)
            }
            .glassButton()
            .buttonBorderShape(.circle)
            .fixedSize()
            // Engaging lockdown always works; lifting it is a settings change the lock guards.
            .disabled(model.isSettingsLocked && model.lockdown)
            .help(model.lockdown ? "Lift lockdown: only Allow rules pass right now"
                                 : "Lockdown: cut every connection except Allow rules and the local network")
            .accessibilityLabel(model.lockdown ? "Lift lockdown" : "Start lockdown")
            Menu {
                Button("Settings…") {
                    model.openSettingsWindow()
                }
                .keyboardShortcut(",", modifiers: .command)
                ReportProblemMenu(model: model)
                Divider()
                Button("Quit Egron") { model.quit() }
                    .keyboardShortcut("q", modifiers: .command)
            } label: {
                Image(systemName: "gearshape")
            }
            .menuStyle(.button)
            .menuIndicator(.hidden)
            .glassButton()
            .buttonBorderShape(.circle)
            .fixedSize()
            .help("Settings, report a problem and quit")
            .accessibilityLabel("Settings, report a problem and quit")
        }
        .frame(height: MenuBarMetrics.footer)
    }

    private func footerButton(_ route: Route) -> some View {
        Button {
            model.navigate(to: route)
        } label: {
            Label(route.title, systemImage: route.symbolName)
                .lineLimit(1)
                .frame(maxWidth: .infinity)
        }
        .glassButton()
        .buttonBorderShape(.capsule)
    }
}
