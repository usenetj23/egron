import SwiftUI
import AppKit
import EgronCore

// MARK: - Shared chrome

extension OperatingMode {
    var tint: Color {
        switch self { case .alert: Theme.accent; case .silentAllow: Theme.allowed; case .silentDeny: Theme.denied }
    }
}

private struct PanelBackground: ViewModifier {
    let height: CGFloat

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: Theme.Radius.panel, style: .continuous)
        content
            .padding(.horizontal, 10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .frame(height: height)
            .background(.fill.quaternary, in: shape)
            .contentShape(shape)
    }
}

private extension View {
    func panelBackground(height: CGFloat) -> some View { modifier(PanelBackground(height: height)) }
}

private func symbolTile(_ name: String, color: Color) -> some View {
    Image(systemName: name)
        .font(.system(size: 14, weight: .semibold))
        .foregroundStyle(color)
        .frame(width: 28, height: 28)
        .background(color.opacity(0.14), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .accessibilityHidden(true)
}

// MARK: - Header

/// The operating mode, with the filter status under it, and the network filter switch.
struct MenuBarHeader: View {
    @Environment(AppModel.self) private var model

    private var detail: String? {
        switch model.status {
        case .unavailable: "Egron can’t filter connections right now. Your rules are saved and apply once the filter is available."
        case .monitoringOnly: "Connections are observed and logged, but none are blocked or asked about."
        case .off: "Connections are not being filtered. Rules are kept and apply again when you turn the filter back on."
        case .active: model.filterEnabled ? nil : "Connections are not being filtered. Rules are kept and apply again when you turn the filter back on."
        }
    }

    var body: some View {
        HStack(spacing: MenuBarMetrics.spacing) {
            Menu {
                Picker("Operating mode", selection: Binding(get: { model.mode }, set: { model.setMode($0, by: .user) })) {
                    ForEach(OperatingMode.allCases) { Label($0.title, systemImage: $0.symbolName).tag($0) }
                }
                .pickerStyle(.inline)
            } label: {
                HStack(spacing: 10) {
                    symbolTile(model.mode.symbolName, color: model.mode.tint)
                    VStack(alignment: .leading, spacing: 0) {
                        Text(model.mode.title).font(.callout.weight(.semibold)).lineLimit(1)
                        Text(model.menuBarStatusText)
                            .font(.caption).foregroundStyle(.secondary)
                            .lineLimit(2, reservesSpace: true)
                    }
                }
                .panelBackground(height: MenuBarMetrics.header)
            }
            .menuStyle(.button)
            .menuIndicator(.hidden)
            .buttonStyle(.plain)
            .disabled(model.isSettingsLocked)
            .help(model.isSettingsLocked ? "Settings are locked. Unlock them in Settings to change the mode." : detail ?? model.mode.summary)
            .accessibilityLabel("Operating mode")
            .accessibilityValue("\(model.mode.title), \(model.menuBarStatusText)")

            Toggle(isOn: Binding(get: { model.filterEnabled }, set: { model.setFilterEnabled($0, by: .user) })) {
                Image(systemName: "power")
                    .font(.system(size: 18, weight: .semibold))
                    .frame(width: 34, height: MenuBarMetrics.header - 16)
            }
            .toggleStyle(.button)
            .controlSize(.large)
            .disabled(model.isSettingsLocked && model.filterEnabled)
            .help(model.filterEnabled ? "Turn the network filter off" : "Turn the network filter on")
            .accessibilityLabel("Network filter")
        }
        .frame(height: MenuBarMetrics.header)
    }
}

// MARK: - Recently denied

struct MenuBarRecentlyDenied: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let denied = model.recentlyDenied(limit: 5)
        Menu {
            ForEach(denied) { connection in
                Button("Allow \(connection.app.name) to \(connection.endpoint.displayHost)…") {
                    model.presentNewRuleEditor(for: connection)
                }
            }
            if !denied.isEmpty { Divider() }
            Button("What Was Blocked…") { model.openWindow(id: AppModel.whatWasBlockedWindowID) }
            Button("Show All Denied") { model.showDeniedInMonitor() }
                .disabled(denied.isEmpty)
        } label: {
            HStack(spacing: 10) {
                Text("\(model.deniedCount(last: 300))")
                    .font(.callout.weight(.semibold)).tabularNumbers()
                    .frame(minWidth: 28, minHeight: 24)
                    .background(.fill.tertiary, in: Capsule())
                Text("Recently Denied").font(.callout.weight(.semibold))
                Spacer(minLength: 0)
                Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            }
            .panelBackground(height: MenuBarMetrics.denied)
        }
        .menuStyle(.button)
        .menuIndicator(.hidden)
        .buttonStyle(.plain)
        .accessibilityLabel("Recently denied")
        .accessibilityValue("\(model.deniedCount(last: 300)) in the last 5 minutes")
    }
}

// MARK: - Tiles

/// Whether names are looked up over an encrypted connection, and for whom.
enum DNSEncryption: String {
    case on = "On"
    /// Only apps pointed at Egron's resolver.
    case localOnly = "Local only"
    case off = "Off"

    init(enabled: Bool, upstream: String, resolverRunning: Bool, proxyActive: Bool) {
        let upstreams = DNSUpstreamSet.parse(upstream).set?.upstreams ?? []
        let encrypted = !upstreams.isEmpty && upstreams.allSatisfy { if case .plain = $0.kind { false } else { true } }
        guard enabled, encrypted, resolverRunning || proxyActive else { self = .off; return }
        self = proxyActive ? .on : .localOnly
    }
}

extension AppModel {
    var dnsEncryption: DNSEncryption {
        DNSEncryption(enabled: settings.dnsProtectionEnabled, upstream: settings.dnsUpstreamURL,
                      resolverRunning: dnsResolverRunning, proxyActive: dnsProxyState == .active)
    }
}

struct MenuBarTiles: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let day = model.trafficSeries(for: .h24)
        let denied = day.reduce(0) { $0 + $1.denied }
        let sent = day.reduce(UInt64(0)) { $0 &+ $1.bytesOut }
        let received = day.reduce(UInt64(0)) { $0 &+ $1.bytesIn }
        HStack(spacing: MenuBarMetrics.spacing) {
            Button { model.showDeniedInMonitor() } label: {
                VStack(spacing: 4) {
                    Text("Denied, 24 h").font(.caption).foregroundStyle(.secondary)
                    Text(Formatting.count(denied)).font(.title2.weight(.semibold)).tabularNumbers().lineLimit(1)
                }
                .frame(maxWidth: .infinity)
                .panelBackground(height: MenuBarMetrics.tiles)
            }
            VStack(spacing: MenuBarMetrics.spacing) {
                Button { model.navigate(to: .traffic) } label: {
                    HStack(spacing: 8) {
                        symbolTile("chart.bar.fill", color: Theme.accent)
                        Spacer(minLength: 0)
                        VStack(alignment: .trailing, spacing: 0) {
                            Text("\(Formatting.bytes(sent)) up")
                            Text("\(Formatting.bytes(received)) down")
                        }
                        .font(.caption.weight(.semibold)).tabularNumbers().lineLimit(1)
                    }
                    .panelBackground(height: MenuBarMetrics.tile)
                }
                .help("Traffic in the last 24 hours")
                Button { model.openSettingsWindow() } label: {
                    HStack(spacing: 8) {
                        symbolTile("lock.shield", color: model.dnsEncryption == .off ? Color.secondary : Theme.allowed)
                        Spacer(minLength: 0)
                        VStack(alignment: .trailing, spacing: 0) {
                            Text("DNS Encryption").font(.caption).foregroundStyle(.secondary)
                            Text(model.dnsEncryption.rawValue).font(.caption.weight(.semibold))
                        }
                        .lineLimit(1)
                    }
                    .panelBackground(height: MenuBarMetrics.tile)
                }
            }
        }
        .buttonStyle(.plain)
        .frame(height: MenuBarMetrics.tiles)
    }
}

// MARK: - Footer

struct MenuBarFooter: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        HStack(spacing: 6) {
            Text("Egron").font(.callout.weight(.semibold)).foregroundStyle(.secondary)
            Spacer(minLength: 0)
            button(Route.networkMonitor.title, Route.networkMonitor.symbolName) { model.navigate(to: .networkMonitor) }
            button(Route.rules.title, Route.rules.symbolName) { model.navigate(to: .rules) }
            pauseControl
            profileMenu
            lockdownButton
            settingsMenu
        }
        .buttonStyle(.borderless)
        .menuStyle(.button)
        .menuIndicator(.hidden)
        .padding(.horizontal, 4)
        .frame(height: MenuBarMetrics.footer)
    }

    private func icon(_ symbol: String, color: Color = .secondary) -> some View {
        Image(systemName: symbol).font(.system(size: 15)).foregroundStyle(color).frame(width: 28, height: 26)
    }

    private func button(_ title: String, _ symbol: String, action: @escaping () -> Void) -> some View {
        Button(action: action) { icon(symbol) }
            .help(title)
            .accessibilityLabel(title)
    }

    @ViewBuilder private var pauseControl: some View {
        if model.pause != nil {
            Button { model.resumeProtection() } label: { icon("play.fill", color: Theme.attention) }
                .help("Resume protection now")
                .accessibilityLabel("Resume protection")
        } else {
            Menu { PauseMenuItems() } label: { icon("pause") }
                .fixedSize()
                .disabled(!model.canPauseProtection || model.isSettingsLocked)
                .help(model.canPauseProtection ? "Allow every connection for a while" : "Turn the network filter on to pause it")
                .accessibilityLabel("Pause protection")
        }
    }

    private var profileMenu: some View {
        Menu {
            Picker("Profile", selection: Binding<UUID?>(get: { model.activeProfileID }, set: { if let id = $0 { model.switchProfile(id) } })) {
                ForEach(model.profiles) { profile in
                    Label(profile.name, systemImage: profile.symbolName).tag(Optional(profile.id))
                }
            }
            .pickerStyle(.inline)
        } label: {
            icon(model.activeProfile?.symbolName ?? "person.crop.circle")
        }
        .fixedSize()
        .disabled(model.profiles.isEmpty)
        .help(model.activeProfile.map { "Profile: \($0.name)" } ?? "No profile active")
        .accessibilityLabel("Profile")
        .accessibilityValue(model.activeProfile?.name ?? "None")
    }

    private var lockdownButton: some View {
        Button { model.setLockdown(!model.lockdown, by: .user) } label: {
            icon(model.lockdown ? "lock.fill" : "lock.open", color: model.lockdown ? Theme.denied : .secondary)
        }
        // Engaging lockdown always works; lifting it is a settings change the lock guards.
        .disabled(model.isSettingsLocked && model.lockdown)
        .help(model.lockdown ? "Lift lockdown: only Allow rules pass right now"
                             : "Lockdown: cut every connection except Allow rules and the local network")
        .accessibilityLabel(model.lockdown ? "Lift lockdown" : "Start lockdown")
    }

    private var settingsMenu: some View {
        Menu {
            Button("Settings…") { model.openSettingsWindow() }
                .keyboardShortcut(",", modifiers: .command)
            ReportProblemMenu(model: model)
            Divider()
            Button("Quit Egron") { model.quit() }
                .keyboardShortcut("q", modifiers: .command)
        } label: {
            icon("gearshape")
        }
        .fixedSize()
        .help("Settings, report a problem and quit")
        .accessibilityLabel("Settings, report a problem and quit")
    }
}
