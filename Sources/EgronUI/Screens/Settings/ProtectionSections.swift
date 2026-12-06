import SwiftUI
import EgronCore

/// What is protecting the Mac right now; each row opens the tab that holds its setting.
struct ProtectionHealthSection: View {
    @Environment(AppModel.self) private var model
    @AppStorage("settings.tab") private var tab: SettingsTab = .general

    var body: some View {
        healthSection
    }

    private var healthSection: some View {
        Section {
            healthRow("Traffic filter", destination: .general) {
                HStack(spacing: Theme.Spacing.s) {
                    LiveDot(isLive: model.status.isLive, color: model.status.isFiltering ? Theme.allowed : Theme.attention)
                    Text(model.status.text)
                }
            }
            ExtensionHealthRow()
            healthRow("DNS protection", destination: .protection) {
                DNSProtectionStatusText()
            }
            healthRow("Start at login", destination: .general) {
                Text(model.loginItemStatus.isOn ? "On" : "Off").foregroundStyle(model.loginItemStatus.isOn ? Theme.allowed : .secondary)
            }
            healthRow("Reputation checks", destination: .intelligence) {
                Text(model.settings.threatIntelProvider == .none ? "Off" : model.settings.threatIntelProvider.title).foregroundStyle(.secondary)
            }
            LabeledContent("Security checkup") {
                HStack(spacing: Theme.Spacing.s) {
                    if let report = model.securityCheckupReport {
                        Text("\(report.score)/100 (\(report.grade))")
                            .foregroundStyle(report.score >= 80 ? Theme.allowed : Theme.attention)
                        Text("(\(report.items.count) checks)").font(.caption).foregroundStyle(.secondary)
                    } else {
                        Text(model.checkupRunning ? "Running…" : "Never run").foregroundStyle(.secondary)
                    }
                    Button(model.checkupRunning ? "Running…" : "Run Checkup") { model.runSecurityCheckup() }
                        .disabled(model.checkupRunning)
                }
            }
        } header: {
            Text("Protection Health")
        }
    }

    /// A Protection Health row that reads as a status but is really a shortcut to the
    /// setting that changes it: tapping the row jumps straight to that setting.
    private func healthRow<Trailing: View>(_ title: String,
                                           destination: SettingsTab,
                                           @ViewBuilder trailing: () -> Trailing) -> some View {
        Button {
            tab = destination
        } label: {
            HStack(spacing: Theme.Spacing.s) {
                Text(title)
                Spacer()
                trailing()
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help("Open the setting that controls \(title)")
        .accessibilityHint("Opens the setting that controls \(title)")
    }
}

struct AttackPatternSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Section {
            LabeledContent("Detectors") {
                Text("Port scan, connection burst, credential guessing, exfiltration burst, volume deviation")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Toggle("Automatically block confirmed patterns", isOn: model.setting(\.attackPatternAutoBlockEnabled))
            if model.settings.attackPatternAutoBlockEnabled {
                Stepper("Block for \(model.settings.attackPatternAutoBlockTTLMinutes) min",
                        value: Binding(get: { model.settings.attackPatternAutoBlockTTLMinutes },
                                       set: { newValue in
                                           let clamped = max(1, min(1440, newValue))
                                           model.updateSettings(by: .user) { $0.attackPatternAutoBlockTTLMinutes = clamped }
                                       }),
                        in: 1...1440, step: 5)
            }
            Toggle("Learn per-app volume baselines", isOn: model.setting(\.volumeBaselineEnabled))
        } header: {
            Text("Attack Patterns")
        }
    }
}

/// The filter extension's heartbeat: answering, holding other rules (they are sent again) or silent.
private struct ExtensionHealthRow: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openURL) private var openURL

    var body: some View {
        TimelineView(.periodic(from: .now, by: 15)) { context in
            LabeledContent("Filter extension") {
                HStack(spacing: Theme.Spacing.s) {
                    switch model.extensionHealth.state(now: context.date) {
                    case .inSync:
                        Text("Answering, rules in sync").foregroundStyle(Theme.allowed)
                    case .drifted:
                        Text("Rules differed, sent again").foregroundStyle(Theme.attention)
                    case .silent:
                        Text("Not answering").foregroundStyle(Theme.attention)
                    case .notConnected:
                        Text("Not connected").foregroundStyle(.secondary)
                    }
                    if model.extensionHealth.lastSeen != nil {
                        Button("Resync Rules") { model.resyncFilter?() }
                    } else if model.resyncFilter != nil {
                        Button("Open System Settings") {
                            if let url = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension") { openURL(url) }
                        }
                    }
                }
            }
        }
    }
}
