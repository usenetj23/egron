import SwiftUI
import EgronCore

struct GeneralSettings: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Form {
            Section("Filter Status") {
                LabeledContent {
                    Text(model.statusSubtitle).foregroundStyle(.secondary)
                } label: {
                    HStack(spacing: Theme.Spacing.s) {
                        LiveDot(isLive: model.status.isLive, color: model.status.isFiltering ? Theme.allowed : Theme.attention)
                        Text(model.status.text)
                    }
                }
                .accessibilityElement(children: .combine)
            }
            Section("App") {
                Toggle("Open Egron at login", isOn: model.setting(\.launchAtLogin))
                if model.loginItemStatus == .requiresApproval {
                    LabeledContent("Approval needed") {
                        Button("Open Login Items…") { model.openLoginItemSettings() }
                    }
                }
                Toggle("Show Dock icon", isOn: model.setting(\.showDockIcon))
                    .disabled(!model.settings.showMenuBarIcon)
                    .help("With the menu bar icon hidden, the Dock icon always shows. It also shows while an Egron window is open.")
                Toggle("Ask before quitting", isOn: model.setting(\.askBeforeQuitting))
            }
            menuBarSection
            Section {
                Toggle("Require authentication to change settings", isOn: model.setting(\.settingsEditingProtected))
                if model.settings.settingsEditingProtected {
                    LabeledContent("Settings lock") {
                        Button("Lock Now") { model.lockSettings() }
                    }
                }
            } header: {
                Text("Settings Lock")
            }
            if let updater = model.softwareUpdater { updatesSection(updater) }
            aboutSection
        }
        .formStyle(.grouped)
        .onAppear { model.syncLoginItem() }
    }

    private var menuBarSection: some View {
        Section("Menu Bar") {
            Toggle("Show menu bar icon", isOn: model.setting(\.showMenuBarIcon))
            Group {
                Toggle("Network speed", isOn: model.setting(\.menuBarItem.speed))
                Picker("Traffic graph", selection: model.setting(\.menuBarItem.graph)) {
                    ForEach(MenuBarItemStyle.Graph.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                .pickerStyle(.segmented)
                Toggle("Operating mode", isOn: model.setting(\.menuBarItem.mode))
                Toggle("Blocked count", isOn: model.setting(\.menuBarItem.blocked))
            }
            .disabled(!model.settings.showMenuBarIcon)
        }
    }

    private func updatesSection(_ updater: any SoftwareUpdater) -> some View {
        Section {
            Toggle("Check for updates automatically", isOn: Binding(get: { updater.automaticallyChecksForUpdates },
                                                                    set: { updater.automaticallyChecksForUpdates = $0 }))
            LabeledContent {
                Button("Check Now") { updater.checkForUpdates() }.disabled(!updater.canCheckForUpdates)
            } label: {
                Text("Software update")
                Text(updater.lastUpdateCheckDate.map { "Last checked \($0.formatted(.relative(presentation: .named)))" } ?? "Never checked")
            }
        } header: {
            Text("Updates")
        }
    }

    private var aboutSection: some View {
        Section("About") {
            HStack(spacing: Theme.Spacing.l) {
                EgronAppIcon(size: 56)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Egron").font(.title3.weight(.semibold))
                    Text("Egress controller for macOS").foregroundStyle(.secondary)
                    Text(versionText).font(.caption).foregroundStyle(.secondary).tabularNumbers()
                }
                Spacer(minLength: 0)
            }
            .padding(.vertical, Theme.Spacing.xs)
            .accessibilityElement(children: .combine)
        }
    }

    private var versionText: String {
        let info = Bundle.main.infoDictionary
        let version = info?["CFBundleShortVersionString"] as? String
        let build = info?["CFBundleVersion"] as? String
        switch (version, build) {
        case let (v?, b?) where v != b: return "Version \(v) (\(b))"
        case let (v?, _): return "Version \(v)"
        case let (_, b?): return "Build \(b)"
        default: return "Development build"
        }
    }
}
