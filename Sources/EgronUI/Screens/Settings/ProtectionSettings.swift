import SwiftUI
import EgronCore

struct ProtectionSettings: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Form {
            Section {
                Picker("When no rule matches", selection: Binding(get: { model.mode }, set: { model.setMode($0, by: .user) })) {
                    ForEach(OperatingMode.allCases) { Text($0.title).tag($0) }
                }
                Toggle("Filter connections", isOn: Binding(get: { model.filterEnabled }, set: { model.setFilterEnabled($0, by: .user) }))
                Toggle(isOn: Binding(get: { model.lockdown }, set: { model.setLockdown($0, by: .user) })) {
                    Text("Lockdown").foregroundStyle(model.lockdown ? Theme.denied : .primary)
                }
                Toggle("Lockdown automatically on critical findings", isOn: model.setting(\.autoLockdownOnCritical))
                pauseRow
                Toggle("Switch profiles automatically", isOn: model.setting(\.switchProfilesAutomatically))
            } header: {
                Text("Filtering")
            }
            if !model.trackerCatalog.isEmpty {
                Section {
                    Toggle("Block known trackers", isOn: Binding(get: { model.isTrackerListBlocking },
                                                                 set: { model.setTrackerListEnabled($0) }))
                } header: {
                    Text("Trackers")
                } footer: {
                    Text("Tracker data from Exodus Privacy (ODbL).").font(.caption)
                }
            }
            Section("Incoming Connections") {
                Toggle("Allow incoming connections from the local network", isOn: model.setting(\.allowIncomingFromLocalNetwork))
            }
            ProtectionHealthSection()
            AttackPatternSection()
            TripwireSection()
            DNSProtectionSection()
        }
        .formStyle(.grouped)
    }

    @ViewBuilder private var pauseRow: some View {
        if let pause = model.pause {
            LabeledContent {
                PauseControl()
            } label: {
                Text("Protection is paused")
                PauseTimeLeft(pause: pause)
            }
        } else {
            LabeledContent("Pause protection") { PauseControl() }
        }
    }
}
