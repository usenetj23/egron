import SwiftUI
import EgronCore

/// The Tripwire section of Settings: ransomware canary files, the loopback honeyport and
/// ARP-spoof / Wi-Fi twin detection. Findings from all three appear in Alerts.
struct TripwireSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Section {
            Toggle("Place canary files", isOn: setting(\.tripwireCanariesEnabled))
            if model.settings.tripwireCanariesEnabled {
                Picker("Folders", selection: setting(\.tripwireCanaryLocation)) {
                    ForEach(AppSettings.CanaryLocation.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                LabeledContent("Files") {
                    Text(canaryFilesText)
                        .font(.caption).foregroundStyle(.secondary)
                        .multilineTextAlignment(.trailing)
                        .textSelection(.enabled)
                }
                Button("Reset Canaries") { model.resetCanaries() }
            }
            Toggle("Listen on a decoy port", isOn: setting(\.honeyPortEnabled))
            if model.settings.honeyPortEnabled {
                LabeledContent("Listening") {
                    if let port = model.honeyPortListening {
                        Text("UDP 127.0.0.1:\(String(port))").font(.caption.monospaced())
                    } else {
                        Text("Not running").foregroundStyle(Theme.attention)
                    }
                }
            }
            Toggle("Detect ARP spoofing and Wi-Fi twins", isOn: setting(\.spoofDetectionEnabled))
        } header: {
            Text("Tripwire")
        }
    }

    private var canaryFilesText: String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let paths = model.canaryPaths.map { $0.hasPrefix(home) ? "~" + $0.dropFirst(home.count) : $0 }
        return paths.isEmpty ? "None yet" : paths.joined(separator: "\n")
    }

    private func setting<V>(_ keyPath: WritableKeyPath<AppSettings, V>) -> Binding<V> {
        Binding(get: { model.settings[keyPath: keyPath] },
                set: { value in model.updateSettings(by: .user) { $0[keyPath: keyPath] = value } })
    }
}
