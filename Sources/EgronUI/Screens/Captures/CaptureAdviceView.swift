import SwiftUI
import EgronCore

/// What is worth doing about a capture, the payload signals behind it and the model's explanation.
struct CaptureAdviceView: View {
    @Environment(AppModel.self) private var model
    let record: CaptureRecord
    let analysis: CaptureAnalysis
    @State private var note: String?

    var body: some View {
        let id = "pcap:\(record.path)"
        let apps = model.recordedApps()
        List {
            Section("What to do") {
                if analysis.advice.isEmpty {
                    Text("Nothing in this capture calls for action.").foregroundStyle(.secondary)
                }
                ForEach(analysis.advice) { advice in row(advice, apps: apps) }
                if let note { Text(note).foregroundStyle(.secondary) }
            }
            Section("Signals") {
                if analysis.signalLines.isEmpty { Text("None found in this capture.").foregroundStyle(.secondary) }
                ForEach(Array(analysis.signalLines.enumerated()), id: \.offset) { Text($0.element).textSelection(.enabled) }
            }
            Section("AI explanation") {
                if let text = model.aiExplanation(for: id) {
                    Text(text).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                }
                if model.aiBusy(for: id) {
                    ProgressView().controlSize(.small)
                } else if model.aiConfigured {
                    Button(model.aiExplanation(for: id) == nil ? "Explain" : "Explain Again") {
                        model.askAIAboutCapture(file: record.path, analysis: analysis)
                    }
                    .help("Send a summary of this capture to the model set up in Settings. Packet text is left out when the model is not on this Mac")
                } else {
                    LabeledContent("No model set up") { Button("Open Settings") { model.openSettingsWindow() } }
                }
            }
        }
    }

    private func row(_ advice: CaptureAdvice, apps: [String: AppIdentity]) -> some View {
        let app = advice.address.flatMap { address in advice.port.flatMap { apps["\(address)|\($0)"] } }
        return HStack(alignment: .top) {
            Image(systemName: advice.level == .act ? "exclamationmark.octagon.fill" : advice.level == .check ? "exclamationmark.triangle.fill" : "info.circle")
                .foregroundStyle(advice.level == .act ? Color.red : advice.level == .check ? Theme.attention : Color.secondary)
            VStack(alignment: .leading, spacing: 3) {
                Text(advice.title).font(.headline)
                Text(advice.detail).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                if let app { Text("App: \(app.name)").foregroundStyle(.secondary) }
            }
            Spacer()
            if let address = advice.address {
                if advice.suggestsBlock, model.canAddCaptureRule(host: advice.host, address: address) {
                    Button("Block") {
                        if model.addCaptureRule(.deny, host: advice.host, address: address, port: advice.port) {
                            note = "Rule added for \(advice.host ?? address)"
                        }
                    }
                    .help(advice.port.map { "Add a deny rule for \(advice.host ?? address) on port \($0)" }
                          ?? "Add a deny rule for \(advice.host ?? address)")
                }
                Menu("More") {
                    CaptureDestinationMenu(host: advice.host, address: address, port: advice.port, app: app) { note = $0 }
                }
                .fixedSize()
                .help("Other rules for this destination")
            }
        }
        .padding(.vertical, 3)
    }
}
