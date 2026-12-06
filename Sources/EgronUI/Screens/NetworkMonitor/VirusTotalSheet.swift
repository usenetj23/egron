import SwiftUI
import AppKit
import EgronCore

/// Asks VirusTotal about an address, a domain or a URL, one request per click.
struct VirusTotalSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var input: String
    @State private var result: Result<VirusTotalReport, VirusTotalFailure>?
    @State private var busy = false

    init(initial: String = "") { _input = State(initialValue: initial) }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            Text("Check at VirusTotal").font(.headline)
            HStack {
                TextField("Address, domain or URL", text: $input, prompt: Text("example.com, 203.0.113.9 or https://example.com/path"))
                    .textFieldStyle(.roundedBorder).font(.egMono).autocorrectionDisabled()
                    .onSubmit { Task { await check() } }
                Button("Check") { Task { await check() } }
                    .disabled(input.trimmingCharacters(in: .whitespaces).isEmpty || busy || !model.virusTotalReady)
            }
            if !model.virusTotalReady {
                Text("Choose VirusTotal and enter its key in Settings, Threat Intelligence.").foregroundStyle(Theme.attention)
            }
            if busy { ProgressView().controlSize(.small) }
            switch result {
            case .success(let report): reportView(report)
            case .failure(let failure): Text(failure.message).foregroundStyle(Theme.attention).fixedSize(horizontal: false, vertical: true)
            case nil: EmptyView()
            }
            Spacer(minLength: 0)
            HStack {
                if case .success(let report) = result, let page = report.target.pageURL {
                    Button("Open at VirusTotal", systemImage: "safari") { NSWorkspace.shared.open(page) }
                }
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.cancelAction)
            }
        }
        .padding(Theme.Spacing.l)
        .frame(width: 520, height: 380)
    }

    @ViewBuilder private func reportView(_ report: VirusTotalReport) -> some View {
        Form {
            Section(report.target.kind) {
                Text(report.target.text).font(.egMono).textSelection(.enabled).lineLimit(3)
                if !report.found {
                    Text("VirusTotal has no record of it. That does not mean it is safe.")
                } else {
                    LabeledContent("Verdict") { TagLabel(label(report.status), tone: tone(report.status)) }
                    LabeledContent("Malicious", value: "\(report.malicious)")
                    LabeledContent("Suspicious", value: "\(report.suspicious)")
                    LabeledContent("Harmless", value: "\(report.harmless)")
                    LabeledContent("Undetected", value: "\(report.undetected)")
                    if let reputation = report.reputation { LabeledContent("Reputation", value: "\(reputation)") }
                    if !report.categories.isEmpty { LabeledContent("Categories", value: report.categories.joined(separator: ", ")) }
                    if let date = report.lastAnalysis { LabeledContent("Last analysis") { Text(date, format: .dateTime.year().month().day().hour().minute()) } }
                }
            }
        }
        .formStyle(.grouped)
        .tabularNumbers()
    }

    private func label(_ status: ThreatIntelVerdict.Status) -> String {
        switch status { case .clean: "Clean"; case .suspicious: "Suspicious"; case .malicious: "Malicious"; case .error: "Error" }
    }

    private func tone(_ status: ThreatIntelVerdict.Status) -> TagLabel.Tone {
        switch status { case .clean: .success; case .suspicious: .warning; case .malicious, .error: .danger }
    }

    private func check() async {
        busy = true
        result = nil
        result = await model.checkAtVirusTotal(input)
        busy = false
    }
}
