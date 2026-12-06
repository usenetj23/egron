import SwiftUI
import AppKit
import EgronCore

/// The whole VirusTotal answer for an address, a domain or a URL, one request per click,
/// with the model's judgement and the actions that follow from it.
struct VirusTotalSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var input: String
    let connection: Connection?

    init(initial: String = "", connection: Connection? = nil) {
        _input = State(initialValue: initial)
        self.connection = connection
    }

    private var target: VirusTotalReport.Target? { VirusTotalReport.Target.detect(input) }
    private var report: VirusTotalReport? { target.flatMap { model.virusTotalReports[$0.text] } }
    private var busy: Bool { target.map { model.virusTotalBusy.contains($0.text) } ?? false }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            Text("Check at VirusTotal").font(.headline)
            HStack {
                TextField("Address, domain or URL", text: $input, prompt: Text("example.com, 203.0.113.9 or https://example.com/path"))
                    .textFieldStyle(.roundedBorder).font(.egMono).autocorrectionDisabled()
                    .onSubmit(check)
                Button("Check", action: check)
                    .disabled(target == nil || busy || !model.virusTotalReady)
            }
            if !model.virusTotalReady {
                Text("Choose VirusTotal and enter its key in Settings, Intelligence.").foregroundStyle(Theme.attention)
            }
            if busy { ProgressView().controlSize(.small) }
            if let target, let problem = model.virusTotalProblems[target.text] {
                Text(problem).foregroundStyle(Theme.attention).fixedSize(horizontal: false, vertical: true)
            }
            if let report {
                ScrollView { reportView(report).padding(.bottom, Theme.Spacing.s) }
            }
            Spacer(minLength: 0)
            HStack {
                if let report, let page = report.target.pageURL {
                    Button("Open at VirusTotal", systemImage: "safari") { NSWorkspace.shared.open(page) }
                }
                if let report, model.aiConfigured, !model.aiBusy(for: AppModel.virusTotalAIID(report.target.text)) {
                    Button(model.aiExplanation(for: AppModel.virusTotalAIID(report.target.text)) == nil ? "Ask AI" : "Ask AI again", systemImage: "sparkles") {
                        model.clearAIExplanation(for: AppModel.virusTotalAIID(report.target.text))
                        model.askAIAboutVirusTotal(report, connection: connection)
                    }
                }
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.cancelAction)
            }
        }
        .padding(Theme.Spacing.l)
        .frame(width: 560, height: 560)
    }

    @ViewBuilder private func reportView(_ report: VirusTotalReport) -> some View {
        let aiID = AppModel.virusTotalAIID(report.target.text)
        Form {
            Section(report.target.kind) {
                Text(report.target.text).font(.egMono).textSelection(.enabled).lineLimit(3)
                if !report.found {
                    Text("VirusTotal has no record of it. That does not mean it is safe.")
                } else {
                    LabeledContent("Verdict") { TagLabel(VirusTotalVerdict.title(report.status), tone: VirusTotalVerdict.tone(report.status)) }
                    LabeledContent("Malicious", value: "\(report.malicious)")
                    LabeledContent("Suspicious", value: "\(report.suspicious)")
                    LabeledContent("Harmless", value: "\(report.harmless)")
                    LabeledContent("Undetected", value: "\(report.undetected)")
                    if let reputation = report.reputation {
                        LabeledContent("Reputation", value: "\(reputation) (\(report.communityMalicious) malicious votes, \(report.communityHarmless) harmless)")
                    }
                    if let owner = report.owner { LabeledContent("Network owner", value: owner + (report.asn.map { ", AS\($0)" } ?? "")) }
                    if let network = report.network { LabeledContent("Network", value: network) }
                    if let country = report.country { LabeledContent("Country", value: country) }
                    if let registrar = report.registrar { LabeledContent("Registrar", value: registrar) }
                    if let created = report.created { LabeledContent("Created") { Text(created, format: .dateTime.year().month().day()) } }
                    if let title = report.title { LabeledContent("Page title", value: title) }
                    if let end = report.finalURL, end != report.target.text { LabeledContent("Ends at", value: end) }
                    if !report.categories.isEmpty { LabeledContent("Categories", value: report.categories.joined(separator: ", ")) }
                    if !report.tags.isEmpty { LabeledContent("Tags", value: report.tags.joined(separator: ", ")) }
                    if let date = report.lastAnalysis { LabeledContent("Last analysis") { Text(date, format: .dateTime.year().month().day().hour().minute()) } }
                }
            }
            if !report.flaggedBy.isEmpty {
                Section("Flagged by") {
                    ForEach(report.flaggedBy, id: \.self) { Text($0).font(.callout) }
                }
            }
            if model.aiBusy(for: aiID) || model.aiExplanation(for: aiID) != nil {
                Section("AI Explanation") {
                    if model.aiBusy(for: aiID) {
                        ProgressView().controlSize(.small)
                    } else if let answer = model.aiExplanation(for: aiID) {
                        Text(answer).font(.callout).fixedSize(horizontal: false, vertical: true)
                        if let rec = model.aiRecommendation(for: aiID) { AIRecommendationRow(rec: rec, connection: connection) }
                    }
                }
            }
        }
        .formStyle(.grouped)
        .tabularNumbers()
        .scrollDisabled(true)
        .frame(minHeight: 420)
    }

    private func check() {
        guard let target else { return }
        Task { _ = await model.checkAtVirusTotal(target.text) }
    }
}
