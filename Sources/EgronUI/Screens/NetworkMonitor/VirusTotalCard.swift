import SwiftUI
import EgronCore

/// What VirusTotal said about one address, host name or URL, in the shape of the AI explanation:
/// a few lines, a magnifier for the whole answer, and the model's judgement with its action.
struct VirusTotalCard: View {
    @Environment(AppModel.self) private var model
    let text: String
    let connection: Connection?
    @State private var expanded = false

    private var aiID: String { AppModel.virusTotalAIID(text) }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            if model.virusTotalBusy.contains(text) {
                HStack(spacing: Theme.Spacing.s) {
                    ProgressView().controlSize(.small)
                    Text("Asking VirusTotal…").font(.caption).foregroundStyle(.secondary)
                }
            } else if let report = model.virusTotalReports[text] {
                reportBody(report)
            } else {
                Button("Check \(text)…", systemImage: "shield.lefthalf.filled") { Task { _ = await model.checkAtVirusTotal(text) } }
            }
            if let problem = model.virusTotalProblems[text] {
                Text(problem).font(.caption).foregroundStyle(Theme.attention)
            }
        }
        .sheet(isPresented: $expanded) { VirusTotalSheet(initial: text, connection: connection) }
    }

    @ViewBuilder private func reportBody(_ report: VirusTotalReport) -> some View {
        HStack(spacing: Theme.Spacing.s) {
            if report.found {
                TagLabel(VirusTotalVerdict.title(report.status), tone: VirusTotalVerdict.tone(report.status))
                Text("\(report.malicious) of \(report.malicious + report.suspicious + report.harmless + report.undetected) engines")
                    .font(.callout).tabularNumbers()
            } else {
                Text("No record at VirusTotal").font(.callout)
            }
            Spacer()
            Button { expanded = true } label: { Image(systemName: "magnifyingglass") }
                .buttonStyle(.borderless).help("Show the whole answer")
        }
        Text(text).font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
        if let line = whereLine(report) { Text(line).font(.caption).foregroundStyle(.secondary) }
        if !report.flaggedBy.isEmpty {
            Text(report.flaggedBy.prefix(3).joined(separator: ", ")).font(.caption).foregroundStyle(Theme.attention)
        }
        aiBody(report)
        HStack {
            if model.aiConfigured, model.aiExplanation(for: aiID) == nil, !model.aiBusy(for: aiID) {
                Button("Ask AI", systemImage: "sparkles") { model.askAIAboutVirusTotal(report, connection: connection) }
            }
            Button("Check again") { Task { _ = await model.checkAtVirusTotal(text) } }
        }
        .controlSize(.small)
    }

    @ViewBuilder private func aiBody(_ report: VirusTotalReport) -> some View {
        if model.aiBusy(for: aiID) {
            HStack(spacing: Theme.Spacing.s) {
                ProgressView().controlSize(.small)
                Text("Asking the model…").font(.caption).foregroundStyle(.secondary)
            }
        } else if let answer = model.aiExplanation(for: aiID) {
            Text(answer).font(.callout).fixedSize(horizontal: false, vertical: true)
            if let rec = model.aiRecommendation(for: aiID) { AIRecommendationRow(rec: rec, connection: connection) }
        }
    }

    private func whereLine(_ report: VirusTotalReport) -> String? {
        let parts = [report.owner, report.country, report.registrar].compactMap { $0 }.filter { !$0.isEmpty }
        return parts.isEmpty ? nil : parts.joined(separator: ", ")
    }
}

enum VirusTotalVerdict {
    static func title(_ status: ThreatIntelVerdict.Status) -> String {
        switch status { case .clean: "Clean"; case .suspicious: "Suspicious"; case .malicious: "Malicious"; case .error: "Error" }
    }

    static func tone(_ status: ThreatIntelVerdict.Status) -> TagLabel.Tone {
        switch status { case .clean: .success; case .suspicious: .warning; case .malicious, .error: .danger }
    }
}
