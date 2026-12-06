import SwiftUI
import AppKit
import EgronCore

/// What Censys has scanned on a public address. On a click only; a lookup costs credits on the Censys account.
struct CensysCard: View {
    @Environment(AppModel.self) private var model
    let ip: String

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            if model.censysBusy.contains(ip) {
                HStack(spacing: Theme.Spacing.s) {
                    ProgressView().controlSize(.small)
                    Text("Asking Censys…").font(.caption).foregroundStyle(.secondary)
                }
            } else if let report = model.censysReports[ip] {
                reportBody(report)
            } else {
                Button("Look Up \(ip) at Censys…", systemImage: "network") { model.lookUpAtCensys(ip) }
            }
            if let problem = model.censysProblems[ip] { Text(problem).font(.caption).foregroundStyle(Theme.attention) }
        }
    }

    @ViewBuilder private func reportBody(_ report: CensysReport) -> some View {
        if !report.found {
            Text("Censys has no record of \(ip). That does not mean nothing is open.").font(.callout)
        } else {
            HStack {
                Text("Censys").font(.callout.weight(.semibold))
                if !report.threats.isEmpty { TagLabel("\(report.threats.count) threats", tone: .danger) }
                if !report.vulnerabilities.isEmpty { TagLabel("\(report.vulnerabilities.count) known flaws", tone: .danger) }
                Spacer()
                if let page = report.pageURL {
                    Button { NSWorkspace.shared.open(page) } label: { Image(systemName: "safari") }
                        .buttonStyle(.borderless).help("Open at Censys")
                }
            }
            if !report.services.isEmpty {
                LabeledContent("Services") {
                    Text(report.services.map { "\(PortServices.display(UInt16(clamping: $0.port))) \($0.protocolName)" }.joined(separator: ", "))
                        .font(.caption).multilineTextAlignment(.trailing).textSelection(.enabled)
                }
            }
            if let name = report.asName { LabeledContent("Network", value: name + (report.asn.map { ", AS\($0)" } ?? "")) }
            if let country = report.country { LabeledContent("Location", value: [report.city, country].compactMap { $0 }.joined(separator: ", ")) }
            if !report.hostnames.isEmpty { LabeledContent("Host names", value: report.hostnames.joined(separator: ", ")) }
            if !report.labels.isEmpty { LabeledContent("Labels", value: report.labels.joined(separator: ", ")) }
            if !report.threats.isEmpty { LabeledContent("Threats", value: report.threats.joined(separator: ", ")) }
            if !report.vulnerabilities.isEmpty {
                LabeledContent("Flaws") {
                    Text(report.vulnerabilities.prefix(8).joined(separator: ", ")).font(.caption.monospaced())
                        .foregroundStyle(Theme.attention).multilineTextAlignment(.trailing).textSelection(.enabled)
                }
            }
        }
        Button("Look up again") { model.lookUpAtCensys(ip) }.controlSize(.small)
    }
}
