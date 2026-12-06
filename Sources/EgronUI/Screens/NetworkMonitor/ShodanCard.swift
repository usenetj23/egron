import SwiftUI
import AppKit
import EgronCore

/// What Shodan shows about a public address: exposed ports, owner, software and known flaws. On a click only.
struct ShodanCard: View {
    @Environment(AppModel.self) private var model
    let ip: String

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            if model.shodanBusy.contains(ip) {
                HStack(spacing: Theme.Spacing.s) {
                    ProgressView().controlSize(.small)
                    Text("Asking Shodan…").font(.caption).foregroundStyle(.secondary)
                }
            } else if let report = model.shodanReports[ip] {
                reportBody(report)
            } else {
                Button("Look Up \(ip) at Shodan…", systemImage: "network.badge.shield.half.filled") { model.lookUpAtShodan(ip) }
            }
            if let problem = model.shodanProblems[ip] { Text(problem).font(.caption).foregroundStyle(Theme.attention) }
        }
    }

    @ViewBuilder private func reportBody(_ report: ShodanReport) -> some View {
        if !report.found {
            Text("Shodan has no record of \(ip). That does not mean nothing is open.").font(.callout)
        } else {
            HStack {
                Text("Shodan").font(.callout.weight(.semibold))
                if !report.vulnerabilities.isEmpty { TagLabel("\(report.vulnerabilities.count) known flaws", tone: .danger) }
                Spacer()
                if let page = report.pageURL {
                    Button { NSWorkspace.shared.open(page) } label: { Image(systemName: "safari") }
                        .buttonStyle(.borderless).help("Open at Shodan")
                }
            }
            if !report.ports.isEmpty {
                LabeledContent("Open ports") {
                    Text(report.ports.map { PortServices.display(UInt16(clamping: $0)) }.joined(separator: ", "))
                        .font(.caption).multilineTextAlignment(.trailing).textSelection(.enabled)
                }
            }
            if let owner = report.organization ?? report.isp {
                LabeledContent("Owner", value: owner + (report.asn.map { ", \($0)" } ?? ""))
            }
            if !report.hostnames.isEmpty { LabeledContent("Host names", value: report.hostnames.joined(separator: ", ")) }
            if !report.products.isEmpty { LabeledContent("Software", value: report.products.joined(separator: ", ")) }
            if !report.tags.isEmpty { LabeledContent("Tags", value: report.tags.joined(separator: ", ")) }
            if !report.vulnerabilities.isEmpty {
                LabeledContent("Flaws") {
                    Text(report.vulnerabilities.prefix(8).joined(separator: ", ")).font(.caption.monospaced())
                        .foregroundStyle(Theme.attention).multilineTextAlignment(.trailing).textSelection(.enabled)
                }
            }
            if let updated = report.lastUpdate { LabeledContent("Updated", value: String(updated.prefix(10))) }
        }
        Button("Look up again") { model.lookUpAtShodan(ip) }.controlSize(.small)
    }
}
