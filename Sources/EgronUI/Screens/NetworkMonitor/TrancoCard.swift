import SwiftUI
import EgronCore

/// Where the Tranco list of popular sites ranks the domain of a host. On a click only.
struct TrancoCard: View {
    @Environment(AppModel.self) private var model
    let domain: String

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            if model.trancoBusy.contains(domain) {
                HStack(spacing: Theme.Spacing.s) {
                    ProgressView().controlSize(.small)
                    Text("Asking Tranco…").font(.caption).foregroundStyle(.secondary)
                }
            } else if let rank = model.trancoRanks[domain] {
                if let latest = rank.latest {
                    LabeledContent("Tranco rank", value: latest.formatted())
                    LabeledContent("Best in \(rank.days.count) days", value: (rank.best ?? latest).formatted())
                } else {
                    Text("\(domain) is not among the most popular sites. That does not make it unsafe.").font(.callout)
                }
                Button("Look up again") { model.lookUpAtTranco(domain) }.controlSize(.small)
            } else {
                Button("Look Up \(domain) at Tranco…", systemImage: "chart.bar") { model.lookUpAtTranco(domain) }
            }
            if let problem = model.trancoProblems[domain] { Text(problem).font(.caption).foregroundStyle(Theme.attention) }
        }
        .tabularNumbers()
    }
}
