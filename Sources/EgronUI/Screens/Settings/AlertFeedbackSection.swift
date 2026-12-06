import SwiftUI
import EgronCore

/// Alert fatigue figures and the false-positive marks, with a way to take each back.
struct AlertFeedbackSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Section {
            let fatigue = model.alertFatigue
            LabeledContent("Last 24 h") {
                Text(fatigue.total == 0
                     ? "No findings"
                     : "\(fatigue.total) findings, median \(Int(fatigue.medianPerHour.rounded()))/h, p90 \(Int(fatigue.p90PerHour.rounded()))/h")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            if let loudest = fatigue.fatiguedKinds.first {
                Label("\(loudest.title) is the loudest detector right now (\(loudest.count) findings). Recurring false positives are good mark candidates: marking quietens the pair without ignoring the whole kind.",
                      systemImage: "gauge.with.needle")
                    .font(.caption)
                    .foregroundStyle(Theme.attention)
            }
            if model.alertFeedback.marks.isEmpty {
                Text("No false-positive marks yet. Mark a recurring finding from its bell menu in Alerts.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(model.alertFeedback.sortedMarks) { mark in
                    HStack(spacing: Theme.Spacing.s) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("\(SecurityAlertKind(rawValue: mark.kind)?.title ?? mark.kind): \(mark.entity)")
                                .font(.callout)
                            Text("Marked \(mark.count)/\(AlertFeedbackLedger.suppressAfter)\(mark.count >= AlertFeedbackLedger.suppressAfter ? ", suppressed" : ""), last \(Formatting.relativeTime(from: mark.lastMarkedAt))")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Unmark") { model.unmarkSecurityAlert(kind: mark.kind, entity: mark.entity) }
                            .controlSize(.small)
                    }
                }
                Button("Clear all marks", role: .destructive) { model.clearAllAlertMarks() }
            }
        } header: {
            Text("False-Positive Feedback")
        } footer: {
            Text("Marks accumulate per detector + host/app pair instead of silencing everything on one click. After \(AlertFeedbackLedger.suppressAfter) marks the pair stops surfacing in Alerts, notifying, and counting toward auto-lockdown: and it stays listed here so you can take it back. Marks expire after 30 days.")
        }
    }
}
