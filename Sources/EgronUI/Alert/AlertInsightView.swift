import SwiftUI
import EgronCore

/// Who is behind the destination, what Egron suggests, and the optional answer of the user's model.
struct AlertInsightView: View {
    @Environment(AppModel.self) private var model
    let alert: PendingAlert

    var body: some View {
        let insight = model.alertInsight(for: alert)
        VStack(alignment: .leading, spacing: 8) {
            destination(insight)
            suggestion(insight.advice)
            explanation
        }
        .font(.callout)
        .padding(.horizontal, 12).padding(.vertical, 8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.fill.quaternary, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
    }

    // Every row is always there with a fixed number of lines, so switching alerts does not resize the panel.
    @ViewBuilder private func destination(_ insight: AlertInsight) -> some View {
        row("Name") {
            if let host = alert.endpoint.host { Text(host).lineLimit(1).truncationMode(.middle) }
            else if let name = insight.reverseName { Text("\(name) (reverse DNS)").lineLimit(1).truncationMode(.middle) }
            else if model.canLookUpName(for: alert) {
                Button("Look Up") { Task { await model.lookUpName(for: alert) } }.buttonStyle(.link)
            } else { Text("None").foregroundStyle(.secondary) }
        }
        row("Owner") {
            if let owner = insight.owner { Text("\(owner.organization) (AS\(String(owner.number)))").lineLimit(1) }
            else { Text("Unknown").foregroundStyle(.secondary) }
        }
        row("Service") {
            if let match = insight.tracker {
                Text("\(match.tracker.name) by \(match.tracker.company), \(match.tracker.category.title)").lineLimit(1)
            } else {
                Text(PortServices.name(for: alert.endpoint.port) ?? "Unknown").foregroundStyle(.secondary).lineLimit(1)
            }
        }
    }

    private func suggestion(_ advice: ConnectionAdvisor.Advice) -> some View {
        row("Suggestion") {
            VStack(alignment: .leading, spacing: 2) {
                if let action = advice.recommendation {
                    Text("\(action.title), \(Int((advice.confidence * 100).rounded()))% confidence")
                        .fontWeight(.semibold)
                        .foregroundStyle(action == .deny ? Theme.denied : Theme.allowed)
                        .lineLimit(1)
                } else {
                    Text("Not enough to go on").foregroundStyle(.secondary).lineLimit(1)
                }
                Text(advice.reasons.isEmpty ? " " : advice.reasons.prefix(2).joined(separator: ", "))
                    .font(.caption).foregroundStyle(.secondary)
                    .lineLimit(2, reservesSpace: true)
            }
        }
    }

    @ViewBuilder private var explanation: some View {
        let id = alert.id.uuidString
        let text = model.aiExplanation(for: id)
        if model.aiConfigured || text != nil {
            row("AI") {
                Group {
                    if let text {
                        VStack(alignment: .leading, spacing: 2) {
                            ScrollView { Text(text).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }
                            if let recommendation = model.aiRecommendation(for: id) {
                                Text("AI suggests: \(recommendation.label)").fontWeight(.semibold)
                            }
                        }
                    } else if model.aiBusy(for: id) {
                        ProgressView().controlSize(.small)
                    } else {
                        Button("Explain") { model.askAIAbout(alert: alert, id: id) }.buttonStyle(.link)
                    }
                }
                .frame(height: 72, alignment: .top)
            }
        }
    }

    private func row<Value: View>(_ label: String, @ViewBuilder value: () -> Value) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(label).foregroundStyle(.secondary).frame(width: 84, alignment: .leading)
            value().frame(maxWidth: .infinity, alignment: .leading)
        }
        .accessibilityElement(children: .contain)
    }
}
