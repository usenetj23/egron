import SwiftUI
import EgronCore

/// The details of the node picked in the traffic graph, in the inspector on the right like the monitor's.
struct GraphNodeInspector: View {
    @Environment(AppModel.self) private var model
    let node: TrafficGraphNode
    let close: () -> Void

    private var connection: Connection? { model.connectionForGraphHost(node.id) }
    private var publicIPs: [String] { node.ips.filter(ThreatIntelFetcher.isShareable) }

    var body: some View {
        Form {
            headerSection
            destinationSection
            trafficSection
            applicationsSection
            if !node.isLAN { reputationSection }
            if !node.isLAN, let domain = AppModel.trancoDomain(of: node.id) { Section("Popularity") { TrancoCard(domain: domain) } }
            if !node.isLAN, model.shodanReady, let ip = publicIPs.first { Section("Shodan") { ShodanCard(ip: ip) } }
            if !node.isLAN, model.censysReady, let ip = publicIPs.first { Section("Censys") { CensysCard(ip: ip) } }
            if model.aiConfigured || model.aiExplanation(for: node.id) != nil || model.aiBusy(for: node.id) { aiSection }
            if !node.isLAN { actionsSection }
        }
        .formStyle(.grouped)
    }

    // MARK: - Sections

    private var headerSection: some View {
        Section {
            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(node.label).font(.headline).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                    HStack(spacing: Theme.Spacing.xs) {
                        if node.isLAN { TagLabel("LAN", tone: .info) }
                        TagLabel(node.categoryLabel, tone: tone(of: node.category))
                    }
                }
                Spacer()
                Button(action: close) { Image(systemName: "xmark.circle.fill") }
                    .buttonStyle(.borderless).foregroundStyle(.secondary).help("Close")
            }
        }
    }

    private var destinationSection: some View {
        Section("Destination") {
            ForEach(node.ips.prefix(6), id: \.self) { ip in
                LabeledContent("Address") { Text(ip).font(.egMono).textSelection(.enabled) }
            }
            if node.ips.count > 6 { LabeledContent("More addresses", value: "\(node.ips.count - 6)") }
            if let location = node.location { LabeledContent("Location", value: location) }
            if let owner = node.ips.lazy.compactMap({ model.ownerDatabase.owner(ip: $0) }).first {
                LabeledContent("Network owner", value: "\(owner.organization), AS\(owner.number)")
            }
            if let name = node.ips.lazy.compactMap({ model.resolvedHosts[$0] }).first(where: { !$0.isEmpty }), name != node.label {
                LabeledContent("Reverse name", value: name)
            }
            if let port = connection?.servicePort { LabeledContent("Port", value: PortServices.display(port)) }
        }
    }

    private var trafficSection: some View {
        Section("Traffic") {
            LabeledContent("Allowed", value: Formatting.count(node.allowed))
            LabeledContent("Blocked", value: Formatting.count(node.denied))
            LabeledContent("Data", value: Formatting.bytes(node.bytes))
            LabeledContent("First seen", value: Formatting.relativeTime(from: node.firstSeen))
            LabeledContent("Last seen", value: Formatting.relativeTime(from: node.lastSeen))
        }
        .tabularNumbers()
    }

    /// Each application that reached this node, with what it moved.
    private var applicationsSection: some View {
        let perApp = Dictionary(grouping: model.connections.filter { $0.endpoint.displayHost == node.id }, by: \.app.name)
            .map { (name: $0.key, bytes: $0.value.reduce(UInt64(0)) { $0 + $1.bytesSent + $1.bytesReceived }, count: $0.value.count) }
            .sorted { ($1.bytes, $0.name) < ($0.bytes, $1.name) }
        return Section("Applications") {
            if perApp.isEmpty {
                ForEach(node.apps.prefix(8), id: \.self) { Text($0) }
            } else {
                ForEach(perApp.prefix(8), id: \.name) { app in
                    LabeledContent(app.name, value: Formatting.bytes(app.bytes))
                }
            }
        }
        .tabularNumbers()
    }

    @ViewBuilder private var reputationSection: some View {
        Section("Reputation") {
            ForEach(publicIPs.prefix(3), id: \.self) { ip in
                let answers = model.reputationAnswers(forIP: ip)
                if publicIPs.count > 1 { Text(ip).font(.egMono).foregroundStyle(.secondary) }
                ForEach(answers, id: \.provider) { verdict in
                    LabeledContent(verdict.provider.title) {
                        if verdict.status == .error {
                            Text(verdict.detail).foregroundStyle(Theme.attention).lineLimit(2)
                        } else {
                            TagLabel("\(VirusTotalVerdict.title(verdict.status))", tone: VirusTotalVerdict.tone(verdict.status))
                        }
                    }
                    if verdict.status != .error { Text(verdict.detail).font(.caption).foregroundStyle(.secondary) }
                }
                if answers.isEmpty, let cached = model.threatVerdict(forIP: ip) {
                    LabeledContent(cached.provider.title) {
                        TagLabel(VirusTotalVerdict.title(cached.status), tone: VirusTotalVerdict.tone(cached.status))
                    }
                    Text(cached.detail).font(.caption).foregroundStyle(.secondary)
                }
            }
            if model.settings.threatIntelProvider == .none {
                Text("Choose a provider in Settings, Intelligence.").foregroundStyle(.secondary)
            } else if model.reputationBusy.isDisjoint(with: publicIPs) {
                Button("Ask \(model.settings.threatIntelAccounts.count > 1 ? "All Providers" : "Provider")", systemImage: "shield.lefthalf.filled") {
                    publicIPs.prefix(3).forEach { model.checkReputation(ofIP: $0) }
                }
                .disabled(publicIPs.isEmpty)
            } else {
                ProgressView().controlSize(.small)
            }
            if model.virusTotalReady {
                ForEach(virusTotalTargets, id: \.self) { VirusTotalCard(text: $0, connection: connection) }
            }
        }
    }

    private var virusTotalTargets: [String] {
        ([node.id] + publicIPs.prefix(1)).filter { VirusTotalReport.Target.detect($0) != nil }
            .reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }
    }

    private var aiSection: some View {
        Section("AI Explanation") {
            if model.aiBusy(for: node.id) {
                HStack(spacing: Theme.Spacing.s) {
                    ProgressView().controlSize(.small)
                    Text("Asking the model…").font(.caption).foregroundStyle(.secondary)
                }
            } else if let text = model.aiExplanation(for: node.id), let c = connection {
                VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                    Text(text).font(.callout).fixedSize(horizontal: false, vertical: true)
                    if let rec = model.aiRecommendation(for: node.id) { AIRecommendationRow(rec: rec, connection: c) }
                    Button("Ask again") { model.clearAIExplanation(for: node.id); model.askAIAbout(connection: c, id: node.id) }
                        .controlSize(.small)
                }
            } else if let c = connection {
                Button("Explain this connection", systemImage: "sparkles") { model.askAIAbout(connection: c, id: node.id) }
                    .controlSize(.small)
            }
        }
    }

    private var actionsSection: some View {
        Section {
            if let c = connection {
                ControlGroup {
                    Button("Allow") { model.setDecision(.allow, for: c) }
                    Button("Ask") { model.setDecision(.ask, for: c) }
                    Button("Deny") { model.setDecision(.deny, for: c) }
                }
            } else {
                Button("Block", systemImage: "minus.circle") { model.blockGraphHost(node.id, ips: node.ips) }
            }
            Button("Show in Monitor", systemImage: "magnifyingglass") { model.navigate(to: .networkMonitor, search: node.id) }
        }
    }

    private func tone(of category: String) -> TagLabel.Tone {
        switch category {
        case "tracking": .warning
        case "safe": .success
        case "malicious", "suspicious": .danger
        default: .neutral
        }
    }
}
