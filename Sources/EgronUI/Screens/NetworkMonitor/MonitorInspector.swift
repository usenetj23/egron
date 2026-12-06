import SwiftUI
import AppKit
import EgronCore

struct MonitorInspector: View {
    @Environment(AppModel.self) private var model
    let vm: MonitorViewModel

    var body: some View {
        // A server that is on screen comes from the rows (so the inspector follows their updates); one that is
        // filtered out or out of range is read from the model.
        if let id = model.selectedConnectionID, let c = vm.rowsByID[id]?.connection ?? model.connection(id: id) {
            ConnectionInspector(vm: vm, connection: c)
        } else if let id = vm.selectedGroupID, let g = vm.rowsByID[id], g.isGroup {
            GroupInspector(vm: vm, group: g)
        } else {
            ContentUnavailableView("No Selection", systemImage: "sidebar.trailing",
                                   description: Text("Select a server to see its rule, traffic and process."))
        }
    }
}

// MARK: - Server

private struct ConnectionInspector: View {
    @Environment(AppModel.self) private var model
    let vm: MonitorViewModel
    let connection: Connection
    var body: some View {
        let c = connection
        let matched = model.matchedRule(for: c)
        Form {
            Section {
                header(c)
                actions(c)
            }
            Section("Matched rule") {
                VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                    Text(matched.title).font(.callout.weight(.semibold)).fixedSize(horizontal: false, vertical: true)
                    Text(matched.meta).font(.caption).foregroundStyle(.secondary).tabularNumbers()
                    // A connection that was only observed records no rule: show the one that would decide it.
                    if matched.ruleID == nil, matched.blocklistID == nil, let rule = model.decidingRule(for: c) {
                        Text("Not enforced: \(model.ruleSentence(rule))").font(.caption).fixedSize(horizontal: false, vertical: true)
                        Button("Go to Rule") { model.showRule(rule.id) }.buttonStyle(.link).font(.caption)
                    }
                    if matched.ruleID != nil || matched.blocklistID != nil {
                        Button(matched.ruleID != nil ? "Show Rule" : "Show Blocklist") { showMatch(matched) }
                            .buttonStyle(.link).font(.caption)
                    }
                }
            }
            Section("Connection") {
                LabeledContent("Remote", value: remote(c)).textSelection(.enabled)
                LabeledContent("Port", value: PortServices.display(c.servicePort, transport: c.endpoint.transport.title))
                LabeledContent("Protocol", value: c.endpoint.transport.title)
                LabeledContent("Direction", value: c.direction.title)
                LabeledContent("Interface", value: c.interface.displayName)
                LabeledContent("State", value: c.stateDescription(now: vm.now))
                LabeledContent("Opened", value: "\(Formatting.count(c.connectionCount)) \(c.connectionCount == 1 ? "time" : "times")")
            }
            .tabularNumbers()
            if model.settings.lookUpPorts { portIntelSection(c.servicePort) }
            if model.virusTotalReady {
                Section("VirusTotal") {
                    ForEach(virusTotalTargets(c), id: \.self) { VirusTotalCard(text: $0, connection: c) }
                }
            }
            if let host = c.endpoint.host, let domain = AppModel.trancoDomain(of: host) {
                Section("Popularity") { TrancoCard(domain: domain) }
            }
            if model.shodanReady, ThreatIntelFetcher.isShareable(c.endpoint.ip) {
                Section("Shodan") { ShodanCard(ip: c.endpoint.ip) }
            }
            if model.censysReady, ThreatIntelFetcher.isShareable(c.endpoint.ip) {
                Section("Censys") { CensysCard(ip: c.endpoint.ip) }
            }
            TrafficSection(received: c.bytesReceived, sent: c.bytesSent)
            if model.aiConfigured || model.aiExplanation(for: c.id) != nil || model.aiBusy(for: c.id) {
                aiCard(c)
            }
            ProcessSection(app: c.app, pid: c.pid)
        }
        .formStyle(.grouped)
    }

    /// The host name when there is one, and the address.
    private func virusTotalTargets(_ c: Connection) -> [String] {
        [c.endpoint.host, c.endpoint.ip].compactMap { $0 }.filter { VirusTotalReport.Target.detect($0) != nil }
            .reduce(into: []) { if !$0.contains($1) { $0.append($1) } }
    }

    private func header(_ c: Connection) -> some View {
        HStack(alignment: .top, spacing: Theme.Spacing.m) {
            AppIconTile(app: c.app, size: 40)
            VStack(alignment: .leading, spacing: 2) {
                Text(c.app.name).font(.caption).foregroundStyle(.secondary)
                Text(c.endpoint.displayHost).font(.headline).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                if c.endpoint.host != nil { Text(c.endpoint.ip).font(.caption).foregroundStyle(.secondary).tabularNumbers().textSelection(.enabled) }
            }
        }
    }

    @ViewBuilder private func actions(_ c: Connection) -> some View {
        if model.undecidedIDs(among: [c]).contains(c.id) {
            // Nothing is selected: no rule has decided yet.
            HStack(spacing: Theme.Spacing.s) {
                Button("Allow", systemImage: "checkmark.circle") { model.decideUndecided(.allow, for: c) }
                Button("Deny", systemImage: "xmark.circle") { model.decideUndecided(.deny, for: c) }
                Button("Ask", systemImage: "questionmark.circle") { model.decideUndecided(.ask, for: c) }
            }
        } else {
            Picker("Action", selection: Binding(
                get: { Self.decision(of: c) },
                set: { model.setDecision($0, for: c) })) {
                ForEach([RuleAction.allow, .deny, .ask]) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)
        }
        SecondaryActions {
            Button("New Rule…", systemImage: "plus") { model.presentNewRuleEditor(for: c) }
            Button("Show Related", systemImage: "magnifyingglass") { model.showInMonitor(c) }
        }
    }

    /// What the segmented control shows for a recorded connection: its own verdict, never `pass`.
    static func decision(of c: Connection) -> RuleAction {
        switch c.verdict.action { case .deny: .deny; case .ask: .ask; default: .allow }
    }

    /// What the SANS Internet Storm Center says about the port, asked for with a click.
    @ViewBuilder private func portIntelSection(_ port: UInt16) -> some View {
        Section("Port at SANS ISC") {
            if let intel = model.portIntel[port] {
                if let name = intel.serviceName { LabeledContent("Service", value: name) }
                LabeledContent("Probes on \(intel.date)", value: Formatting.count(intel.records))
                LabeledContent("From sources", value: Formatting.count(intel.sources))
                LabeledContent("Addresses probed", value: Formatting.count(intel.targets))
            } else if model.portIntelBusy.contains(port) {
                ProgressView().controlSize(.small)
            } else {
                Button(model.portIntelFailed.contains(port) ? "Try Again" : "Look Up Port \(port)", systemImage: "magnifyingglass") {
                    model.lookUpPort(port)
                }
            }
        }
        .tabularNumbers()
    }

    private func remote(_ c: Connection) -> String {
        guard model.settings.showLocations, let geo = c.endpoint.geo else { return c.endpoint.ip }
        return "\(c.endpoint.ip) (\(geo.isLocal ? "Local network" : geo.placeName))"
    }

    /// Explanation from the optional local model, keyed by this flow's id.
    @ViewBuilder private func aiCard(_ c: Connection) -> some View {
        Section("AI Explanation") {
            if model.aiBusy(for: c.id) {
                HStack(spacing: Theme.Spacing.s) {
                    ProgressView().controlSize(.small)
                    Text("Asking the model…").font(.caption).foregroundStyle(.secondary)
                }
            } else if let text = model.aiExplanation(for: c.id) {
                VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                    Text(text).font(.callout).fixedSize(horizontal: false, vertical: true)
                    if let rec = model.aiRecommendation(for: c.id) {
                        aiRecommendation(rec, for: c)
                    }
                    Button("Ask again") { model.clearAIExplanation(for: c.id); model.askAIAbout(connection: c, id: c.id) }
                        .controlSize(.small)
                }
            } else if model.aiConfigured {
                Button("Explain this connection", systemImage: "sparkles") { model.askAIAbout(connection: c, id: c.id) }
                    .controlSize(.small)
            }
        }
    }

    @ViewBuilder private func aiRecommendation(_ rec: AIRecommendation, for c: Connection) -> some View {
        AIRecommendationRow(rec: rec, connection: c)
    }

    private func showMatch(_ m: MatchedRuleInfo) {
        if let id = m.ruleID { model.selectedRuleID = id; model.navigate(to: .rules) }
        else if let id = m.blocklistID { model.selectedBlocklistID = id; model.navigate(to: .blocklists) }
    }
}

// MARK: - Group

private struct GroupInspector: View {
    @Environment(AppModel.self) private var model
    let vm: MonitorViewModel
    let group: MonitorRow

    var body: some View {
        Form {
            Section {
                HStack(alignment: .top, spacing: Theme.Spacing.m) {
                    icon
                    VStack(alignment: .leading, spacing: 2) {
                        Text(kind).font(.caption).foregroundStyle(.secondary)
                        Text(group.title).font(.headline).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                        Text("\(group.childCount) \(group.childCount == 1 ? "server" : "servers")" + (model.settings.showLocations ? ", \(group.location)" : ""))
                            .font(.caption).foregroundStyle(.secondary).tabularNumbers()
                    }
                }
                if let app = group.app {
                    ControlGroup {
                        Button("Allow All…") { vm.appDecision = AppDecisionRequest(app: app, action: .allow) }
                        Button("Deny All…") { vm.appDecision = AppDecisionRequest(app: app, action: .deny) }
                    }
                    .help("Allow or deny every connection of \(app.name) with one rule")
                    SecondaryActions {
                        Button("New Rule…", systemImage: "plus") { model.presentNewRuleEditor(forApp: app) }
                        Button("Show Related", systemImage: "magnifyingglass") { model.searchText = group.title }
                    }
                } else if group.countryCode != "??" {
                    SecondaryActions {
                        Button("Show Related", systemImage: "magnifyingglass") { model.searchText = group.title }
                    }
                }
            }
            Section("Summary") {
                LabeledContent("Rule") { RuleBadge(group.verdict, showsLabel: true) }
                LabeledContent("Servers", value: "\(group.childCount)")
                LabeledContent("Last activity", value: group.isLive ? "now" : Formatting.relativeTime(from: group.lastSeen))
            }
            .tabularNumbers()
            TrafficSection(received: group.received, sent: group.sent)
            if let app = group.app { ProcessSection(app: app, pid: nil) }
        }
        .formStyle(.grouped)
    }

    private var kind: String {
        switch group.grouping { case .apps: "Application"; case .domains: "Domain"; case .countries: "Country" }
    }

    @ViewBuilder private var icon: some View {
        switch group.grouping {
        case .apps:
            if let app = group.app { AppIconTile(app: app, size: 40) }
        case .domains:
            Image(systemName: "network").font(.title2).foregroundStyle(.secondary).frame(width: 40, height: 40)
        case .countries:
            if let code = group.countryCode, CountryFlagImage.exists(code, in: model) {
                CountryFlagImage(code: code, width: 40).frame(width: 40, height: 40)
            } else {
                Image(systemName: "globe").font(.title2).foregroundStyle(.secondary).frame(width: 40, height: 40)
            }
        }
    }
}

// MARK: - Shared cards

private struct TrafficSection: View {
    let received: UInt64, sent: UInt64

    var body: some View {
        let peak = Double(max(received, sent, 1))
        Section("Traffic") {
            bar("Received", bytes: received, peak: peak, tint: Theme.incoming)
            bar("Sent", bytes: sent, peak: peak, tint: Theme.outgoing)
        }
    }

    private func bar(_ title: String, bytes: UInt64, peak: Double, tint: Color) -> some View {
        VStack(spacing: Theme.Spacing.xs) {
            HStack {
                Text(title).foregroundStyle(.secondary)
                Spacer()
                Text(Formatting.bytes(bytes)).fontWeight(.semibold).tabularNumbers()
            }
            .font(.callout)
            ProgressView(value: Double(bytes), total: peak).tint(tint).accessibilityHidden(true)
        }
        .accessibilityElement(children: .combine)
    }
}

private struct ProcessSection: View {
    let app: AppIdentity
    let pid: Int32?

    var body: some View {
        Section("Process") {
            Text(app.path).font(.egMonoSmall).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
            HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.s) {
                Image(systemName: app.signing.isVerified ? "checkmark.shield.fill" : "exclamationmark.shield")
                    .foregroundStyle(app.signing.isVerified ? Theme.allowed : Theme.attention)
                    .accessibilityHidden(true)
                Text(app.signing.summary).font(.callout).fixedSize(horizontal: false, vertical: true)
            }
            if let helper = app.helperName { LabeledContent("Helper", value: helper) }
            if let pid { LabeledContent("Process ID", value: "\(pid)").tabularNumbers() }
            if !app.path.isEmpty {
                Button("Reveal in Finder", systemImage: "magnifyingglass.circle") {
                    NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: app.path)])
                }
                .buttonStyle(.borderless)
            }
        }
    }
}

/// A thing to check, so a sheet can be presented for it.
struct VirusTotalRequest: Identifiable {
    let text: String
    var id: String { text }
}

/// The model's suggested action, shown as a tinted chip with the matching one-click action,
/// the point of asking the model is being able to act.
struct AIRecommendationRow: View {
    @Environment(AppModel.self) private var model
    let rec: AIRecommendation
    let connection: Connection?

    var body: some View {
        let tint: Color = switch rec {
        case .block: Theme.denied
        case .allow: Theme.allowed
        case .monitor: Theme.accent
        case .log, .none: Color.secondary
        }
        HStack(spacing: Theme.Spacing.s) {
            Text("Suggested: \(rec.label)")
                .font(.caption.weight(.semibold))
                .padding(.horizontal, 8).padding(.vertical, 3)
                .background(tint.opacity(0.15), in: Capsule())
                .foregroundStyle(tint)
            if connection != nil, rec == .monitor { showRelatedButton }
        }
        .padding(.vertical, 2)
        if let c = connection, [.block, .allow, .monitor].contains(rec) {
            HStack(spacing: Theme.Spacing.s) {
                decision("Allow", .allow, suggested: rec == .allow, tint: Theme.allowed, for: c)
                decision("Ask Each Time", .ask, suggested: rec == .monitor, tint: Theme.accent, for: c)
                decision("Block", .deny, suggested: rec == .block, tint: Theme.denied, for: c)
            }
            .controlSize(.small)
        }
    }

    @ViewBuilder private var showRelatedButton: some View {
        if let c = connection { Button("Show related") { model.showInMonitor(c) }.controlSize(.small) }
    }

    @ViewBuilder private func decision(_ title: String, _ action: RuleAction, suggested: Bool, tint: Color, for c: Connection) -> some View {
        if suggested {
            Button(title) { model.setDecision(action, for: c) }.buttonStyle(.borderedProminent).tint(tint)
        } else {
            Button(title) { model.setDecision(action, for: c) }
        }
    }
}
