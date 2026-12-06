import SwiftUI
import EgronCore

struct TrafficScreen: View {
    @Environment(AppModel.self) private var model
    @State private var range: TrafficRange = .h24
    @State private var appID: String?
    @State private var confirmClear = false
    @State private var viewMode: TrafficViewMode = .chart
    @State private var selectedGraphNode: String?

    enum TrafficViewMode: String, CaseIterable, Identifiable {
        case chart = "Chart", graph = "Graph"
        var id: String { rawValue }
    }

    private var report: TrafficReport { model.trafficReport(range: range, appID: appID) }
    /// The filter menu lists every app with history in this range, even while one app is selected.
    private var appChoices: [AppIdentity] { model.trafficApplications(range: range) }

    private var appName: String? {
        guard let appID else { return nil }
        return appChoices.first { $0.id == appID }?.name ?? report.topApps.first { $0.app.id == appID }?.app.name ?? appID
    }

    private var isEmptyReport: Bool {
        let t = report.totals
        return t.bytesIn == 0 && t.bytesOut == 0 && t.connections == 0 && t.denied == 0
            && report.topApps.isEmpty && report.topDestinations.isEmpty && report.countries.isEmpty
    }

    var body: some View {
        content
            .navigationTitle(Route.traffic.title)
            .navigationSubtitle("\(range.title), \(appName ?? "all apps")")
            .toolbar { toolbar }
            .confirmationDialog("Clear traffic history?", isPresented: $confirmClear, titleVisibility: .visible) {
                Button("Clear History", role: .destructive) { model.clearHistory() }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("This permanently deletes the traffic history, the recorded connections and the rule match counts stored on this Mac. It can’t be undone.")
            }
    }

    // MARK: - Content

    @ViewBuilder private var content: some View {
        let report = report
        if isEmptyReport {
            emptyState
        } else if viewMode == .graph {
            ScrollView {
                VStack(alignment: .leading, spacing: Theme.Spacing.l) {
                    if let score = model.privacyScore { PrivacyScoreCard(score: score) }
                    LanDevicesCard()
                    TrafficGraphCard(nodes: graphNodes, selectedID: $selectedGraphNode)
                }
                .padding(Theme.Spacing.screen)
            }
        } else {
            ScrollView {
                VStack(alignment: .leading, spacing: Theme.Spacing.l) {
                    TrafficStatTiles(totals: report.totals, scope: appName ?? "all apps")
                    if let score = model.privacyScore { PrivacyScoreCard(score: score) }
                    LanDevicesCard()
                    TrafficChartCard(data: TrafficChartData(range: range, samples: report.samples), title: "Data over Time")
                    panels(report)
                    TopTransferCards(apps: model.allApplicationTraffic(range: range, appID: appID),
                                     onOpen: { openMonitor(search: $0.app.name) })
                    VerdictChartCard(samples: report.samples)
                    PortTrafficCard(connections: model.connectionsInRange(range).filter { appID == nil || $0.app.id == appID },
                                    onOpen: { openMonitor(search: $0) })
                    BrowserSitesCard(browsers: model.browserSites(range: range, appID: appID), onOpen: { openMonitor(search: $0) })
                }
                .padding(Theme.Spacing.screen)
            }
        }
    }

    /// The graph works straight from the recorded connections, not the report cache.
    private var graphNodes: [TrafficGraphNode] {
        TrafficGraphNode.make(from: model.connectionsInRange(range).filter { appID == nil || $0.app.id == appID },
                              resolved: model.resolvedHosts)
    }

    private var emptyState: some View {
        ContentUnavailableView {
            Label("No Traffic Recorded", systemImage: "chart.bar.xaxis")
        } description: {
            Text(emptyMessage)
        } actions: {
            if appID != nil { Button("Show All Apps") { appID = nil } }
            if range != .m12 { Button("Show Last 12 Months") { range = .m12 } }
        }
    }

    private var emptyMessage: String {
        var text = appName.map { "No traffic from \($0) in the \(range.title.lowercased())." }
            ?? "There is no traffic history for the \(range.title.lowercased()). Traffic is recorded as apps use the network."
        if case .unavailable = model.status { text += " \(model.statusText)." }
        return text
    }

    /// The countries panel is left out when the user turned locations off.
    private func panels(_ report: TrafficReport) -> some View {
        let apps = TopApplicationsCard(apps: report.topApps, canFilter: appID == nil, onOpen: { openMonitor(search: $0.app.name) },
                                       onFilter: { appID = $0.app.id })
        let destinations = TopDestinationsCard(destinations: report.topDestinations, onOpen: { openMonitor(search: $0.host) })
        let countries = CountriesCard(countries: report.countries, onOpen: { openMonitor(search: $0.country) })
        let showCountries = model.settings.showLocations
        return ViewThatFits(in: .horizontal) {
            Grid(alignment: .top, horizontalSpacing: Theme.Spacing.l, verticalSpacing: Theme.Spacing.l) {
                GridRow {
                    apps.frame(minWidth: 280).gridCellColumns(1)
                    destinations.frame(minWidth: 280)
                    if showCountries { countries.frame(minWidth: 280) }
                }
            }
            Grid(alignment: .top, horizontalSpacing: Theme.Spacing.l, verticalSpacing: Theme.Spacing.l) {
                GridRow { apps.frame(minWidth: 280); destinations.frame(minWidth: 280) }
                if showCountries { GridRow { countries.gridCellColumns(2) } }
            }
            VStack(spacing: Theme.Spacing.l) { apps; destinations; if showCountries { countries } }
        }
    }

    private func openMonitor(search: String) { model.navigate(to: .networkMonitor, search: search) }

    // MARK: - Toolbar

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItem {
            PillSegmented(selection: $viewMode, options: TrafficViewMode.allCases.map { ($0, $0.rawValue) }, accessibilityLabel: "Traffic view")
        }
        ToolbarItem {
            PillSegmented(selection: $range, options: TrafficRange.allCases.map { ($0, $0.label) }, accessibilityLabel: "Time range")
        }
        ToolbarItem {
            Menu {
                Picker("Application", selection: $appID) {
                    Text("All Apps").tag(String?.none)
                    if !appChoices.isEmpty { Divider() }
                    ForEach(appChoices) { app in Text(app.name).tag(Optional(app.id)) }
                    if let appID, !appChoices.contains(where: { $0.id == appID }) { Text(appName ?? appID).tag(Optional(appID)) }
                }
                .pickerStyle(.inline)
            } label: {
                Label(appName ?? "All Apps", systemImage: "square.grid.2x2")
            }
            .help("Show traffic for one application")
            .accessibilityLabel("Application filter")
            .accessibilityValue(appName ?? "All Apps")
        }
        ToolbarItemGroup {
            Menu {
                ForEach(TrafficExportKind.allCases) { kind in
                    Button(kind.menuTitle, systemImage: kind.systemImage) { export(kind) }
                }
            } label: {
                Label("Export", systemImage: "square.and.arrow.up")
            }
            .disabled(isEmptyReport)
            .help("Export the traffic shown")
            .accessibilityLabel("Export traffic")
            Button { confirmClear = true } label: { Label("Clear History…", systemImage: "trash") }
                .disabled(isEmptyReport && model.connections.isEmpty)
                .help("Delete all recorded traffic history")
                .accessibilityLabel("Clear history")
        }
    }

    // MARK: - Data


    private func export(_ kind: TrafficExportKind) {
        guard model.requirePro(.trafficExport) else { return }
        if let error = TrafficExporter.save(kind, report: report) { model.lastError = error }
    }
}

private struct PrivacyScoreCard: View {
    let score: PrivacyScore

    private var color: Color {
        score.score >= 80 ? Theme.allowed : score.score >= 60 ? Theme.allowed.opacity(0.7)
            : score.score >= 40 ? Theme.attention : Theme.denied
    }

    var body: some View {
        SectionCard("Privacy Score", accessory: {
            TagLabel("\(score.grade), \(score.label)", tone: score.score >= 60 ? .success : score.score >= 40 ? .warning : .danger)
        }) {
            VStack(alignment: .leading, spacing: Theme.Spacing.m) {
                HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.m) {
                    Text("\(score.score)").font(.egStat).foregroundStyle(color).accessibilityLabel("Privacy score \(score.score) of 100")
                    Text("of 100").font(.callout).foregroundStyle(.secondary)
                    ProgressView(value: Double(score.score), total: 100).tint(color).frame(maxWidth: 260)
                        .accessibilityHidden(true)
                }
                if score.factors.isEmpty {
                    Label("Nothing reduced your score in the last 24 hours.", systemImage: "checkmark.circle")
                        .font(.callout).foregroundStyle(.secondary)
                } else {
                    VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                        ForEach(Array(score.factors.enumerated()), id: \.offset) { _, factor in
                            HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.s) {
                                Image(systemName: factor.bad ? "minus.circle.fill" : "plus.circle.fill")
                                    .foregroundStyle(factor.bad ? Theme.attention : Theme.allowed)
                                Text(factor.text).font(.callout).fixedSize(horizontal: false, vertical: true)
                                if factor.penalty > 0 {
                                    Text("−\(factor.penalty)").font(.caption).foregroundStyle(.secondary).tabularNumbers()
                                }
                            }
                        }
                    }
                }
                Text("Computed locally from your last 24 hours of connections. Nothing is sent anywhere.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}

private struct TrafficStatTiles: View {
    let totals: TrafficTotals
    let scope: String

    private struct Tile: Identifiable {
        let id: String, label: String, value: String, caption: String, color: Color
    }

    private var tiles: [Tile] {
        let allowed = max(0, totals.connections - totals.denied)
        return [
            Tile(id: "in", label: "Downloaded", value: Formatting.bytes(totals.bytesIn), caption: "Received by \(scope)", color: Theme.incoming),
            Tile(id: "out", label: "Uploaded", value: Formatting.bytes(totals.bytesOut), caption: "Sent by \(scope)", color: Theme.outgoing),
            Tile(id: "conn", label: "Connections", value: Formatting.count(totals.connections), caption: "As recorded at the time", color: .secondary),
            Tile(id: "allowed", label: "Allowed", value: Formatting.count(allowed), caption: "Allowed when they happened", color: Theme.allowed),
            Tile(id: "denied", label: "Denied", value: Formatting.count(totals.denied), caption: "Denied when they happened", color: Theme.denied),
        ]
    }

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .top, spacing: Theme.Spacing.m) { ForEach(tiles) { tile($0).frame(minWidth: 150) } }
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 170), spacing: Theme.Spacing.m, alignment: .top)], spacing: Theme.Spacing.m) {
                ForEach(tiles) { tile($0) }
            }
        }
    }

    private func tile(_ t: Tile) -> some View {
        Card(padding: Theme.Spacing.m) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    RoundedRectangle(cornerRadius: 2).fill(t.color).frame(width: 8, height: 8).accessibilityHidden(true)
                    Text(t.label).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                }
                Text(t.value).font(.egStat).lineLimit(1).minimumScaleFactor(0.7)
                Text(t.caption).font(.caption).foregroundStyle(.secondary).lineLimit(1).tabularNumbers()
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(t.label)
        .accessibilityValue("\(t.value), \(t.caption)")
    }
}

#Preview("Traffic") { TrafficScreen().environment(AppModel.preview).frame(width: 1000, height: 700) }
#Preview("Traffic wide") { TrafficScreen().environment(AppModel.preview).frame(width: 1600, height: 800) }
