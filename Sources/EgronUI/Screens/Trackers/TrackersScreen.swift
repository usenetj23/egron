import SwiftUI
import EgronCore

enum TrackerGrouping: String, CaseIterable, Identifiable {
    case apps, companies
    var id: String { rawValue }
    var title: String { self == .apps ? "Apps" : "Companies" }
}

/// Which apps contacted known trackers, grouped by app or by company, with a switch per app that blocks its trackers.
struct TrackersScreen: View {
    @Environment(AppModel.self) private var model
    @AppStorage("egron.trackers.range") private var range: TrackerReportRange = .d7
    @AppStorage("egron.trackers.grouping") private var grouping: TrackerGrouping = .apps
    @AppStorage("egron.trackers.showInspector") private var showInspector = true
    @State private var selectedApp: String?
    @State private var selectedCompany: String?
    @State private var appSort = [KeyPathComparator(\AppTrackers.connections, order: .reverse)]
    @State private var companySort = [KeyPathComparator(\CompanyTrackers.connections, order: .reverse)]
    @State private var appColumns = TableColumnCustomization<AppTrackers>()
    @State private var companyColumns = TableColumnCustomization<CompanyTrackers>()
    /// Columns this screen hid for lack of room, so it brings back only those and never one the user hid.
    @State private var squeezedColumns: Set<String> = []

    var body: some View {
        let report = model.trackerReport(range: range)
        let apps = grouping == .apps ? filteredApps(report).sorted(using: appSort) : []
        let companies = grouping == .companies ? filteredCompanies(report).sorted(using: companySort) : []

        Group {
            if model.trackerCatalog.isEmpty {
                EmptyState("Tracker Data Unavailable", systemImage: "exclamationmark.triangle",
                           message: "Egron could not read its built-in list of known trackers.")
            } else if report.isEmpty {
                ContentUnavailableView {
                    Label("No Trackers Seen", systemImage: Route.trackers.symbolName)
                } description: {
                    Text("No app contacted a known tracker in the \(range.title.lowercased()).")
                } actions: {
                    if range != .all { Button("Show All History") { range = .all } }
                }
            } else {
                VStack(spacing: Theme.Spacing.m) {
                    TrackerListStatus()
                    Group {
                        switch grouping {
                        case .apps: appTable(apps)
                        case .companies: companyTable(companies)
                        }
                    }
                    .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
                    .onWidthChange(adaptColumns)
                    .overlay {
                        if (grouping == .apps ? apps.isEmpty : companies.isEmpty) { ContentUnavailableView.search(text: model.searchText) }
                    }
                }
                .padding(Theme.Spacing.screen)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .navigationTitle(Route.trackers.title)
        .navigationSubtitle(subtitle(report))
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                PillSegmented(selection: $grouping, options: TrackerGrouping.allCases.map { ($0, $0.title) }, accessibilityLabel: "Group by")
                    .help("Group trackers by app or by company")
            }
            ToolbarItem(placement: .primaryAction) {
                Picker("Time Range", selection: $range) {
                    ForEach(TrackerReportRange.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.menu)
                .help("How far back to look")
            }
            ToolbarItem(placement: .primaryAction) {
                Button { showInspector.toggle() } label: { Label("Inspector", systemImage: "sidebar.trailing") }
                    .help(showInspector ? "Hide Inspector" : "Show Inspector")
                    .accessibilityLabel(showInspector ? "Hide Inspector" : "Show Inspector")
            }
        }
        .inspector(isPresented: $showInspector) {
            Group {
                switch grouping {
                case .apps: TrackersAppInspector(entry: report.apps.first { $0.id == selectedApp })
                case .companies: TrackersCompanyInspector(entry: report.companies.first { $0.id == selectedCompany })
                }
            }
            .inspectorColumnWidth(min: 280, ideal: 320, max: 420)
        }
    }

    private func subtitle(_ report: TrackerReport) -> String {
        guard !report.isEmpty else { return range.title }
        let trackers = Set(report.apps.flatMap { $0.contacts.map(\.tracker.id) }).count
        return "\(report.apps.count) \(report.apps.count == 1 ? "app" : "apps"), \(trackers) \(trackers == 1 ? "tracker" : "trackers") from \(report.companies.count) \(report.companies.count == 1 ? "company" : "companies"), \(range.title.lowercased())"
    }

    // MARK: - Search

    private var needle: String { model.searchText.trimmingCharacters(in: .whitespaces) }

    private func filteredApps(_ report: TrackerReport) -> [AppTrackers] {
        guard !needle.isEmpty else { return report.apps }
        return report.apps.filter { a in
            a.app.name.localizedCaseInsensitiveContains(needle)
                || a.contacts.contains { $0.host.localizedCaseInsensitiveContains(needle) || $0.tracker.company.localizedCaseInsensitiveContains(needle)
                    || $0.tracker.name.localizedCaseInsensitiveContains(needle) }
        }
    }

    private func filteredCompanies(_ report: TrackerReport) -> [CompanyTrackers] {
        guard !needle.isEmpty else { return report.companies }
        return report.companies.filter { c in
            c.company.localizedCaseInsensitiveContains(needle)
                || c.contacts.contains { $0.app.name.localizedCaseInsensitiveContains(needle) || $0.contact.host.localizedCaseInsensitiveContains(needle)
                    || $0.contact.tracker.name.localizedCaseInsensitiveContains(needle) }
        }
    }

    // MARK: - Tables

    /// Narrow windows drop the long text columns first, so the numbers and the switch are never clipped. A column
    /// shows while the table is wide enough for every column's minimum width plus its cell padding.
    private func adaptColumns(to width: CGFloat) {
        typealias W = ColumnWidth
        let app = [W.block, W.application, W.count, W.connections, W.count, W.lastSeen]
        fit("companies", in: &appColumns, key: "app.companies", room: width >= W.fit(app + [W.list]))
        fit("lastSeen", in: &appColumns, key: "app.lastSeen", room: width >= W.fit(app))
        let company = [W.company, W.apps, W.connections, W.count, W.lastSeen]
        fit("trackers", in: &companyColumns, key: "company.trackers", room: width >= W.fit(company + [W.list]))
        fit("lastSeen", in: &companyColumns, key: "company.lastSeen", room: width >= W.fit(company))
    }

    private func fit<Row>(_ id: String, in columns: inout TableColumnCustomization<Row>, key: String, room: Bool) {
        if room {
            if squeezedColumns.remove(key) != nil { columns[visibility: id] = .automatic }
        } else if columns[visibility: id] != .hidden {
            columns[visibility: id] = .hidden
            squeezedColumns.insert(key)
        }
    }

    /// Minimum column widths, shared by the columns and the thresholds above.
    private enum ColumnWidth {
        static let block: CGFloat = 48, application: CGFloat = 130, company: CGFloat = 120, list: CGFloat = 100
        static let count: CGFloat = 56, apps: CGFloat = 44, connections: CGFloat = 76, lastSeen: CGFloat = 70
        /// Cell padding and separator per column (NSTableView's intercell spacing).
        static let gap: CGFloat = 17
        static func fit(_ columns: [CGFloat]) -> CGFloat { columns.reduce(0, +) + gap * CGFloat(columns.count) }
    }

    private func appTable(_ rows: [AppTrackers]) -> some View {
        Table(rows, selection: $selectedApp, sortOrder: $appSort, columnCustomization: $appColumns) {
            TableColumn("Block") { row in
                TrackerBlockSwitch(app: row.app, labelsHidden: true).environment(model)
            }
            .width(ColumnWidth.block)
            .customizationID("block")

            TableColumn("Application", value: \AppTrackers.app.name) { row in
                HStack(spacing: Theme.Spacing.s) {
                    AppIconTile(app: row.app, size: 22)
                    Text(row.app.name).lineLimit(1)
                }
            }
            .width(min: ColumnWidth.application, ideal: 200)
            .customizationID("application")

            TableColumn("Trackers", value: \AppTrackers.trackerCount) { row in
                Text(Formatting.count(row.trackerCount)).tabularNumbers()
            }
            .width(min: ColumnWidth.count, ideal: 64)
            .alignment(.numeric)
            .customizationID("trackers")

            TableColumn("Companies") { row in
                Text(row.companies.joined(separator: ", ")).lineLimit(1).foregroundStyle(.secondary)
                    .help(row.companies.joined(separator: ", "))
            }
            .width(min: ColumnWidth.list, ideal: 200)
            .customizationID("companies")

            TableColumn("Connections", value: \AppTrackers.connections) { row in
                Text(Formatting.count(row.connections)).tabularNumbers()
            }
            .width(min: ColumnWidth.connections, ideal: 86)
            .alignment(.numeric)
            .customizationID("connections")

            TableColumn("Blocked", value: \AppTrackers.blocked) { row in
                Text(Formatting.count(row.blocked)).tabularNumbers().foregroundStyle(row.blocked > 0 ? Theme.denied : .secondary)
            }
            .width(min: ColumnWidth.count, ideal: 64)
            .alignment(.numeric)
            .customizationID("blocked")

            TableColumn("Last Seen", value: \AppTrackers.lastSeen) { row in
                Text(Formatting.relativeTime(from: row.lastSeen)).tabularNumbers().foregroundStyle(.secondary).lineLimit(1)
            }
            .width(min: ColumnWidth.lastSeen, ideal: 90)
            .customizationID("lastSeen")
        }
    }

    private func companyTable(_ rows: [CompanyTrackers]) -> some View {
        Table(rows, selection: $selectedCompany, sortOrder: $companySort, columnCustomization: $companyColumns) {
            TableColumn("Company", value: \CompanyTrackers.company) { row in
                Text(row.company).fontWeight(.medium).lineLimit(1)
            }
            .width(min: ColumnWidth.company, ideal: 170)
            .customizationID("company")

            TableColumn("Trackers") { row in
                Text(row.trackers.joined(separator: ", ")).lineLimit(1).foregroundStyle(.secondary)
                    .help(row.trackers.joined(separator: ", "))
            }
            .width(min: ColumnWidth.list, ideal: 220)
            .customizationID("trackers")

            TableColumn("Apps", value: \CompanyTrackers.appCount) { row in
                Text(Formatting.count(row.appCount)).tabularNumbers()
            }
            .width(min: ColumnWidth.apps, ideal: 56)
            .alignment(.numeric)
            .customizationID("apps")

            TableColumn("Connections", value: \CompanyTrackers.connections) { row in
                Text(Formatting.count(row.connections)).tabularNumbers()
            }
            .width(min: ColumnWidth.connections, ideal: 86)
            .alignment(.numeric)
            .customizationID("connections")

            TableColumn("Blocked", value: \CompanyTrackers.blocked) { row in
                Text(Formatting.count(row.blocked)).tabularNumbers().foregroundStyle(row.blocked > 0 ? Theme.denied : .secondary)
            }
            .width(min: ColumnWidth.count, ideal: 70)
            .alignment(.numeric)
            .customizationID("blocked")

            TableColumn("Last Seen", value: \CompanyTrackers.lastSeen) { row in
                Text(Formatting.relativeTime(from: row.lastSeen)).tabularNumbers().foregroundStyle(.secondary).lineLimit(1)
            }
            .width(min: ColumnWidth.lastSeen, ideal: 96)
            .customizationID("lastSeen")
        }
    }
}

/// Says plainly when the Known Trackers list is not blocking, with the switch to turn it on.
private struct TrackerListStatus: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if !model.isTrackerListBlocking {
            Card(padding: Theme.Spacing.m) { HStack(spacing: Theme.Spacing.m) {
                Image(systemName: "shield.slash").font(.title3).foregroundStyle(Theme.attention).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Known Trackers is off").fontWeight(.semibold)
                    Text("Trackers are allowed unless a rule or another blocklist blocks them.").font(.callout).foregroundStyle(.secondary)
                }
                Spacer(minLength: Theme.Spacing.s)
                Button("Turn On") { model.setTrackerListEnabled(true) }
            } }
            .accessibilityElement(children: .combine)
        }
    }
}

/// Blocks or unblocks every tracker an app contacted, except those apps need, with rules in "Blocked Trackers".
struct TrackerBlockSwitch: View {
    @Environment(AppModel.self) private var model
    let app: AppIdentity
    var labelsHidden = false

    var body: some View {
        let state = model.trackerBlocking(for: app)
        Toggle("Block this app’s trackers", isOn: Binding(get: { state.isOn }, set: { model.setTrackersBlocked($0, for: app) }))
            .toggleStyle(.switch)
            .controlSize(labelsHidden ? .small : .regular)
            .modifier(HiddenLabel(hidden: labelsHidden))
            .disabled(state.blockable == 0)
            .help(help(state))
    }

    private func help(_ state: TrackerBlocking) -> String {
        if state.blockable == 0 { return "\(app.name) contacted only trackers that apps need." }
        if state.isOn { return "\(app.name) can’t reach its trackers. Turn off to remove the rules." }
        if state.blocked > 0 { return "\(state.blocked) of \(state.blockable) tracker domains are blocked. Turn on to block the rest." }
        return "Adds a rule that denies each tracker \(app.name) contacted."
    }
}

private struct HiddenLabel: ViewModifier {
    let hidden: Bool
    func body(content: Content) -> some View {
        if hidden { content.labelsHidden() } else { content }
    }
}

#Preview("Trackers") { TrackersScreen().environment(AppModel.preview).frame(width: 1000, height: 700) }
