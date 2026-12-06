import SwiftUI
import AppKit
import UniformTypeIdentifiers
import EgronCore

/// The Connection Log window: every opening as it was decided, with filters on top and the chosen entry's details.
public struct LogsView: View {
    @Environment(AppModel.self) private var model
    @State private var range = Range.hour
    @State private var query = LogQuery()
    @State private var page = 0
    @State private var live = true
    @State private var entries: [LogEntry] = []
    @State private var selection: LogEntry.ID?
    @State private var showInspector = true
    @State private var saved: [SavedLogFilter] = []
    @State private var naming = false
    @State private var filterName = ""
    @State private var confirmClear = false
    @State private var problem: String?

    static let pageSize = 1000

    enum Range: String, CaseIterable {
        case hour = "Last Hour", day = "Last 24 Hours", week = "Last 7 Days", all = "All"
        var seconds: TimeInterval? {
            switch self {
            case .hour: 3600
            case .day: 86_400
            case .week: 7 * 86_400
            case .all: nil
            }
        }
    }

    public init() {}

    private var selected: LogEntry? { entries.first { $0.id == selection } }

    private struct Request: Hashable {
        var range: Range
        var query: LogQuery
        var page: Int
        var revision: Int
    }

    public var body: some View {
        table
            .navigationTitle("Connection Log")
            .navigationSubtitle(subtitle)
            .searchable(text: $query.text, prompt: "Application, host, address or port")
            .toolbar { toolbar }
            .inspector(isPresented: $showInspector) {
                LogEntryInspector(entry: selected, onFilter: { query = query.filtering($0, to: $1) }, onAlso: { query = query.including($0, $1) })
                    .inspectorColumnWidth(min: 280, ideal: 320, max: 460)
            }
            // A page that is not following new entries stays as it is until the filter or the page changes.
            .task(id: Request(range: range, query: query, page: page, revision: live && page == 0 ? model.logRevision : 0)) {
                await reload()
            }
            .task(id: model.logRevision) { saved = await model.savedLogFilters() }
            .onChange(of: range) { page = 0 }
            .onChange(of: query) { page = 0 }
            .alert("Save Filter", isPresented: $naming) {
                TextField("Name", text: $filterName)
                Button("Save") {
                    let name = filterName.trimmingCharacters(in: .whitespaces)
                    if !name.isEmpty { model.saveLogFilter(named: name, query) }
                }
                Button("Cancel", role: .cancel) {}
            }
            .confirmationDialog("Clear the connection history?", isPresented: $confirmClear, titleVisibility: .visible) {
                Button("Clear History", role: .destructive) {
                    model.clearHistory()
                    page = 0
                }
                Button("Cancel", role: .cancel) {}
            } message: { Text("This removes the log, the recorded connections and the traffic history. This can’t be undone.") }
            .alert("Could not read the log", isPresented: Binding(get: { problem != nil }, set: { if !$0 { problem = nil } })) {
                Button("OK") {}
            } message: { Text(problem ?? "") }
    }

    private var subtitle: String {
        let count = "\(Formatting.count(entries.count)) \(entries.count == 1 ? "entry" : "entries")"
        return page == 0 && entries.count < Self.pageSize ? count : "Page \(page + 1), \(count)"
    }

    private func reload() async {
        do {
            entries = try await model.logEntries(query, range: range.seconds, limit: Self.pageSize, offset: page * Self.pageSize)
        } catch {
            if !Task.isCancelled { problem = error.localizedDescription }
        }
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItemGroup {
            Picker("Range", selection: $range) {
                ForEach(Range.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            Picker("Action", selection: $query.action) {
                Text("All").tag(RuleAction?.none)
                Text("Allowed").tag(RuleAction?.some(.allow))
                Text("Blocked").tag(RuleAction?.some(.deny))
            }
            .pickerStyle(.segmented)
            Menu("Filters", systemImage: "line.3.horizontal.decrease.circle") {
                ForEach(saved) { filter in
                    Button(filter.name) { query = filter.query }
                }
                if !saved.isEmpty { Divider() }
                Button("Save Current Filter…") { filterName = ""; naming = true }
                    .disabled(query == LogQuery())
                Button("Show Everything") { query = LogQuery() }
                    .disabled(query == LogQuery())
                if !saved.isEmpty {
                    Menu("Delete Filter") {
                        ForEach(saved) { filter in Button(filter.name) { model.deleteLogFilter(named: filter.name) } }
                    }
                }
            }
                .help("Saved filters: apply, save or remove")
        }
        ToolbarItemGroup {
            Button("Newer", systemImage: "chevron.left") { page -= 1 }.disabled(page == 0)
                .help("Show newer entries")
            Button("Older", systemImage: "chevron.right") { page += 1 }.disabled(entries.count < Self.pageSize)
                .help("Show older entries")
            Toggle("Live", systemImage: "dot.radiowaves.left.and.right", isOn: $live).help("Follow new entries")
            Button("Refresh", systemImage: "arrow.clockwise") { Task { await reload() } }
                .keyboardShortcut("r", modifiers: .command)
                .help("Read the log again")
            Button("Export CSV…", systemImage: "square.and.arrow.up") { export() }.disabled(entries.isEmpty)
                .help("Save the listed entries as a CSV file")
            Button("Clear History…", systemImage: "trash") { confirmClear = true }
                .help("Delete the recorded history")
            Button("Inspector", systemImage: "sidebar.trailing") { showInspector.toggle() }
                .help("Show or hide details of the selected entry")
        }
    }

    private var table: some View {
        Table(entries, selection: $selection) {
            TableColumn("Time") { entry in
                Text(entry.at, format: .dateTime.month().day().hour().minute().second()).monospacedDigit()
                    .cellMenu(for: entry, field: nil, query: $query)
            }
            .width(min: 110, ideal: 130)
            TableColumn("Action") { entry in
                Label(entry.action == .allow ? "Allowed" : "Blocked", systemImage: entry.action.symbolName)
                    .foregroundStyle(entry.action == .allow ? Color.green : Color.red)
                    .cellMenu(for: entry, field: nil, query: $query)
            }
            .width(90)
            TableColumn("Application") { entry in
                Text(entry.appName).lineLimit(1).cellMenu(for: entry, field: .application, query: $query)
            }
            .width(min: 100, ideal: 150)
            TableColumn("Destination") { entry in
                Text(entry.host).lineLimit(1).help(entry.ip).cellMenu(for: entry, field: .host, query: $query)
            }
            .width(min: 160, ideal: 240)
            TableColumn("Port") { entry in
                Text(PortServices.display(entry.port)).lineLimit(1).cellMenu(for: entry, field: .port, query: $query)
            }
            .width(min: 60, ideal: 100)
            TableColumn("Direction") { entry in
                Text(entry.direction.title).cellMenu(for: entry, field: .direction, query: $query)
            }
            .width(70)
            TableColumn("Reason") { entry in
                Text(entry.reason).lineLimit(1).help(entry.reason).cellMenu(for: entry, field: .reason, query: $query)
            }
            .width(min: 120, ideal: 220)
        }
        .safeAreaInset(edge: .top, spacing: 0) {
            if !query.criteria.isEmpty { criteriaBar }
        }
        .overlay {
            if entries.isEmpty { ContentUnavailableView("No Entries", systemImage: "list.bullet.rectangle") }
        }
    }

    /// The filters set from cells, each removable. Different columns all apply, values of one column are alternatives.
    private var criteriaBar: some View {
        HStack(spacing: Theme.Spacing.s) {
            ForEach(query.criteria) { criterion in
                Button { query = query.removing(criterion) } label: {
                    HStack(spacing: 4) {
                        Text("\(criterion.field.title): \(criterion.value)").lineLimit(1)
                        Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary)
                    }
                    .font(.callout)
                    .padding(.horizontal, 8).padding(.vertical, 3)
                    .background(.quaternary, in: Capsule())
                }
                .buttonStyle(.plain)
                .help("Remove this filter")
                .accessibilityLabel("Remove filter \(criterion.field.title) \(criterion.value)")
            }
            Spacer()
        }
        .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.xs)
        .background(.bar)
    }

    private func export() {
        guard model.requirePro(.trafficExport) else {
            // The purchase sheet lives on the main window.
            model.windowOpener?()
            return
        }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "Egron-log.csv"
        panel.allowedContentTypes = [.commaSeparatedText]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try Data(LogEntry.csv(entries).utf8).write(to: url, options: .atomic)
        } catch {
            problem = error.localizedDescription
        }
    }
}

/// Everything recorded about one entry, and what can be done about its destination.
struct LogEntryInspector: View {
    @Environment(AppModel.self) private var model
    let entry: LogEntry?
    var onFilter: (LogField, String) -> Void = { _, _ in }
    var onAlso: (LogField, String) -> Void = { _, _ in }

    /// A value of the entry that offers to filter the log by it, like the cells of the table.
    private func row(_ title: String, _ field: LogField, in entry: LogEntry) -> some View {
        LabeledContent(title) { Text(entry.displayValue(of: field)).textSelection(.enabled) }
            .contextMenu {
                Button("Show Only \(field.title) “\(entry.displayValue(of: field))”") { onFilter(field, entry.value(of: field)) }
                Button("Also Show \(field.title) “\(entry.displayValue(of: field))”") { onAlso(field, entry.value(of: field)) }
                Button("Copy") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(entry.displayValue(of: field), forType: .string)
                }
            }
    }

    var body: some View {
        if let entry {
            Form {
                Section("Entry") {
                    LabeledContent("Time") { Text(entry.at, format: .dateTime.year().month().day().hour().minute().second()) }
                    LabeledContent("Action", value: entry.action == .allow ? "Allowed" : "Blocked")
                    row("Reason", .reason, in: entry)
                }
                Section("Application") {
                    row("Name", .application, in: entry)
                    LabeledContent("Identifier") { Text(entry.appID).textSelection(.enabled).lineLimit(3) }
                }
                Section("Destination") {
                    row("Host", .host, in: entry)
                    row("Address", .address, in: entry)
                    row("Port", .port, in: entry)
                    row("Protocol", .transport, in: entry)
                    row("Direction", .direction, in: entry)
                    if !entry.interface.isEmpty { row("Interface", .interface, in: entry) }
                    if !entry.country.isEmpty { row("Country", .country, in: entry) }
                }
                Section {
                    Button("Block This Destination") { model.blockHost(entry.host) }
                    Button("Show in Network Monitor") { model.navigate(to: .networkMonitor, search: entry.host) }
                    Button("Capture Packets…") { model.draftCapture(ip: entry.ip, port: entry.port) }
                        .disabled(IPAddress(entry.ip) == nil)
                    Button("Copy") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(LogEntry.csv([entry]), forType: .string)
                    }
                }
            }
            .formStyle(.grouped)
        } else {
            ContentUnavailableView("No Entry Selected", systemImage: "sidebar.trailing")
        }
    }
}

/// What a cell of the log offers: filter by its value, add it to the filter, copy it, act on its destination.
private struct LogCellMenu: ViewModifier {
    @Environment(AppModel.self) private var model
    let entry: LogEntry
    let field: LogField?
    @Binding var query: LogQuery
    @State private var virusTotalTarget: String?

    func body(content: Content) -> some View {
        content
        .sheet(item: Binding(get: { virusTotalTarget.map(VirusTotalRequest.init) }, set: { virusTotalTarget = $0?.text })) {
            VirusTotalSheet(initial: $0.text)
        }
        .contextMenu {
            if let field {
                let value = entry.value(of: field)
                let shown = entry.displayValue(of: field)
                Button("Show Only \(field.title) “\(shown)”") { query = query.filtering(field, to: value) }
                    .disabled(query.values(of: field) == [value])
                Button("Also Show \(field.title) “\(shown)”") { query = query.including(field, value) }
                    .disabled(query.values(of: field).isEmpty || query.values(of: field).contains(value))
            } else {
                Button(entry.action == .allow ? "Show Only Allowed" : "Show Only Blocked") { query.action = entry.action }
                    .disabled(query.action == entry.action)
            }
            Divider()
            Button("Copy Cell") { copy(field.map { entry.displayValue(of: $0) } ?? entry.at.formatted(.iso8601)) }
            Button("Copy Row") { copy(LogEntry.csv([entry])) }
            if field == .host || field == .address {
                Divider()
                Button("Block This Destination") { model.blockHost(entry.host) }
                Button("Show in Network Monitor") { model.navigate(to: .networkMonitor, search: entry.host) }
                if model.virusTotalReady {
                    Button("Check at VirusTotal…") { virusTotalTarget = field == .host ? entry.host : entry.ip }
                }
            }
        }
    }

    private func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}

private extension View {
    func cellMenu(for entry: LogEntry, field: LogField?, query: Binding<LogQuery>) -> some View {
        modifier(LogCellMenu(entry: entry, field: field, query: query))
    }
}
