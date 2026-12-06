import SwiftUI
import AppKit
import EgronCore

struct MonitorTable: View {
    @Environment(AppModel.self) private var model
    @Bindable var vm: MonitorViewModel
    @Binding var showInspector: Bool

    var body: some View {
        Table(of: MonitorRow.self, selection: selection, sortOrder: $vm.sortOrder) {
            TableColumn(vm.firstColumnTitle, value: \.title) { row in
                // Cells made while scrolling or expanding lose the environment, and the flag needs the model.
                MonitorNameCell(row: row).environment(model)
            }
            .width(min: 160, ideal: 340)
            TableColumn("Rule", value: \.ruleRank) { row in
                // Cells made while scrolling or expanding lose the environment.
                MonitorRuleCell(row: row).environment(model)
            }
            .width(min: 44, ideal: 52, max: 60)
            if model.settings.showLocations {
                TableColumn("Location", value: \.location) { row in
                    MonitorLocationCell(row: row).environment(model)
                }
                .width(min: 80, ideal: 140)
            }
            TableColumn("Port", value: \.port) { row in
                if row.isGroup { Text("") } else {
                    Text(row.portText).foregroundStyle(.secondary).tabularNumbers().lineLimit(1)
                        .help(PortServices.display(UInt16(clamping: row.port)))
                }
            }
            .width(min: 56, ideal: 90)
            TableColumn("Sent", value: \.sent) { row in
                Text(Formatting.bytes(row.sent)).fontWeight(row.isGroup ? .semibold : .regular).tabularNumbers()
            }
            .width(min: 56, ideal: 78)
            .alignment(.numeric)
            TableColumn("Received", value: \.received) { row in
                Text(Formatting.bytes(row.received)).fontWeight(row.isGroup ? .semibold : .regular).tabularNumbers()
            }
            .width(min: 64, ideal: 84)
            .alignment(.numeric)
            TableColumn("Last", value: \.lastSeen) { row in
                MonitorLastCell(row: row, now: vm.now)
            }
            .width(min: 56, ideal: 84)
            .alignment(.trailing)
        } rows: {
            ForEach(vm.groups) { group in
                DisclosureTableRow(group, isExpanded: expansion(group.id)) {
                    ForEach(group.servers) { TableRow($0) }
                }
            }
        }
        .contextMenu(forSelectionType: String.self) { ids in
            if let id = ids.first, let row = vm.rowsByID[id] { MonitorRowMenu(vm: vm, row: row) }
        } primaryAction: { ids in
            guard let id = ids.first, let row = vm.rowsByID[id] else { return }
            if row.isGroup { vm.setExpanded(id, !vm.isExpanded(id)) } else { showInspector = true }
        }
        .overlay { if let reason = vm.emptyReason { MonitorEmptyView(reason: reason, vm: vm) } }
        // Rows stay where they are while the pointer is over the list (see `MonitorViewModel.holdsRowOrder`).
        .onHover { vm.pointer($0, over: .list) }
        .accessibilityLabel("Connections")
    }

    private var selection: Binding<String?> {
        Binding(
            get: { model.selectedConnectionID ?? vm.selectedGroupID },
            set: { id in
                if let id, vm.rowsByID[id]?.isGroup == true {
                    vm.selectedGroupID = id
                    model.selectedConnectionID = nil
                } else {
                    vm.selectedGroupID = nil
                    model.selectedConnectionID = id
                }
            })
    }

    private func expansion(_ id: String) -> Binding<Bool> {
        Binding(get: { vm.isExpanded(id) }, set: { vm.setExpanded(id, $0) })
    }
}

// MARK: - Cells

private struct MonitorNameCell: View {
    let row: MonitorRow

    var body: some View {
        if row.isGroup { group } else { server }
    }

    private var group: some View {
        HStack(spacing: Theme.Spacing.s) {
            groupIcon
            Text(row.title).fontWeight(.semibold).lineLimit(1).truncationMode(.middle)
            Text("\(row.childCount)")
                .font(.caption).foregroundStyle(.secondary).tabularNumbers()
                .padding(.horizontal, 6).padding(.vertical, 1)
                .background(.quaternary, in: Capsule())
                .accessibilityLabel("\(row.childCount) \(row.childCount == 1 ? "server" : "servers")")
        }
    }

    @ViewBuilder private var groupIcon: some View {
        switch row.grouping {
        case .apps:
            if let app = row.app { AppIconTile(app: app, size: 20) }
        case .domains:
            Image(systemName: "network").foregroundStyle(.secondary).frame(width: 20, height: 20)
        case .countries:
            if let code = row.countryCode, code != "??" { CountryTag(code) }
            else { Image(systemName: "globe").foregroundStyle(.secondary).frame(width: 20, height: 20) }
        }
    }

    private var server: some View {
        HStack(spacing: Theme.Spacing.s) {
            if row.subtitle != nil, let app = row.app { AppIconTile(app: app, size: 16) }
            Text(row.title).lineLimit(1).truncationMode(.middle)
            if let sub = row.subtitle { Text(sub).foregroundStyle(.secondary).lineLimit(1) }
            if row.isIncoming {
                Image(systemName: "arrow.down.left").font(.caption).foregroundStyle(.secondary)
                    .help("Incoming connection").accessibilityLabel("Incoming")
            }
        }
    }
}

/// The verdict, or for a server no rule decides, the two buttons that make one.
private struct MonitorRuleCell: View {
    @Environment(AppModel.self) private var model
    let row: MonitorRow

    var body: some View {
        if row.isUndecided, let c = row.connection {
            HStack(spacing: 4) {
                button("Allow", "checkmark.circle", .allow, c)
                button("Deny", "xmark.circle", .deny, c)
            }
        } else if row.undecidedCount > 0 {
            HStack(spacing: 4) {
                RuleBadge(row.verdict)
                Image(systemName: "questionmark.circle.fill").foregroundStyle(Theme.accent)
                    .help("\(row.undecidedCount) undecided")
                    .accessibilityLabel("\(row.undecidedCount) undecided")
            }
        } else {
            RuleBadge(row.verdict)
        }
    }

    private func button(_ title: String, _ symbol: String, _ action: RuleAction, _ c: Connection) -> some View {
        Button { model.decideUndecided(action, for: c) } label: {
            Image(systemName: symbol).foregroundStyle(Theme.accent)
        }
        .buttonStyle(.borderless)
        .help("\(title) (undecided)")
        .accessibilityLabel("\(title) \(row.title)")
    }
}

private struct MonitorLastCell: View {
    let row: MonitorRow
    let now: Date

    var body: some View {
        HStack(spacing: 5) {
            if row.isLive && !row.isGroup { LiveDot(size: 6, pulses: false) }
            Text(Formatting.relativeTime(from: row.lastSeen, to: now))
                .foregroundStyle(row.isGroup ? .primary : .secondary).tabularNumbers()
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel(row.isLive ? "Live, last activity \(Formatting.relativeTime(from: row.lastSeen, to: now))" : "Last activity \(Formatting.relativeTime(from: row.lastSeen, to: now))")
    }
}

// MARK: - Context menu

private struct MonitorRowMenu: View {
    @Environment(AppModel.self) private var model
    let vm: MonitorViewModel
    let row: MonitorRow

    /// Adds a filter for a value of this row: "is" and "is not" for each column the row has.
    private func filterMenu(for c: Connection) -> some View {
        Menu("Add Filter", systemImage: "line.3.horizontal.decrease.circle") {
            ForEach([MonitorCondition.Operator.equals, .notEquals]) { op in
                Section(op == .equals ? "Show only" : "Hide") {
                    ForEach(MonitorCondition.Field.allCases) { field in
                        if let item = MonitorCondition.value(of: field, in: c) {
                            Button("\(field.title) \(op.title) \(item.display)") { model.addMonitorCondition(field, op, value: item.value) }
                        }
                    }
                }
            }
            Divider()
            Button("Other…") { model.monitorConditionEditor = MonitorCondition() }
        }
    }

    var body: some View {
        if let c = row.connection {
            Button("Allow", systemImage: "checkmark.circle") { decide(.allow, c) }
                .disabled(!row.isUndecided && !c.isDenied)
            Button("Deny", systemImage: "minus.circle") { decide(.deny, c) }
                .disabled(!row.isUndecided && c.isDenied)
            Divider()
            if let rule = model.decidingRule(for: c) {
                Button("Go to Rule", systemImage: "arrow.right.circle") { model.showRule(rule.id) }
            }
            if c.direction == .incoming {
                Menu("Block Address", systemImage: "hand.raised") {
                    Button("For 24 Hours") { model.blockAddress(c.endpoint.ip, for: 86_400) }
                    Button("Permanently") { model.blockAddress(c.endpoint.ip, for: nil) }
                }
            }
            Button("Create Rule…", systemImage: "plus.rectangle.on.rectangle") { model.presentNewRuleEditor(for: c) }
            Button("Show Related", systemImage: "magnifyingglass") { model.showInMonitor(c) }
            filterMenu(for: c)
            Divider()
            Button("Copy Address", systemImage: "doc.on.doc") { copy(c.endpoint.ip) }
            if let host = c.endpoint.host { Button("Copy Host Name") { copy(host) } }
            Button("Export PCAP (flow metadata)…", systemImage: "doc.text.magnifyingglass") { PCAPExport.run(for: c, in: model) }
            Button("Capture Live Packets (60 s)…", systemImage: "antenna.radiowaves.left.and.right") { PCAPExport.captureLive(for: c, in: model) }
            if model.aiConfigured {
                Divider()
                Button("Explain with AI", systemImage: "sparkles") {
                    model.selectedConnectionID = c.id
                    model.askAIAbout(connection: c, id: c.id)
                }
            }
        } else {
            if let app = row.app {
                Button("Allow All Connections…", systemImage: "checkmark.circle") { vm.appDecision = AppDecisionRequest(app: app, action: .allow) }
                Button("Deny All Connections…", systemImage: "minus.circle") { vm.appDecision = AppDecisionRequest(app: app, action: .deny) }
                Button("New Rule for This App…", systemImage: "plus") { model.presentNewRuleEditor(forApp: app) }
                Divider()
            }
            Button(vm.isExpanded(row.id) ? "Collapse" : "Expand", systemImage: vm.isExpanded(row.id) ? "chevron.up" : "chevron.down") {
                vm.setExpanded(row.id, !vm.isExpanded(row.id))
            }
            if row.countryCode != "??" {
                Button("Show Related", systemImage: "magnifyingglass") { model.searchText = row.title }
            }
            groupFilterMenu
            Button("Copy Name") { copy(row.title) }
        }
    }

    /// Show only or hide the application, domain or country this group stands for.
    @ViewBuilder private var groupFilterMenu: some View {
        let target: (field: MonitorCondition.Field, show: MonitorCondition.Operator, hide: MonitorCondition.Operator, value: String)? = {
            switch row.grouping {
            case .apps: row.app.map { (.application, .equals, .notEquals, $0.name) }
            case .domains: (.host, .endsWith, .notContains, row.title)
            case .countries: row.countryCode.flatMap { $0 == "??" ? nil : (.country, .equals, .notEquals, $0) }
            }
        }()
        if let target {
            Menu("Add Filter", systemImage: "line.3.horizontal.decrease.circle") {
                Button("Show only \(row.title)") { model.addMonitorCondition(target.field, target.show, value: target.value) }
                Button("Hide \(row.title)") { model.addMonitorCondition(target.field, target.hide, value: target.value) }
            }
        }
    }

    private func decide(_ action: RuleAction, _ c: Connection) {
        if row.isUndecided { model.decideUndecided(action, for: c) } else { model.setDecision(action, for: c) }
    }

    private func copy(_ string: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(string, forType: .string)
    }
}

// MARK: - Empty states

private struct MonitorEmptyView: View {
    @Environment(AppModel.self) private var model
    let reason: MonitorEmptyReason
    let vm: MonitorViewModel

    var body: some View {
        switch reason {
        case .noConnections:
            ContentUnavailableView {
                Label("No Connections Yet", systemImage: "waveform.path.ecg")
            } description: {
                Text("Connections appear here as apps use the network.")
                if case .active = model.status {} else { Text(model.status.text) }
            }
        case .outOfRange(let range):
            ContentUnavailableView {
                Label("No Connections in This Range", systemImage: "clock.arrow.circlepath")
            } description: {
                Text("Nothing used the network in the \(range.title.lowercased()).")
            } actions: {
                if let wider = TrafficRange.monitorRanges.first(where: { $0.duration > range.duration }) {
                    Button("Show \(wider.title)") { model.monitorRange = wider }
                }
            }
        case .noSearchResults(let term):
            ContentUnavailableView.search(text: term)
        case .focusedOnSeparator(let name):
            ContentUnavailableView {
                Label("No Connections for \(name)", systemImage: "binoculars")
            } description: {
                Text("No rule in this separator has decided a connection in this range.")
            } actions: {
                Button("Show All Connections") { model.monitorFocusSeparator = nil }
            }
        case .focusedOnApp(let ref):
            ContentUnavailableView {
                Label("No Connections for \(AppDisplayName.resolve(ref))", systemImage: "binoculars")
            } description: {
                Text("\(AppDisplayName.resolve(ref)) has not used the network in this range.")
            } actions: {
                Button("Show All Apps") { model.monitorFocusApp = nil }
            }
        case .filtered:
            ContentUnavailableView {
                Label("No Matching Connections", systemImage: "line.3.horizontal.decrease.circle")
            } description: {
                Text("No connections match the current filters.")
            } actions: {
                Button("Reset Filters") { model.monitorFilter = MonitorFilter() }
            }
        }
    }
}

/// The location with the flags of its countries in front of it.
private struct MonitorLocationCell: View {
    @Environment(AppModel.self) private var model
    let row: MonitorRow

    var body: some View {
        HStack(spacing: 5) {
            ForEach(row.countryCodes.filter { CountryFlagImage.exists($0, in: model) }, id: \.self) { CountryFlagImage(code: $0, width: 16) }
            Text(row.location).foregroundStyle(.secondary).lineLimit(1)
        }
    }
}
