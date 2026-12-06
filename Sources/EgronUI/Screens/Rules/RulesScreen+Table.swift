import SwiftUI
import EgronCore

/// Drag payload for rules: a plain string so it stays inside the app (never a file or URL).
enum RuleDrag {
    private static let prefix = "egron.rule:"
    static func payload(_ id: UUID) -> String { prefix + id.uuidString }
    static func ids(from payloads: [String]) -> [UUID] {
        payloads.compactMap { $0.hasPrefix(prefix) ? UUID(uuidString: String($0.dropFirst(prefix.count))) : nil }
    }
}

extension RulesScreen {
    @ViewBuilder
    func rulesTable(rows: [RuleRow], allCount: Int) -> some View {
        Table(of: RuleRow.self, selection: $selection, sortOrder: $sortOrder, columnCustomization: $columns) {
            TableColumn("On", value: \.enabledSort) { row in
                if row.isSection { EmptyView() } else {
                    Toggle("Enabled", isOn: Binding(get: { row.rule.isEnabled }, set: { on in
                        if row.isBlocklist { model.toggleBlocklist(row.id) } else { model.setRuleEnabled(row.id, on) }
                    }))
                        .labelsHidden().toggleStyle(.switch).controlSize(.mini)
                        .help(row.isBlocklist ? "Turn this subscribed blocklist on or off"
                                              : row.rule.isEnabled ? "Turn this rule off" : "Turn this rule on")
                }
            }
            .width(36)
            .customizationID("enabled")

            TableColumn("Action", value: \.actionSort) { row in
                if row.isSection { EmptyView() } else {
                    RuleActionIcon(action: row.rule.action).opacity(row.isInert ? 0.45 : 1)
                }
            }
            .width(46)
            .customizationID("action")

            TableColumn("Application", value: \.appName) { row in
                if let section = row.section {
                    SectionHeaderCell(section: section,
                                      onToggle: { toggleSection(section) },
                                      onMonitor: { monitorSection(section) })
                } else {
                    HStack(spacing: Theme.Spacing.s) {
                        appIcon(for: row.rule)
                        Text(row.appName).fontWeight(.medium).lineLimit(1)
                    }
                    .opacity(row.isInert ? 0.5 : 1)
                }
            }
            .width(min: 90, ideal: 160)
            .customizationID("application")

            TableColumn("Server", value: \.serverText) { row in
                if row.isSection { EmptyView() } else {
                    HStack(spacing: Theme.Spacing.s) {
                        Text(row.serverText).lineLimit(1).truncationMode(.middle)
                            .help(row.rule.displayName(appGroups: model.appGroups))
                        if row.isBlocklist { TagLabel("Blocklist", tone: .info) }
                        if row.rule.isPriority { TagLabel("Priority", tone: .info) }
                        TimeLeftTag(lifetime: row.rule.lifetime)
                        if row.rule.isUnapproved { TagLabel("Unapproved", tone: .warning) }
                        if let kind = row.suggestion { TagLabel(kind.tag, tone: kind.tone) }
                    }
                    .opacity(row.isInert ? 0.5 : 1)
                }
            }
            .width(min: 100, ideal: 220)
            .customizationID("server")

            TableColumn("Port", value: \.portText) { row in
                if row.isSection { EmptyView() } else {
                    Text(row.portText).tabularNumbers().foregroundStyle(.secondary).lineLimit(1).opacity(row.isInert ? 0.5 : 1)
                }
            }
            .width(min: 56, ideal: 80)
            .customizationID("port")

            TableColumn("Direction", value: \.directionSort) { row in
                if row.isSection { EmptyView() } else {
                    Image(systemName: row.rule.condition.direction.symbolName).foregroundStyle(.secondary)
                        .accessibilityLabel(row.rule.condition.direction.accessibilityTitle)
                        .help(row.rule.condition.direction.accessibilityTitle)
                        .opacity(row.isInert ? 0.5 : 1)
                }
            }
            .width(min: 56, ideal: 64, max: 80)
            .customizationID("direction")

            TableColumn("Lifetime", value: \.lifetimeText) { row in
                if row.isSection { EmptyView() } else {
                    Text(row.lifetimeText).foregroundStyle(.secondary).lineLimit(1).opacity(row.isInert ? 0.5 : 1)
                }
            }
            .width(min: 70, ideal: 110)
            .customizationID("lifetime")
            .defaultVisibility(.hidden)

            TableColumn("Group", value: \.groupName) { row in
                if row.isSection { EmptyView() } else {
                    HStack(spacing: 5) {
                        Circle().fill(Theme.color(for: row.groupColor)).frame(width: 8, height: 8).accessibilityHidden(true)
                        Text(row.groupName).lineLimit(1)
                    }
                    .foregroundStyle(.secondary).opacity(row.isInert ? 0.5 : 1)
                }
            }
            .width(min: 80, ideal: 110)
            .customizationID("group")

            // Match count and when the rule last fired, merged into one column: the table
            // builder tops out at ten columns, and these two are the closest pair.
            TableColumn("Matches", value: \.matchCount) { row in
                if row.isSection { EmptyView() } else {
                    VStack(alignment: .trailing, spacing: 1) {
                        Text(Formatting.count(row.rule.matchCount)).tabularNumbers()
                        if row.rule.matchCount > 0 {
                            Text(Formatting.relativeTime(from: row.rule.lastMatchedAt)).font(.caption2).tabularNumbers()
                                .foregroundStyle(.secondary)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .trailing)
                    .foregroundStyle(.secondary)
                    .opacity(row.isInert ? 0.5 : 1)
                }
            }
            .width(min: 64, ideal: 84)
            .customizationID("matches")

            // Live traffic for connections this rule matched. Sortable by last match so a click
            // floats the rules that are actually doing something to the top; the values shown
            // change every second, which is why the sort key is the match, not the traffic.
            TableColumn("Traffic", value: \.lastMatchedSort) { row in
                if row.isSection { EmptyView() }
                else if let t = row.traffic, t.isActive || t.sent + t.received > 0 {
                    VStack(alignment: .trailing, spacing: 1) {
                        if t.rateUp > 0 || t.rateDown > 0 {
                            HStack(spacing: 4) {
                                // Live dot: this rule matched a connection that is up right now.
                                Circle().fill(Theme.allowed).frame(width: 6, height: 6).accessibilityHidden(true)
                                    .help("Active: a connection matched by this rule is live")
                                Text(rateText(t)).font(.caption.weight(.medium)).tabularNumbers()
                                    .foregroundStyle(Theme.accent)
                            }
                        }
                        Text("\(Formatting.bytes(t.sent + t.received)), \(Formatting.count(t.connections)) \(t.connections == 1 ? "conn" : "conns")")
                            .font(.caption2).tabularNumbers().foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, alignment: .trailing)
                    .opacity(row.isInert ? 0.5 : 1)
                    .help("Traffic of connections this rule matched. Totals come from the monitor's current list; rates are per second.")
                } else {
                    Text("").frame(maxWidth: .infinity, alignment: .trailing)
                }
            }
            .width(min: 96, ideal: 136)
            .customizationID("traffic")
        } rows: {
            ForEach(rows) { row in
                if row.isSection {
                    // Synthesized application header: not a rule, not draggable.
                    TableRow(row)
                } else if row.isBlocklist {
                    // Pseudo-row: not draggable, not editable as a rule.
                    TableRow(row)
                } else {
                    TableRow(row).draggable(RuleDrag.payload(row.id))
                }
            }
            .dropDestination(for: String.self) { offset, payloads in
                dropOnTable(at: offset, payloads: payloads, rows: rows)
            }
        }
        .contextMenu(forSelectionType: UUID.self) { ids in
            ruleMenu(for: ids)
        } primaryAction: { ids in
            if ids.count == 1, let id = ids.first, model.blocklists.contains(where: { $0.id == id }) {
                model.selectedBlocklistID = id
                model.navigate(to: .blocklists)
            } else {
                edit(ids)
            }
        }
        .onDeleteCommand { requestDelete(selection) }
        .onKeyPress(.return) {
            guard !selection.isEmpty else { return .ignored }
            edit(selection)
            return .handled
        }
        .onWidthChange { adaptColumns(to: $0) }
        .overlay {
            if rows.isEmpty { emptyState(allCount: allCount) }
        }
    }

    /// Drops the less important columns as the table gets narrower (window at its minimum size, inspector open) and
    /// brings back the ones dropped here when it widens. Columns the user hid themselves stay hidden.
    func adaptColumns(to width: CGFloat) {
        let tiers: [(id: String, minWidth: CGFloat)] = [("group", 680), ("direction", 520), ("matches", 520), ("traffic", 480), ("port", 440)]
        for (id, minWidth) in tiers {
            if width < minWidth {
                if columns[visibility: id] != .hidden {
                    columns[visibility: id] = .hidden
                    autoHiddenColumns.insert(id)
                }
            } else if autoHiddenColumns.remove(id) != nil {
                columns[visibility: id] = .automatic
            }
        }
    }

    @ViewBuilder
    func appIcon(for rule: Rule) -> some View {
        switch rule.condition.app {
        case .app(let ref): AppIconTile(ref: ref, size: 18)
        case .any: Image(systemName: "app.dashed").frame(width: 18, height: 18).foregroundStyle(.secondary).accessibilityHidden(true)
        case .group: Image(systemName: "square.stack.3d.up").frame(width: 18, height: 18).foregroundStyle(.secondary).accessibilityHidden(true)
        case .appleServices: Image(systemName: "lock.shield.fill").frame(width: 18, height: 18).foregroundStyle(Theme.accent).accessibilityHidden(true)
        }
    }

    @ViewBuilder
    func emptyState(allCount: Int) -> some View {
        if allCount == 0 {
            ContentUnavailableView {
                Label("No Rules Yet", systemImage: "list.bullet.rectangle")
            } description: {
                Text("Rules you create, or approve when Egron asks about a connection, appear here.")
            } actions: {
                Button("New Rule") { model.presentNewRuleEditor() }.buttonStyle(.borderedProminent)
                Button("Import Rules…") { chooseImport() }
            }
        } else if !searchQuery.isEmpty {
            ContentUnavailableView.search(text: searchQuery)
        } else {
            ContentUnavailableView {
                Label("No Matching Rules", systemImage: "line.3.horizontal.decrease.circle")
            } description: {
                Text(model.effectiveRulesScope == .all
                     ? "No rule matches the current filter."
                     : "No rule in this \(scopeNoun) matches the current filter.")
            } actions: {
                if actionFilter != .all || quickFilter != .none {
                    Button("Clear Filters") { actionFilter = .all; quickFilter = .none }
                }
                if model.effectiveRulesScope != .all { Button("Show All Rules") { model.rulesScope = .all } }
                if actionFilter == .all && quickFilter == .none && model.effectiveRulesScope != .all { Button("New Rule") { model.presentNewRuleEditor() } }
            }
        }
    }

    /// "group" or "list", for the empty-state sentence under a scoped view.
    private var scopeNoun: String {
        if case .smart = model.effectiveRulesScope { return "list" }
        return "group"
    }

    func rateText(_ t: RuleTraffic) -> String {
        let up = t.rateUp >= 1 ? "↑" + Formatting.bytes(UInt64(t.rateUp)) + "/s" : "↑0 B/s"
        let down = t.rateDown >= 1 ? "↓" + Formatting.bytes(UInt64(t.rateDown)) + "/s" : "↓0 B/s"
        return "\(up)  \(down)"
    }
}

/// The collapsed/expanded header of an application section: chevron, icon, name and rule count — plus,
/// for single-app sections, the binoculars that jump to the monitor focused on that app.
struct SectionHeaderCell: View {
    let section: RuleSection
    let onToggle: () -> Void
    let onMonitor: () -> Void

    var body: some View {
        HStack(spacing: Theme.Spacing.s) {
            Button(action: onToggle) {
                HStack(spacing: Theme.Spacing.s) {
                    Image(systemName: section.isExpanded ? "chevron.down" : "chevron.right")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 10)
                        .accessibilityHidden(true)
                    appIcon
                        .accessibilityHidden(true)
                    Text(section.title).fontWeight(.semibold).lineLimit(1)
                    Text("\(section.count) \(section.count == 1 ? "rule" : "rules")")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help(section.isExpanded ? "Collapse this application's rules" : "Expand this application's rules")

            if case .app = section.matcher {
                Button(action: onMonitor) {
                    Image(systemName: "binoculars")
                        .foregroundStyle(Theme.accent)
                }
                .buttonStyle(.plain)
                .help("Monitor \(section.title)'s traffic")
                .accessibilityLabel("Monitor \(section.title)'s traffic")
            }
        }
        .padding(.vertical, 2)
        .accessibilityAddTraits(.isHeader)
    }

    @ViewBuilder
    private var appIcon: some View {
        switch section.matcher {
        case .app(let ref): AppIconTile(ref: ref, size: 18)
        case .any: Image(systemName: "app.dashed").frame(width: 18, height: 18).foregroundStyle(.secondary)
        case .group: Image(systemName: "square.stack.3d.up").frame(width: 18, height: 18).foregroundStyle(.secondary)
        case .appleServices: Image(systemName: "lock.shield.fill").frame(width: 18, height: 18).foregroundStyle(Theme.accent)
        }
    }
}

/// How long a timed rule still has, kept current while it is on screen.
struct TimeLeftTag: View {
    let lifetime: RuleLifetime

    var body: some View {
        if case .until = lifetime {
            TimelineView(.periodic(from: .now, by: 30)) { context in
                if let left = lifetime.timeLeft(at: context.date) { TagLabel(left, tone: .info) }
            }
        }
    }
}
