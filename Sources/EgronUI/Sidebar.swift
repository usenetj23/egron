import SwiftUI
import EgronCore

/// Sidebar row identity. While the Rules route is open its rule groups live in the
/// sidebar too (they moved out of the Rules screen's own column), so the selection
/// is no longer just a route.
enum SidebarSelection: Hashable {
    case route(Route)
    case allRules
    case smart(RuleSmartList)
    case ruleGroup(UUID)
    case allApplications
    case appGroup(UUID)
}

struct SidebarView: View {
    @Environment(AppModel.self) private var model

    @State private var groupPrompt: GroupPrompt?
    @State private var groupNameDraft = ""
    @State private var groupToDelete: RuleGroup?
    @State private var dropTarget: UUID?
    @State private var editedAppGroup: EditedAppGroup?
    @AppStorage("egron.sidebar.appGroupsExpanded") private var appGroupsExpanded = true

    private struct EditedAppGroup: Identifiable { let id: UUID }
    /// Whether the rule sub-list under the Rules entry is expanded. View preference, so it
    /// lives in @AppStorage like the other view-state toggles — never in the rule store.
    @AppStorage("egron.sidebar.rulesGroupsExpanded") private var rulesGroupsExpanded = true

    enum GroupPrompt: Identifiable {
        case new
        case rename(RuleGroup)
        case newAppGroup
        var id: String {
            switch self { case .new: "new"; case .rename(let g): g.id.uuidString; case .newAppGroup: "new-app-group" }
        }
        var title: String {
            switch self { case .new: "New Rule Group"; case .rename: "Rename Group"; case .newAppGroup: "New Application Group" }
        }
        var confirmTitle: String {
            switch self { case .new, .newAppGroup: "Create"; case .rename: "Rename" }
        }
    }

    var body: some View {
        List(selection: selectionBinding) {
            Section("Monitor") {
                row(.networkMonitor, badge: model.connectionCount)
                row(.traffic)
                row(.map)
                row(.alerts, badge: model.securityAlertCount)
                row(.trackers)
            }
            Section("Firewall") {
                rulesRow
                if model.route == .rules, rulesGroupsExpanded {
                    rulesSubList
                }
                row(.profiles)
                row(.blocklists)
            }
            Section("Objects") {
                applicationsRow
                if model.route == .applications, appGroupsExpanded {
                    applicationsSubList
                }
                row(.hostGroups, badge: model.hostGroups.count)
                row(.portGroups, badge: model.portGroups.count)
                row(.schedules, badge: model.schedules.count)
                row(.hosts)
            }
        }
        .listStyle(.sidebar)
        .safeAreaInset(edge: .bottom, spacing: 0) { SidebarFooter() }
        .sheet(item: $editedAppGroup) { ApplicationGroupsSheet(initialSelection: $0.id) }
        .alert(groupPrompt?.title ?? "",
               isPresented: Binding(get: { groupPrompt != nil }, set: { if !$0 { groupPrompt = nil } }),
               presenting: groupPrompt) { prompt in
            TextField("Group name", text: $groupNameDraft)
            Button(prompt.confirmTitle) { commitGroupPrompt(prompt) }
            Button("Cancel", role: .cancel) {}
        }
        .confirmationDialog("Delete the group “\(groupToDelete?.name ?? "")”?",
                            isPresented: Binding(get: { groupToDelete != nil }, set: { if !$0 { groupToDelete = nil } }),
                            titleVisibility: .visible, presenting: groupToDelete) { group in
            Button("Delete Group and Its Rules", role: .destructive) {
                model.deleteGroup(group.id)
                if case .group(let id) = model.rulesScope, id == group.id { model.rulesScope = .all }
            }
            Button("Cancel", role: .cancel) {}
        } message: { group in
            let n = model.rules.filter { $0.groupID == group.id }.count
            Text(n == 0 ? "The group is empty. This can't be undone."
                        : "This also deletes its \(n) \(n == 1 ? "rule" : "rules"). This can't be undone.")
        }
    }

    // MARK: - Selection

    private var selectionBinding: Binding<SidebarSelection?> {
        Binding(
            get: {
                if model.route == .rules {
                    if case .group(let id) = model.effectiveRulesScope { return .ruleGroup(id) }
                    if case .smart(let list) = model.effectiveRulesScope { return .smart(list) }
                    return .allRules
                }
                if model.route == .applications {
                    return model.appGroups.first { $0.id == model.applicationsGroupID }.map { .appGroup($0.id) } ?? .allApplications
                }
                return .route(model.route)
            },
            set: { selection in
                switch selection {
                case .none:
                    break
                case .route(let r):
                    model.select(r)
                    if r == .rules { model.rulesScope = .all }
                    if r == .applications { model.applicationsGroupID = nil }
                case .allRules:
                    model.select(.rules)
                    model.rulesScope = .all
                case .smart(let list):
                    model.select(.rules)
                    model.rulesScope = .smart(list)
                case .ruleGroup(let id):
                    model.select(.rules)
                    model.rulesScope = .group(id)
                case .allApplications:
                    model.select(.applications)
                    model.applicationsGroupID = nil
                case .appGroup(let id):
                    model.select(.applications)
                    model.applicationsGroupID = id
                }
            }
        )
    }

    // MARK: - Rules disclosure

    /// The Rules entry doubles as the disclosure for its sub-list (All Rules, the
    /// smart lists, the rule groups and "New Rule Group"). The chevron toggles the sub-list;
    /// tapping the row still navigates. The sub-list only renders while the Rules route is open,
    /// so expanding from another route also navigates there — otherwise the chevron would flip
    /// with nothing visible changing.
    private var rulesRow: some View {
        // The chevron trails, so the Rules icon lines up with its neighbours and the sub-list sits one level in.
        Label {
            HStack(spacing: 6) {
                Text(Route.rules.title)
                Spacer(minLength: 4)
                countText(model.ruleCount)
                Button { toggleRulesGroups() } label: {
                    Image(systemName: rulesGroupsExpanded ? "chevron.down" : "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 16, height: 16)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help(rulesGroupsExpanded ? "Collapse the rule list" : "Expand the rule list")
                .accessibilityLabel(rulesGroupsExpanded ? "Collapse rule groups" : "Expand rule groups")
            }
        } icon: {
            Image(systemName: Route.rules.symbolName)
        }
        .tag(SidebarSelection.route(.rules))
    }

    private func toggleRulesGroups() {
        withAnimation(.easeInOut(duration: 0.18)) {
            rulesGroupsExpanded.toggle()
        }
        if rulesGroupsExpanded, model.route != .rules {
            model.select(.rules)
            model.rulesScope = .all
        }
    }

    // MARK: - Application groups

    /// Like the Rules entry: the chevron shows its groups, which narrow the Applications screen.
    private var applicationsRow: some View {
        Label {
            HStack(spacing: 6) {
                Text(Route.applications.title)
                Spacer(minLength: 4)
                Button {
                    withAnimation(.easeInOut(duration: 0.18)) { appGroupsExpanded.toggle() }
                    if appGroupsExpanded, model.route != .applications { model.select(.applications) }
                } label: {
                    Image(systemName: appGroupsExpanded ? "chevron.down" : "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 16, height: 16)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel(appGroupsExpanded ? "Collapse application groups" : "Expand application groups")
            }
        } icon: {
            Image(systemName: Route.applications.symbolName)
        }
        .tag(SidebarSelection.route(.applications))
    }

    @ViewBuilder
    private var applicationsSubList: some View {
        Label("All Applications", systemImage: "square.grid.2x2")
            .padding(.leading, subListIndent)
            .tag(SidebarSelection.allApplications)

        ForEach(model.appGroups) { group in
            Label {
                HStack {
                    Text(group.name).lineLimit(1)
                    Spacer(minLength: 4)
                    countText(group.members.count)
                }
            } icon: {
                Image(systemName: "square.stack.3d.up")
            }
            .padding(.leading, subListIndent)
            .contextMenu {
                Button("Edit Group…", systemImage: "pencil") { editedAppGroup = EditedAppGroup(id: group.id) }
            }
            .tag(SidebarSelection.appGroup(group.id))
        }

        Button { if model.requirePro(.appGroups) { beginGroupPrompt(.newAppGroup) } } label: {
            Label("New Application Group", systemImage: "plus").font(.callout)
        }
        .buttonStyle(.plain)
        .foregroundStyle(.secondary)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.leading, subListIndent)
    }

    // MARK: - Rule sub-list (Rules route only)

    /// Every row under the Rules disclosure is indented by this much, so the sub-list reads as
    /// belonging to Rules instead of sitting beside it.
    private let subListIndent = Theme.Spacing.l

    private var sortedGroups: [RuleGroup] {
        model.groups.sorted { $0.sortOrder != $1.sortOrder ? $0.sortOrder < $1.sortOrder : $0.name < $1.name }
    }

    @ViewBuilder
    private var rulesSubList: some View {
        Label {
            HStack {
                Text("All Rules")
                Spacer()
                countText(model.rules.count)
            }
        } icon: {
            Image(systemName: "list.bullet.rectangle")
        }
        .padding(.leading, subListIndent)
        .dropDestination(for: String.self) { payloads, _ in
            model.automaticSeparator(draggedAs: RuleDrag.ids(from: payloads)) != nil
        }
        .tag(SidebarSelection.allRules)

        // Smart lists, grouped by dividers: the action lists,
        // then the time lists, then the lifetime and review lists.
        smartRow(.active)
        smartRow(.allowed)
        smartRow(.denied)
        Divider()
        smartRow(.recentChanges)
        smartRow(.recentlyUsed)
        Divider()
        smartRow(.temporary)
            // Dragged into All Rules it becomes a section there, holding these rules by their state.
            .draggable(RuleDrag.payload(RuleSeparator.Automatic.temporary.dragID))
        smartRow(.unapproved)
            // Dragged into All Rules it becomes a section there, holding these rules by their state.
            .draggable(RuleDrag.payload(RuleSeparator.Automatic.unapproved.dragID))

        ForEach(sortedGroups) { group in
            groupRow(for: group)
                .tag(SidebarSelection.ruleGroup(group.id))
        }

        Button(action: { beginGroupPrompt(.new) }) {
            Label("New Rule Group", systemImage: "plus").font(.callout)
        }
        .buttonStyle(.plain)
        .foregroundStyle(.secondary)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.leading, subListIndent)
        .help("Create a rule group")
    }

    /// One smart-list row. The tag stays outermost so the list can select it.
    private func smartRow(_ list: RuleSmartList) -> some View {
        Label {
            HStack {
                Text(list.title)
                Spacer()
                if list == .unapproved { unapprovedBadge }
            }
        } icon: {
            Image(systemName: list.symbolName).foregroundStyle(list.tint)
        }
        .help(list.help)
        .padding(.leading, subListIndent)
        .tag(SidebarSelection.smart(list))
    }

    /// Only the review queue gets a badge; the count is how many rules the app
    /// auto-made and the user has not looked at yet.
    @ViewBuilder
    private var unapprovedBadge: some View {
        let n = model.rules.filter(\.isUnapproved).count
        if n > 0 {
            Text("\(n)")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.white)
                .padding(.horizontal, 5)
                .padding(.vertical, 1)
                .background(Theme.accent, in: Capsule())
                .accessibilityLabel("\(n) unapproved rules")
        }
    }

    private func groupRow(for group: RuleGroup) -> some View {
        Label {
            HStack(spacing: Theme.Spacing.s) {
                Text(group.name).lineLimit(1)
                Spacer(minLength: 4)
                countText(model.rules.filter { $0.groupID == group.id }.count)
                Toggle("Group enabled",
                       isOn: Binding(get: { group.isEnabled }, set: { model.setGroupEnabled(group.id, $0) }))
                    .labelsHidden().toggleStyle(.switch).controlSize(.mini)
                    .help(group.isEnabled ? "Turn this group off" : "Turn this group on")
            }
        } icon: {
            RoundedRectangle(cornerRadius: 3, style: .continuous)
                .fill(Theme.color(for: group.color))
                .frame(width: 9, height: 9)
                .accessibilityHidden(true)
        }
        .padding(.leading, subListIndent)
        .opacity(group.isEnabled ? 1 : 0.55)
        .padding(.vertical, 1)
        .listRowBackground(dropTarget == group.id ? Theme.accent.opacity(0.25) : Color.clear)
        .dropDestination(for: String.self) { payloads, _ in
            let ids = RuleDrag.ids(from: payloads)
            guard !ids.isEmpty else { return false }
            for id in ids { model.moveRule(id, toGroup: group.id) }
            return true
        } isTargeted: { targeted in
            if targeted { dropTarget = group.id } else if dropTarget == group.id { dropTarget = nil }
        }
        // Dragged onto a separator in All Rules, the group moves there as a whole.
        .draggable(RuleDrag.payload(group.id))
        .contextMenu {
            Button("Rename…", systemImage: "pencil") { beginGroupPrompt(.rename(group)) }
            if !model.ruleSeparators.isEmpty {
                let holder = model.ruleSeparators.first { $0.heldGroups.contains(group.id) }?.id
                Menu("Move to Separator", systemImage: "rectangle.split.1x2") {
                    ForEach(model.ruleSeparators.filter { $0.automatic == nil }) { separator in
                        Button(separator.name) { model.assignGroups([group.id], toSeparator: separator.id) }
                            .disabled(holder == separator.id)
                    }
                    Divider()
                    Button("No Separator") { model.assignGroups([group.id], toSeparator: nil) }.disabled(holder == nil)
                }
            }
            Menu("Color", systemImage: "paintpalette") {
                Picker("Color", selection: Binding(get: { group.color }, set: { color in
                    var g = group
                    g.color = color
                    model.updateGroup(g)
                })) {
                    ForEach(GroupColor.allCases, id: \.self) { Text($0.rawValue.capitalized).tag($0) }
                }
                .pickerStyle(.inline)
            }
            Button(group.isEnabled ? "Turn Off" : "Turn On", systemImage: "power") {
                model.setGroupEnabled(group.id, !group.isEnabled)
            }
            Divider()
            Button("Delete Group…", systemImage: "trash", role: .destructive) { groupToDelete = group }
        }
        .accessibilityElement(children: .contain)
    }

    private func countText(_ n: Int) -> some View {
        Text("\(n)").font(.caption).foregroundStyle(.secondary).tabularNumbers()
    }

    private func beginGroupPrompt(_ prompt: GroupPrompt) {
        if case .rename(let g) = prompt { groupNameDraft = g.name } else { groupNameDraft = "" }
        groupPrompt = prompt
    }

    private func commitGroupPrompt(_ prompt: GroupPrompt) {
        let name = groupNameDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { return }
        switch prompt {
        case .newAppGroup:
            let g = model.addAppGroup(name: name)
            model.applicationsGroupID = g.id
            editedAppGroup = EditedAppGroup(id: g.id)
        case .new:
            let g = model.addGroup(name: name, color: model.nextGroupColor)
            model.rulesScope = .group(g.id)
        case .rename(let g):
            guard var current = model.group(id: g.id) else { return }
            current.name = name
            model.updateGroup(current)
        }
    }

    /// One sidebar row. The tag must be the outermost modifier: inside `.badge` or a conditional the list
    /// does not see it and the row cannot be selected. A badge of 0 draws nothing.
    private func row(_ route: Route, badge: Int = 0) -> some View {
        Label(route.title, systemImage: route.symbolName)
            .badge(badge)
            .tag(SidebarSelection.route(route))
    }
}

struct SidebarFooter: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openSettings) private var openSettings

    var body: some View {
        VStack(spacing: Theme.Spacing.s) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.s) {
                    LiveDot(isLive: model.status.isLive)
                    Text(model.statusText).font(.callout.weight(.semibold)).fixedSize(horizontal: false, vertical: true)
                }
                Text(model.statusSubtitle).font(.caption).foregroundStyle(.secondary).padding(.leading, 16)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(Theme.Spacing.m)
            .background(Theme.cardBackground, in: RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous).strokeBorder(Theme.hairline.opacity(0.5)))
            .accessibilityElement(children: .combine)

            Button { openSettings() } label: {
                Label("Settings", systemImage: "gearshape").frame(maxWidth: .infinity, alignment: .leading)
            }
            .buttonStyle(.plain)
            .padding(.horizontal, Theme.Spacing.m).padding(.vertical, 6)
        }
        .padding(Theme.Spacing.m)
    }
}

#Preview("Sidebar") {
    SidebarView().environment(AppModel.preview).frame(width: 240, height: 600)
}