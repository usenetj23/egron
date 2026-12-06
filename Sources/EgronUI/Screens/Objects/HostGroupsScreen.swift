import SwiftUI
import EgronCore

/// Host groups under Objects: names on the left, the chosen group's entries on the right. Changes are saved as they are made.
struct HostGroupsScreen: View {
    @Environment(AppModel.self) private var model
    @State private var selectedID: UUID?
    @State private var pendingDelete: HostGroup?

    var body: some View {
        HStack(spacing: 0) {
            sidebar.frame(width: 240)
            Divider()
            detail.frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .navigationTitle(Route.hostGroups.title)
        .navigationSubtitle("\(model.hostGroups.count) \(model.hostGroups.count == 1 ? "group" : "groups")")
        .onAppear { if selectedID == nil { selectedID = model.hostGroups.first?.id } }
        .confirmationDialog(pendingDelete.map { "Delete the group “\($0.name)”?" } ?? "",
                            isPresented: Binding(get: { pendingDelete != nil }, set: { if !$0 { pendingDelete = nil } }),
                            titleVisibility: .visible, presenting: pendingDelete) { group in
            let n = model.rules(targetingHostGroup: group.id).count
            Button(n == 0 ? "Delete Group" : "Delete Group and \(n) \(n == 1 ? "Rule" : "Rules")", role: .destructive) {
                model.deleteHostGroup(group.id, deletingRules: true)
                selectedID = model.hostGroups.first?.id
            }
            Button("Cancel", role: .cancel) {}
        }
    }

    private var sidebar: some View {
        VStack(spacing: 0) {
            List(model.hostGroups, selection: $selectedID) { group in
                HStack {
                    Label(group.name, systemImage: "server.rack")
                    Spacer()
                    Text("\(group.entries.count)").foregroundStyle(.secondary).tabularNumbers()
                }
                .tag(group.id)
            }
            .overlay {
                if model.hostGroups.isEmpty { EmptyState("No Host Groups", systemImage: "server.rack", message: "") }
            }
            Divider()
            HStack(spacing: Theme.Spacing.xs) {
                Button { selectedID = model.addHostGroup(name: newName()).id } label: { Image(systemName: "plus") }
                    .help("New Group").accessibilityLabel("New group")
                Button { pendingDelete = model.hostGroups.first { $0.id == selectedID } } label: { Image(systemName: "minus") }
                    .help("Delete Group").accessibilityLabel("Delete selected group")
                    .disabled(selectedID == nil)
                Spacer()
            }
            .buttonStyle(.borderless)
            .padding(Theme.Spacing.s)
        }
    }

    @ViewBuilder private var detail: some View {
        if let group = model.hostGroups.first(where: { $0.id == selectedID }) {
            HostGroupDetail(group: group).id(group.id)
        } else {
            EmptyState("No Group Selected", systemImage: "server.rack", message: "")
        }
    }

    private func newName() -> String {
        let names = Set(model.hostGroups.map(\.name))
        if !names.contains("New Group") { return "New Group" }
        var n = 2
        while names.contains("New Group \(n)") { n += 1 }
        return "New Group \(n)"
    }
}
