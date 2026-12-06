import SwiftUI
import EgronCore

/// Host groups under Objects: names on the left, the chosen group's entries on the right. Changes are saved as they are made.
struct PortGroupsScreen: View {
    @Environment(AppModel.self) private var model
    @State private var selectedID: UUID?
    @State private var pendingDelete: PortGroup?

    var body: some View {
        HStack(spacing: 0) {
            sidebar.frame(width: 240)
            Divider()
            detail.frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .navigationTitle(Route.portGroups.title)
        .navigationSubtitle("\(model.portGroups.count) \(model.portGroups.count == 1 ? "group" : "groups")")
        .onAppear { if selectedID == nil { selectedID = model.portGroups.first?.id } }
        .confirmationDialog(pendingDelete.map { "Delete the group “\($0.name)”?" } ?? "",
                            isPresented: Binding(get: { pendingDelete != nil }, set: { if !$0 { pendingDelete = nil } }),
                            titleVisibility: .visible, presenting: pendingDelete) { group in
            let n = model.rules(targetingPortGroup: group.id).count
            Button(n == 0 ? "Delete Group" : "Delete Group and \(n) \(n == 1 ? "Rule" : "Rules")", role: .destructive) {
                model.deletePortGroup(group.id, deletingRules: true)
                selectedID = model.portGroups.first?.id
            }
            Button("Cancel", role: .cancel) {}
        }
    }

    private var sidebar: some View {
        VStack(spacing: 0) {
            List(model.portGroups, selection: $selectedID) { group in
                HStack {
                    Label(group.name, systemImage: "rectangle.connected.to.line.below")
                    Spacer()
                    Text("\(group.entries.count)").foregroundStyle(.secondary).tabularNumbers()
                }
                .tag(group.id)
            }
            .overlay {
                if model.portGroups.isEmpty { EmptyState("No Port Groups", systemImage: "rectangle.connected.to.line.below", message: "") }
            }
            Divider()
            HStack(spacing: Theme.Spacing.xs) {
                Button { selectedID = model.addPortGroup(name: newName()).id } label: { Image(systemName: "plus") }
                    .help("New Port Group").accessibilityLabel("New group")
                Button { pendingDelete = model.portGroups.first { $0.id == selectedID } } label: { Image(systemName: "minus") }
                    .help("Delete Group").accessibilityLabel("Delete selected group")
                    .disabled(selectedID == nil)
                Spacer()
            }
            .buttonStyle(.borderless)
            .padding(Theme.Spacing.s)
        }
    }

    @ViewBuilder private var detail: some View {
        if let group = model.portGroups.first(where: { $0.id == selectedID }) {
            PortGroupDetail(group: group).id(group.id)
        } else {
            EmptyState("No Group Selected", systemImage: "rectangle.connected.to.line.below", message: "")
        }
    }

    private func newName() -> String {
        let names = Set(model.portGroups.map(\.name))
        if !names.contains("New Port Group") { return "New Port Group" }
        var n = 2
        while names.contains("New Port Group \(n)") { n += 1 }
        return "New Port Group \(n)"
    }
}
