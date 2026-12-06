import SwiftUI
import EgronCore

/// Network objects: hosts, networks, ranges and host groups, by type on the left, the chosen one on the right.
/// Changes are saved as they are made.
struct HostGroupsScreen: View {
    @Environment(AppModel.self) private var model
    @State private var selectedID: UUID?
    @State private var pendingDelete: HostGroup?
    @State private var search = ""

    var body: some View {
        HStack(spacing: 0) {
            sidebar.frame(width: 320)
            Divider()
            detail.frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .navigationTitle(Route.hostGroups.title)
        .navigationSubtitle("\(model.hostGroups.count) \(model.hostGroups.count == 1 ? "object" : "objects")")
        .onAppear { if selectedID == nil { selectedID = model.hostGroups.first?.id } }
        .confirmationDialog(pendingDelete.map { "Delete “\($0.name)”?" } ?? "",
                            isPresented: Binding(get: { pendingDelete != nil }, set: { if !$0 { pendingDelete = nil } }),
                            titleVisibility: .visible, presenting: pendingDelete) { object in
            let n = model.rules(targetingHostGroup: object.id).count
            Button(n == 0 ? "Delete" : "Delete and \(n) \(n == 1 ? "Rule" : "Rules")", role: .destructive) {
                model.deleteHostGroup(object.id, deletingRules: true)
                selectedID = model.hostGroups.first?.id
            }
            Button("Cancel", role: .cancel) {}
        }
    }

    private var sidebar: some View {
        VStack(spacing: 0) {
            TextField("Search objects", text: $search, prompt: Text("Search"))
                .labelsHidden().textFieldStyle(.roundedBorder).padding(Theme.Spacing.s)
            List(selection: $selectedID) {
                ForEach(HostGroup.Kind.allCases, id: \.self) { kind in
                    let objects = model.hostGroups.filter { $0.kind == kind && matches($0) }
                    DisclosureGroup {
                        ForEach(objects) { object in
                            HStack {
                                Label(object.name, systemImage: symbol(kind))
                                Spacer()
                                Text(summary(object)).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                                usedMark(object)
                            }
                            .tag(object.id)
                        }
                    } label: {
                        Text("\(kind.plural) (\(objects.count))").font(.callout.weight(.semibold))
                    }
                }
            }
            .overlay {
                if model.hostGroups.isEmpty { EmptyState("No Objects", systemImage: "rectangle.3.group", message: "") }
            }
            Divider()
            HStack(spacing: Theme.Spacing.xs) {
                Menu {
                    ForEach(HostGroup.Kind.allCases, id: \.self) { kind in
                        Button(kind.title, systemImage: symbol(kind)) { selectedID = model.addHostGroup(name: newName(kind), kind: kind).id }
                    }
                } label: { Image(systemName: "plus") }
                    .menuStyle(.borderlessButton).fixedSize()
                    .help("New Object").accessibilityLabel("New object")
                Button { pendingDelete = model.hostGroups.first { $0.id == selectedID } } label: { Image(systemName: "minus") }
                    .help("Delete Object").accessibilityLabel("Delete selected object")
                    .disabled(selectedID == nil)
                Spacer()
            }
            .buttonStyle(.borderless)
            .padding(Theme.Spacing.s)
        }
    }

    @ViewBuilder private var detail: some View {
        if let object = model.hostGroups.first(where: { $0.id == selectedID }) {
            if object.kind == .group {
                HostGroupDetail(group: object).id(object.id)
            } else {
                NetworkObjectDetail(object: object).id(object.id)
            }
        } else {
            EmptyState("No Object Selected", systemImage: "rectangle.3.group", message: "")
        }
    }

    private func matches(_ object: HostGroup) -> Bool {
        search.isEmpty || object.name.localizedCaseInsensitiveContains(search) || object.entries.contains { $0.localizedCaseInsensitiveContains(search) }
    }

    private func symbol(_ kind: HostGroup.Kind) -> String {
        switch kind { case .group: "rectangle.3.group"; case .host: "desktopcomputer"; case .network: "network"; case .range: "arrow.left.and.right" }
    }

    private func summary(_ object: HostGroup) -> String {
        object.kind == .group ? "\(object.entries.count)" : (object.entries.first ?? "")
    }

    /// A dot for an object that rules use, like the Used column of a firewall's object list.
    @ViewBuilder private func usedMark(_ object: HostGroup) -> some View {
        let n = model.rules(targetingHostGroup: object.id).count
        if n > 0 {
            Circle().fill(Theme.allowed).frame(width: 7, height: 7).help("Used by \(n) \(n == 1 ? "rule" : "rules")")
                .accessibilityLabel("Used by \(n) rules")
        }
    }

    private func newName(_ kind: HostGroup.Kind) -> String {
        let names = Set(model.hostGroups.map(\.name))
        let base = "New \(kind.title)"
        if !names.contains(base) { return base }
        var n = 2
        while names.contains("\(base) \(n)") { n += 1 }
        return "\(base) \(n)"
    }
}

/// One host, network or range: its name and its value, and the rules that use it.
struct NetworkObjectDetail: View {
    @Environment(AppModel.self) private var model
    let object: HostGroup
    @State private var name: String
    @State private var value: String
    @State private var problem: String?
    @FocusState private var focused: Bool

    init(object: HostGroup) {
        self.object = object
        _name = State(initialValue: object.name)
        _value = State(initialValue: object.entries.first ?? "")
    }

    private var current: HostGroup { model.hostGroups.first { $0.id == object.id } ?? object }

    var body: some View {
        Form {
            Section {
                TextField("Name", text: $name).focused($focused).onSubmit(commit)
                LabeledContent("Type", value: object.kind.title)
                TextField(valueTitle, text: $value, prompt: Text(prompt)).font(.egMono).autocorrectionDisabled().onSubmit(commit)
                if let problem { Text(problem).font(.caption).foregroundStyle(Theme.attention) }
                if let covered = HostGroup.addressCount(of: value) {
                    LabeledContent("Covers", value: covered == 1 ? "1 address" : covered < 1e9 ? "\(Int(covered).formatted()) addresses" : "Over a billion")
                }
            }
            Section("Used by") {
                let rules = model.rules(targetingHostGroup: object.id)
                if rules.isEmpty {
                    Text("No rules use this object").foregroundStyle(.secondary)
                } else {
                    ForEach(rules) { rule in
                        Button(model.ruleTitle(rule)) { model.showRule(rule.id) }.buttonStyle(.link)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .onChange(of: focused) { if !focused { commit() } }
        .onDisappear { commit() }
    }

    private var valueTitle: String {
        switch object.kind { case .host: "Address or name"; case .network: "Network"; case .range: "Range"; case .group: "Entries" }
    }

    private var prompt: String {
        switch object.kind {
        case .host: "203.0.113.5 or example.com"
        case .network: "10.0.0.0/24"
        case .range: "10.0.0.5-10.0.0.40"
        case .group: ""
        }
    }

    private func commit() {
        var updated = current
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedName.isEmpty { updated.name = trimmedName } else { name = updated.name }
        let text = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if text.isEmpty {
            updated.entries = []
            problem = nil
        } else {
            updated.entries = [text]
            guard updated.isWellFormed else {
                problem = "“\(text)” is not a valid \(object.kind.title.lowercased())."
                value = current.entries.first ?? ""
                updated.entries = current.entries
                model.updateHostGroup(updated)
                return
            }
            problem = nil
        }
        model.updateHostGroup(updated)
    }
}
