import SwiftUI
import AppKit
import EgronCore

/// One group's entries as a table, with a field that adds one or many at once.
struct PortGroupDetail: View {
    @Environment(AppModel.self) private var model
    let group: PortGroup
    @State private var name: String
    @State private var draft = ""
    @State private var search = ""
    @State private var selection: Set<String> = []
    @State private var rejected: [String] = []
    @State private var showsCatalog = false
    @FocusState private var nameFocused: Bool

    private struct Entry: Identifiable {
        let id: String
        var kind: PortGroup.EntryKind? { PortGroup.kind(of: id) }
    }

    init(group: PortGroup) {
        self.group = group
        _name = State(initialValue: group.name)
    }

    var body: some View {
        // Always the stored group, not the snapshot the view was created with.
        let current = model.portGroups.first { $0.id == group.id } ?? group
        let entries = current.entries.filter { search.isEmpty || $0.localizedCaseInsensitiveContains(search) }.map { Entry(id: $0) }

        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            TextField("Group name", text: $name)
                .textFieldStyle(.roundedBorder)
                .font(.title3.weight(.semibold))
                .focused($nameFocused)
                .onSubmit { commitName() }
                .onChange(of: nameFocused) { if !nameFocused { commitName() } }
                .onDisappear { commitName() }

            HStack(spacing: Theme.Spacing.s) {
                TextField("New entry", text: $draft, prompt: Text("443, 8000-8100, tcp:53, https"))
                    .labelsHidden()
                    .textFieldStyle(.roundedBorder)
                    .font(.egMono)
                    .autocorrectionDisabled()
                    .onSubmit { add(draft) }
                if let kind = PortGroup.kind(of: draft) { TagLabel(kind.rawValue) }
                Button("Add", systemImage: "plus") { add(draft) }
                    .disabled(draft.trimmingCharacters(in: .whitespaces).isEmpty)
                Button("Catalog", systemImage: "books.vertical") { showsCatalog = true }
                    .popover(isPresented: $showsCatalog) { PortCatalogPicker { add($0) } }
                Button("Paste", systemImage: "doc.on.clipboard") { add(NSPasteboard.general.string(forType: .string) ?? "") }
                    .help("Add every entry on the clipboard")
            }
            if !rejected.isEmpty {
                Text("Not added: \(rejected.prefix(3).joined(separator: ", "))\(rejected.count > 3 ? " and \(rejected.count - 3) more" : "")")
                    .font(.caption).foregroundStyle(Theme.attention)
            }

            Table(entries, selection: $selection) {
                TableColumn("Type") { entry in
                    Label(entry.kind?.rawValue ?? "Unknown", systemImage: symbol(entry.kind))
                }
                .width(min: 90, ideal: 100, max: 120)
                TableColumn("Entry") { entry in
                    EntryField(value: entry.id) { replace(entry.id, with: $0) }
                }
                TableColumn("Ports") { entry in
                    Text(covers(entry.id)).foregroundStyle(.secondary)
                }
                .width(min: 120, ideal: 180, max: 260)
            }
            .contextMenu(forSelectionType: String.self) { ids in
                if !ids.isEmpty {
                    Button("Copy", systemImage: "doc.on.doc") { copy(ids) }
                    Button("Remove", systemImage: "minus.circle", role: .destructive) { remove(ids) }
                }
            }
            .onDeleteCommand { remove(selection) }
            .overlay {
                if current.entries.isEmpty {
                    EmptyState("No Entries", systemImage: "rectangle.connected.to.line.below", message: "")
                }
            }

            HStack(spacing: Theme.Spacing.s) {
                Button("Remove", systemImage: "minus") { remove(selection) }.disabled(selection.isEmpty)
                Spacer()
                TextField("Search entries", text: $search, prompt: Text("Search"))
                    .labelsHidden()
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 180)
            }
        }
        .padding(Theme.Spacing.l)
    }

    private func symbol(_ kind: PortGroup.EntryKind?) -> String {
        switch kind {
        case .port: "number"
        case .range: "arrow.left.and.right"
        case .service: "app.connected.to.app.below.fill"
        case nil: "questionmark"
        }
    }

    /// The ports an entry stands for, with the protocol when it names one.
    private func covers(_ entry: String) -> String {
        let items = PortGroup.items(for: entry)
        let text = items.prefix(4).map { item -> String in
            let ports = item.low == item.high ? "\(item.low)" : "\(item.low) to \(item.high)"
            return item.transport == .any ? ports : "\(ports) \(item.transport.title)"
        }.joined(separator: ", ")
        return items.count > 4 ? text + " and \(items.count - 4) more" : text
    }

    private func commitName() {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard var g = model.portGroups.first(where: { $0.id == group.id }) else { return }
        if trimmed.isEmpty { name = g.name; return }
        g.name = trimmed
        model.updatePortGroup(g)
    }

    private func change(_ transform: ([String]) -> [String]) {
        guard var g = model.portGroups.first(where: { $0.id == group.id }) else { return }
        g.entries = transform(g.entries)
        model.updatePortGroup(g)
    }

    private func add(_ text: String) {
        let parts = text.split(whereSeparator: { $0.isNewline || $0 == "," || $0 == ";" || $0.isWhitespace }).map(String.init)
        let valid = parts.filter(PortGroup.isValid)
        rejected = parts.filter { !PortGroup.isValid($0) }
        change { $0 + valid }
        // What could not be read stays in the field to be corrected.
        draft = text == draft ? rejected.joined(separator: " ") : draft
    }

    private func replace(_ old: String, with new: String) -> Bool {
        guard PortGroup.isValid(new) else {
            rejected = [new]
            return false
        }
        rejected = []
        change { $0.map { $0 == old ? new : $0 } }
        return true
    }

    private func remove(_ ids: Set<String>) {
        change { $0.filter { !ids.contains($0) } }
        selection.subtract(ids)
    }

    private func copy(_ ids: Set<String>) {
        let lines = (model.portGroups.first { $0.id == group.id }?.entries ?? []).filter(ids.contains)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(lines.joined(separator: "\n"), forType: .string)
    }
}


/// The catalog of named services, searchable by name or port; a click adds the service to the group.
private struct PortCatalogPicker: View {
    let onPick: (String) -> Void
    @State private var search = ""

    private var matches: [(name: String, ports: [UInt16])] {
        let q = search.trimmingCharacters(in: .whitespaces).lowercased()
        return PortServices.catalog.filter { q.isEmpty || $0.name.contains(q) || $0.ports.contains { String($0) == q } }
    }

    var body: some View {
        VStack(spacing: Theme.Spacing.s) {
            TextField("Search services", text: $search, prompt: Text("Name or port"))
                .labelsHidden().textFieldStyle(.roundedBorder)
            List(matches, id: \.name) { service in
                Button { onPick(service.name) } label: {
                    HStack {
                        Text(service.name)
                        Spacer()
                        Text(service.ports.map(String.init).joined(separator: ", ")).foregroundStyle(.secondary).tabularNumbers().lineLimit(1)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
        }
        .padding(Theme.Spacing.m)
        .frame(width: 340, height: 360)
    }
}
