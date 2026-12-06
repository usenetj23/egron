import SwiftUI
import AppKit
import EgronCore

/// The system hosts file as profiles: one is switched on, Apply writes it. Writing asks for the administrator password.
struct HostsScreen: View {
    @Environment(AppModel.self) private var model
    @State private var selection: Selection? = .system
    @State private var pendingDelete: HostsProfile?

    enum Selection: Hashable { case system, profile(UUID) }

    var body: some View {
        HStack(spacing: 0) {
            sidebar.frame(width: 260)
            Divider()
            detail.frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .navigationTitle(Route.hosts.title)
        .navigationSubtitle(subtitle)
        .toolbar {
            ToolbarItemGroup {
                if model.hostsOriginal != nil {
                    Button("Restore Original", systemImage: "arrow.uturn.backward") { Task { await model.applyHosts(restoringOriginal: true) } }
                        .disabled(model.hostsApplying)
                        .help("Write back the hosts file Egron found before its first change")
                }
                Button("Apply", systemImage: "checkmark.circle") { Task { await model.applyHosts() } }
                    .disabled(model.activeHostsProfile == nil || model.hostsApplying || model.hostsAreApplied)
                    .help("Write the profile that is on to /etc/hosts")
            }
        }
        .confirmationDialog(pendingDelete.map { "Delete “\($0.name)”?" } ?? "",
                            isPresented: Binding(get: { pendingDelete != nil }, set: { if !$0 { pendingDelete = nil } }),
                            titleVisibility: .visible, presenting: pendingDelete) { profile in
            Button("Delete Profile", role: .destructive) {
                model.deleteHostsProfile(profile.id)
                selection = .system
            }
            Button("Cancel", role: .cancel) {}
        } message: { _ in Text("This can’t be undone.") }
    }

    private var subtitle: String {
        guard let active = model.activeHostsProfile else { return "No profile is on" }
        return model.hostsAreApplied ? "“\(active.name)” is applied" : "“\(active.name)” is on, not applied yet"
    }

    private var sidebar: some View {
        VStack(spacing: 0) {
            List(selection: $selection) {
                Label("System Hosts", systemImage: "doc.text").tag(Selection.system)
                Section("Profiles") {
                    ForEach(model.hostsProfiles) { profile in
                        HStack {
                            Text(profile.name).lineLimit(1)
                            Spacer()
                            Toggle("On", isOn: Binding(get: { profile.isEnabled }, set: { model.setHostsProfileOn(profile.id, $0) }))
                                .labelsHidden().toggleStyle(.switch).controlSize(.small)
                        }
                        .tag(Selection.profile(profile.id))
                    }
                }
            }
            Divider()
            HStack(spacing: Theme.Spacing.xs) {
                Menu {
                    Button("New Profile", systemImage: "plus") { newProfile() }
                    Button("New from System Hosts", systemImage: "doc.on.doc") { newProfile(content: model.systemHostsText()) }
                    Button("Import from HostSwitch…", systemImage: "square.and.arrow.down") { importHostSwitch() }
                } label: { Image(systemName: "plus") }
                    .menuStyle(.borderlessButton).fixedSize()
                    .help("New Profile").accessibilityLabel("New profile")
                Button { if case .profile(let id) = selection { pendingDelete = model.hostsProfiles.first { $0.id == id } } } label: { Image(systemName: "minus") }
                    .help("Delete Profile").accessibilityLabel("Delete selected profile")
                    .disabled({ if case .profile = selection { false } else { true } }())
                Spacer()
            }
            .buttonStyle(.borderless)
            .padding(Theme.Spacing.s)
        }
    }

    @ViewBuilder private var detail: some View {
        switch selection {
        case .profile(let id):
            if let profile = model.hostsProfiles.first(where: { $0.id == id }) {
                HostsEditor(profile: profile).id(profile.id)
            } else {
                EmptyState("No Profile Selected", systemImage: "doc.text", message: "")
            }
        default:
            SystemHostsView().id(model.hostsRevision)
        }
    }

    private func newProfile(content: String = "") {
        let names = Set(model.hostsProfiles.map(\.name))
        var name = "New Profile", n = 2
        while names.contains(name) { name = "New Profile \(n)"; n += 1 }
        if let profile = model.addHostsProfile(name: name, content: content) { selection = .profile(profile.id) }
    }

    private func importHostSwitch() {
        let panel = NSOpenPanel()
        panel.title = "Import from HostSwitch"
        panel.message = "Choose the profiles.json of HostSwitch."
        panel.allowedContentTypes = [.json]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.directoryURL = URL(fileURLWithPath: NSHomeDirectory() + "/Library/Application Support/dev.hostswitch.app")
        guard panel.runModal() == .OK, let url = panel.url else { return }
        model.importHostSwitch(from: url)
    }
}

/// What /etc/hosts holds now, read only.
private struct SystemHostsView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        ScrollView {
            Text(model.systemHostsText()).font(.egMono).textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading).padding(Theme.Spacing.l)
        }
    }
}

/// One profile's text, saved with Save or Command-S, with what is wrong with it listed above.
private struct HostsEditor: View {
    @Environment(AppModel.self) private var model
    let profile: HostsProfile
    @State private var name: String
    @State private var text: String
    @FocusState private var nameFocused: Bool

    init(profile: HostsProfile) {
        self.profile = profile
        _name = State(initialValue: profile.name)
        _text = State(initialValue: profile.content)
    }

    private var stored: HostsProfile { model.hostsProfiles.first { $0.id == profile.id } ?? profile }
    private var report: HostsFile.Report { HostsFile.analyze(text) }
    private var isChanged: Bool { text != stored.content }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                TextField("Name", text: $name).textFieldStyle(.roundedBorder).font(.title3.weight(.semibold))
                    .focused($nameFocused).onSubmit(commitName)
                Button("Save", systemImage: "square.and.arrow.down") { save() }
                    .keyboardShortcut("s", modifiers: .command)
                    .disabled(!isChanged || !report.isWritable)
            }
            .padding(Theme.Spacing.m)
            findings
            TextEditor(text: $text)
                .font(.egMono)
                .autocorrectionDisabled()
        }
        .onChange(of: nameFocused) { if !nameFocused { commitName() } }
        .onDisappear { commitName() }
    }

    @ViewBuilder private var findings: some View {
        let report = report
        if !report.mixedPublic.isEmpty || !report.problems.isEmpty {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                if !report.mixedPublic.isEmpty {
                    Label("Private and public addresses are mixed: \(report.mixedPublic.prefix(4).joined(separator: ", "))",
                          systemImage: "exclamationmark.triangle")
                }
                ForEach(Array(report.problems.prefix(4)), id: \.self) { problem in
                    Text(problem.line == 0 ? problem.text : "Line \(problem.line): \(problem.text)")
                }
                if report.problems.count > 4 { Text("and \(report.problems.count - 4) more") }
            }
            .font(.callout).foregroundStyle(Theme.attention)
            .frame(maxWidth: .infinity, alignment: .leading).padding(Theme.Spacing.m)
            .background(Theme.attention.opacity(0.12))
        }
    }

    private func save() {
        var updated = stored
        updated.content = text
        model.updateHostsProfile(updated)
    }

    private func commitName() {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { name = stored.name; return }
        var updated = stored
        updated.name = trimmed
        model.updateHostsProfile(updated)
    }
}
