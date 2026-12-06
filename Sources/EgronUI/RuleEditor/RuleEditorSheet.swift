import SwiftUI
import EgronCore

/// Create or edit a rule on a local `RuleDraft`; nothing touches the rule store until Save (`commitRuleEditor`).
struct RuleEditorSheet: View {
    @Environment(AppModel.self) private var model
    @State private var draft: RuleDraft
    @State private var showAppGroups = false
    @State private var namingGroup = false
    @State private var newGroupName = ""
    /// Profile switches for the chosen rule group, applied on save: profile id to on or off.
    @State private var profileChanges: [UUID: Bool] = [:]
    @State private var showAppPicker = false
    private let request: RuleEditorRequest

    init(request: RuleEditorRequest) {
        self.request = request
        _draft = State(initialValue: RuleDraft(rule: request.rule))
    }


    var body: some View {
        let now = Date()
        let built = draft.build(now: now)
        let errors = problems(built)
        VStack(spacing: 0) {
            header
            Form {
                actionSection
                applicationSection
                connectionSection
                geoSection
                extrasSection
                lifetimeSection
                organisationSection
                if !errors.isEmpty { problemsSection(errors) }
            }
            .formStyle(.grouped)
            summaryBar(built)
            Divider()
            buttons(built: built, hasProblems: !errors.isEmpty)
        }
        .frame(minWidth: 560, idealWidth: 620, minHeight: 560, idealHeight: 760)
        // On the whole editor: both buttons that open it must work, whichever sections are showing.
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            Text(request.title).font(.title2.weight(.semibold))
            if let context = request.context { Label(context, systemImage: "network").font(.callout).foregroundStyle(.secondary) }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding([.horizontal, .top], Theme.Spacing.xl)
        .padding(.bottom, Theme.Spacing.xs)
    }

    private var actionSection: some View {
        Section {
            Picker("Action", selection: $draft.action) {
                Label("Allow", systemImage: RuleAction.allow.symbolName).tag(RuleAction.allow)
                Label("Deny", systemImage: RuleAction.deny.symbolName).tag(RuleAction.deny)
                Label("Ask", systemImage: RuleAction.ask.symbolName).tag(RuleAction.ask)
                Label("Continue", systemImage: RuleAction.pass.symbolName).tag(RuleAction.pass)
            }
            .pickerStyle(.segmented)
            
            Text(actionHint).font(.caption).foregroundStyle(.secondary)
        }
    }

    /// What else a matching connection sets off.
    private var extrasSection: some View {
        Section("Also") {
            Toggle("Show alert", isOn: $draft.extras.alert)
            Toggle("Save packet capture", isOn: $draft.extras.capture)
            Picker("Add server to", selection: $draft.extras.hostGroupID) {
                Text("No host group").tag(UUID?.none)
                ForEach(model.hostGroups.filter { $0.kind == .group }) { Text($0.name).tag(Optional($0.id)) }
            }
            Picker("Add application to", selection: $draft.extras.appGroupID) {
                Text("No application group").tag(UUID?.none)
                ForEach(model.appGroups) { Text($0.name).tag(Optional($0.id)) }
            }
        }
    }

    private var actionHint: String {
        switch draft.action {
        case .allow: "Matching connections go through."
        case .deny: "Matching connections are blocked."
        case .ask: "Egron asks you each time a matching connection is attempted."
        case .pass: "Decides nothing: the rules after this one are still checked."
        }
    }

    private var applicationSection: some View {
        Section("Application") {
            Picker("Applies to", selection: $draft.appKind) {
                Text("Any App").tag(RuleDraft.AppKind.any)
                Text("One App").tag(RuleDraft.AppKind.app)
                Text("App Group").tag(RuleDraft.AppKind.group)
                Text("Apple Services").tag(RuleDraft.AppKind.appleServices)
            }
            .pickerStyle(.segmented)
            
            .onChange(of: draft.appKind) { _, kind in
                if kind == .group, draft.appGroupID == nil { draft.appGroupID = model.appGroups.first?.id }
                if kind != .app, draft.lifetime == .untilQuit { draft.lifetime = .forever }
            }

            switch draft.appKind {
            case .any:
                EmptyView()
            case .appleServices:
                Text(RuleText.identity(.appleServices, appGroups: [])).font(.caption).foregroundStyle(.secondary)
            case .app:
                LabeledContent("App") {
                    Button { showAppPicker = true } label: { appButtonLabel }
                        .popover(isPresented: $showAppPicker, arrowEdge: .bottom) {
                            AppPickerPopover { candidate in
                                let ref = candidate.ref()
                                draft.appRef = ref
                                draft.identifyBy = ref.identifyBy
                                showAppPicker = false
                            }
                            .environment(model)
                        }
                        
                }
                if let ref = draft.appRef { identityControls(ref) }
            case .group:
                if !model.appGroups.isEmpty {
                    Picker("Group", selection: $draft.appGroupID) {
                        if draft.appGroupID == nil { Text("Choose…").tag(UUID?.none) }
                        ForEach(model.appGroups) { g in Text("\(g.name) (\(g.members.count))").tag(UUID?.some(g.id)) }
                    }
                }
                LabeledContent("Application groups") {
                    Button(model.appGroups.isEmpty ? "New App Group…" : "Manage…") { showAppGroups = true }
                }
            }
        }
        .sheet(isPresented: $showAppGroups, onDismiss: chooseAppGroup) { ApplicationGroupsSheet().environment(model) }
    }

    /// After the groups sheet: keeps the choice if it still exists, else takes the newest group.
    private func chooseAppGroup() {
        if !model.appGroups.contains(where: { $0.id == draft.appGroupID }) { draft.appGroupID = model.appGroups.last?.id }
    }

    @ViewBuilder private var appButtonLabel: some View {
        if let ref = draft.appRef {
            HStack(spacing: Theme.Spacing.s) {
                AppIconTile(ref: ref, size: 18)
                Text(ref.name)
                Image(systemName: "chevron.up.chevron.down").font(.caption2).foregroundStyle(.secondary)
            }
        } else {
            HStack(spacing: Theme.Spacing.xs) {
                Text("Choose…")
                Image(systemName: "chevron.up.chevron.down").font(.caption2).foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder
    private func identityControls(_ ref: AppRef) -> some View {
        if ref.bundleID != nil {
            Picker("Identify by", selection: $draft.identifyBy) {
                Text("Code signature").tag(IdentifyBy.signature)
                Text("Executable path").tag(IdentifyBy.path)
            }
            .pickerStyle(.radioGroup)
            
            Text(draft.identifyBy == .signature
                 ? "Recommended. Keeps working after updates and when the app is moved."
                 : "For unsigned tools. Egron asks again if the file changes or moves.")
                .font(.caption).foregroundStyle(.secondary)
        } else {
            LabeledContent("Identify by", value: "Executable path")
            Text("This tool has no bundle identifier, so it is matched by its file path.").font(.caption).foregroundStyle(.secondary)
        }
        if let path = ref.path {
            LabeledContent("Path") { Text(path).font(.egMonoSmall).lineLimit(2).truncationMode(.middle).textSelection(.enabled) }
        }
        if ref.bundleID == nil || draft.identifyBy == .path {
            Toggle("Allow updates at this path", isOn: $draft.allowUpdatesAtPath)
            Text("When off, the rule applies only to the program as it is now. If the file is replaced, the rule stops applying and Egron asks again.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    private var connectionSection: some View {
        Section("Connection") {
            Picker("Direction", selection: $draft.direction) {
                ForEach(DirectionMatcher.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)
            

            Picker("Server", selection: $draft.serverKind) {
                Text("Any").tag(RuleDraft.ServerKind.any)
                Text("Domain").tag(RuleDraft.ServerKind.domain)
                Text("Host").tag(RuleDraft.ServerKind.host)
                Text("IP / Range").tag(RuleDraft.ServerKind.address)
                Text("Group").tag(RuleDraft.ServerKind.group)
            }
            .pickerStyle(.segmented)
            
            if draft.serverKind == .group {
                Picker("Object", selection: $draft.hostGroupID) {
                    Text("None").tag(UUID?.none)
                    ForEach(model.hostGroups) { Text("\($0.name) (\($0.kind.title.lowercased()))").tag(Optional($0.id)) }
                }
                } else if draft.serverKind != .any {
                TextField("Server value", text: $draft.serverText, prompt: Text(serverPrompt))
                    .font(.egMono)
                    .autocorrectionDisabled()
                    
                Text(serverHint).font(.caption).foregroundStyle(.secondary)
            }

            Picker("Port", selection: $draft.portKind) {
                Text("Any").tag(RuleDraft.PortKind.any)
                Text("One Port").tag(RuleDraft.PortKind.single)
                Text("Range").tag(RuleDraft.PortKind.range)
                Text("Group").tag(RuleDraft.PortKind.group)
            }
            .pickerStyle(.segmented)
            
            switch draft.portKind {
            case .any: EmptyView()
            case .single:
                LabeledContent("Port number") {
                    TextField("Port", text: $draft.portText, prompt: Text("443")).labelsHidden()
                        .multilineTextAlignment(.trailing).frame(width: 90).tabularNumbers()
                }
            case .range:
                LabeledContent("Port range") {
                    HStack {
                        TextField("From", text: $draft.portText, prompt: Text("8000")).labelsHidden()
                            .multilineTextAlignment(.trailing).frame(width: 80).tabularNumbers()
                        Text("to").foregroundStyle(.secondary)
                        TextField("To", text: $draft.portEndText, prompt: Text("8100")).labelsHidden()
                            .multilineTextAlignment(.trailing).frame(width: 80).tabularNumbers()
                    }
                    
                }
            case .group:
                Picker("Port group", selection: $draft.portGroupID) {
                    Text("None").tag(UUID?.none)
                    ForEach(model.portGroups) { Text($0.name).tag(Optional($0.id)) }
                }
            }

            Picker("Protocol", selection: $draft.transport) {
                ForEach(TransportMatcher.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)
            

            Picker("Interface", selection: $draft.interfaceKind) {
                Text("Any").tag(RuleDraft.InterfaceKind.any)
                Text("Type").tag(RuleDraft.InterfaceKind.kind)
                Text("Name").tag(RuleDraft.InterfaceKind.named)
            }
            .pickerStyle(.segmented)
            
            switch draft.interfaceKind {
            case .any: EmptyView()
            case .kind:
                Picker("Interface type", selection: $draft.interfaceType) {
                    ForEach(NetworkInterface.Kind.allKinds, id: \.self) { Text($0.displayTitle).tag($0) }
                }
                
            case .named:
                HStack {
                    TextField("Interface name", text: $draft.interfaceName, prompt: Text("en0")).font(.egMono)
                        .autocorrectionDisabled()
                    Menu("Choose") {
                        let resolver = InterfaceResolver()
                        ForEach(CaptureSpec.systemInterfaces(), id: \.self) { name in
                            let interface = resolver.interface(named: name)
                            Button(interface.displayName) { draft.interfaceName = name }
                        }
                    }
                    .fixedSize()
                }
            }
        }
    }

    private var serverPrompt: String {
        switch draft.serverKind {
        case .any, .group: ""
        case .domain: "slack.com"
        case .host: "wss-primary.slack.com"
        case .address: "203.0.113.0/24"
        }
    }

    /// Geographic scope of the rule, decided by the country database.
    private var geoSection: some View {
        Section("Location") {
            Picker("Applies to", selection: $draft.geoKind) {
                Text("Any country").tag(RuleDraft.GeoKind.any)
                Text("These countries").tag(RuleDraft.GeoKind.countries)
                Text("Every country except").tag(RuleDraft.GeoKind.except)
            }
            .pickerStyle(.segmented)

            if draft.geoKind != .any {
                CountryPicker(selected: draft.geoCodes) { draft.toggleCountry($0) }
            }
        }
    }

    private var serverHint: String {
        switch draft.serverKind {
        case .any, .group: ""
        case .domain: "Matches the domain and every subdomain, for example slack.com and files.slack.com."
        case .host: "Matches this exact host name only."
        case .address: "An IPv4 or IPv6 address, or a range in CIDR form such as 10.0.0.0/8."
        }
    }

    private var lifetimeSection: some View {
        Section("Lifetime") {
            Picker("Keep", selection: $draft.lifetime) {
                Text("Forever").tag(RuleDraft.LifetimeChoice.forever)
                Text("Until \(draft.appRef.map(\.name) ?? "the App") Quits").tag(RuleDraft.LifetimeChoice.untilQuit)
                    .disabled(draft.appKind != .app)
                Text("Until Logout").tag(RuleDraft.LifetimeChoice.untilLogout)
                Text("Until Restart").tag(RuleDraft.LifetimeChoice.untilRestart)
                ForEach(AlertDecision.Remember.allCases.filter { $0.duration != nil }, id: \.self) {
                    Text("For \($0.title)").tag(RuleDraft.LifetimeChoice.duration($0))
                }
                Text("Until a Date…").tag(RuleDraft.LifetimeChoice.until)
            }
            
            if draft.lifetime == .until {
                DatePicker("Expires", selection: $draft.untilDate, in: Date()..., displayedComponents: [.date, .hourAndMinute])
                    
            }
            if draft.appKind != .app {
                Text("“Until the app quits” is available for a rule about one specific app.").font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private var organisationSection: some View {
        Section("Organisation") {
            Picker("Group", selection: $draft.groupID) {
                ForEach(model.groups) { g in
                    Label { Text(g.name) } icon: { Image(systemName: "circle.fill").foregroundStyle(Theme.color(for: g.color)) }.tag(g.id)
                }
            }
            .onChange(of: draft.groupID) { profileChanges = [:] }
            .alert("New Rule Group", isPresented: $namingGroup) {
                TextField("Name", text: $newGroupName)
                Button("Create") { createGroup() }
                Button("Cancel", role: .cancel) {}
            }
            
            LabeledContent("New group") {
                Button("New Group…") { newGroupName = ""; namingGroup = true }
            }
            if let group = model.group(id: draft.groupID) {
                LabeledContent("Profiles with this group") { profilesMenu(group) }
            }
            TextField("Name", text: $draft.name, prompt: Text(namePlaceholder))
            TextField("Notes", text: $draft.notes, axis: .vertical).lineLimit(2...5)
            Toggle("Enabled", isOn: $draft.isEnabled)
            Toggle("Priority rule", isOn: $draft.isPriority).disabled(model.isTopToBottom)
            Text("Decides before every rule that isn’t a priority rule, and before blocklists.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    private func isGroupOn(_ group: RuleGroup, in profile: Profile) -> Bool {
        profileChanges[profile.id] ?? profile.enabledGroupIDs.contains(group.id)
    }

    private func profilesMenu(_ group: RuleGroup) -> some View {
        let on = model.profiles.filter { isGroupOn(group, in: $0) }
        let title = on.count == model.profiles.count ? "All profiles" : (on.isEmpty ? "No profiles" : on.map(\.name).joined(separator: ", "))
        return Menu(title) {
            ForEach(model.profiles) { profile in
                // Profiles may share a name, so the one in use is named as such.
                Toggle(profile.id == model.activeProfileID ? "\(profile.name) (active)" : profile.name,
                       isOn: Binding(get: { isGroupOn(group, in: profile) }, set: { profileChanges[profile.id] = $0 }))
            }
        }
        .fixedSize()
    }

    private func createGroup() {
        let name = newGroupName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { return }
        draft.groupID = model.addGroup(name: name, color: model.nextGroupColor).id
    }

    private var namePlaceholder: String {
        let generated = draft.generatedTitle(appGroups: model.appGroups)
        return generated.isEmpty ? "Optional" : generated
    }

    private func problemsSection(_ errors: [String]) -> some View {
        Section {
            ForEach(errors, id: \.self) { message in
                Label(message, systemImage: "exclamationmark.triangle.fill").foregroundStyle(Theme.denied).font(.callout)
            }
        }
        .accessibilityLabel("Problems")
    }

    private func problems(_ built: Result<Rule, DraftErrors>) -> [String] {
        switch built {
        case .failure(let e): e.messages
        case .success(let rule): model.validate(rule)
        }
    }

    private func summaryBar(_ built: Result<Rule, DraftErrors>) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            switch built {
            case .success(let rule):
                Text(RuleSentence.make(rule, appGroups: model.appGroups, lifetimePhrase: draft.lifetimePhrase))
                    .font(.callout.weight(.semibold)).fixedSize(horizontal: false, vertical: true)
                Text(model.explanation(for: rule)).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            case .failure:
                Text("Complete the fields above to see what this rule does.").font(.callout).foregroundStyle(.secondary)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(Theme.Spacing.m)
        .background(Theme.accent.opacity(0.1), in: RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
        .padding(.horizontal, Theme.Spacing.xl).padding(.vertical, Theme.Spacing.s)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Rule summary")
    }

    private func buttons(built: Result<Rule, DraftErrors>, hasProblems: Bool) -> some View {
        HStack {
            Spacer()
            Button("Cancel", role: .cancel) { model.dismissRuleEditor() }.keyboardShortcut(.cancelAction)
            Button(request.isNew ? "Create Rule" : "Save") { save(built) }
                .keyboardShortcut(.defaultAction)
                .buttonStyle(.borderedProminent)
                .disabled(hasProblems)
        }
        .padding(Theme.Spacing.l)
    }

    private func save(_ built: Result<Rule, DraftErrors>) {
        guard case .success(var rule) = built, model.validate(rule).isEmpty else { return }
        if !request.isNew, let current = model.rule(id: rule.id) {
            // The sheet may have been open for a while: keep the live statistics, not the snapshot's.
            rule.matchCount = current.matchCount
            rule.lastMatchedAt = current.lastMatchedAt
            if current.groupID != rule.groupID {
                rule.sortOrder = (model.rules.filter { $0.groupID == rule.groupID }.map(\.sortOrder).max() ?? -1) + 1
            }
        }
        // Keep everything else about the request (the alert it came from), only the rule changes.
        for (profileID, isOn) in profileChanges { model.setGroup(rule.groupID, enabled: isOn, in: profileID) }
        var committed = request
        committed.rule = rule
        model.commitRuleEditor(committed)
    }
}

private struct RuleEditorPreviewHost: View {
    @Environment(AppModel.self) private var model
    var body: some View {
        if let request = model.ruleEditorRequest {
            RuleEditorSheet(request: request)
        } else {
            ProgressView().onAppear { model.presentNewRuleEditor() }
        }
    }
}

#Preview("Rule editor") {
    RuleEditorPreviewHost().environment(AppModel.preview)
}
