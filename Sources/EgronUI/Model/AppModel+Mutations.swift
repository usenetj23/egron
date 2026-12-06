import Foundation
import AppKit
import EgronCore

extension AppModel {
    // MARK: - Plumbing

    public func pushConfiguration() {
        let config = engineConfiguration
        scheduleVerdictReevaluation()
        watchUntilQuitApps()
        auditRules()
        refreshSinkholeIfNeeded()
        guard let backend else { return }
        Task { await backend.apply(configuration: config) }
    }

    func fail(_ title: String, _ message: String) { lastError = ModelError(title: title, message: message) }

    // MARK: - Mode, filter, profile

    public func setMode(_ newMode: OperatingMode, by origin: ChangeOrigin = .app) {
        guard newMode != mode || origin == .app else { return }
        guard permitsChange(by: origin) else { return }
        mode = newMode
        persist(.setting(StoreKey.mode, newMode.rawValue))
        pushConfiguration()
    }

    public func setFilterEnabled(_ enabled: Bool, by origin: ChangeOrigin = .app) {
        guard permitsChange(by: origin, raisesProtection: enabled) else { return }
        filterEnabled = enabled
        persist(.setting(StoreKey.filterEnabled, enabled ? "1" : "0"))
        let config = engineConfiguration
        scheduleVerdictReevaluation()
        guard let backend else { return }
        Task { await backend.setEnabled(enabled); await backend.apply(configuration: config) }
    }

    /// IDS mode: the engine keeps evaluating connections and recording which rule matches, but
    /// every connection is allowed. The catch-all deny rule then acts as a detector, not a wall.
    public func setMonitorOnly(_ enabled: Bool) {
        monitorOnly = enabled
        persist(.setting(StoreKey.monitorOnly, enabled ? "1" : "0"))
        pushConfiguration()
    }

    public func switchProfile(_ id: UUID) {
        guard let p = profiles.first(where: { $0.id == id }) else { return }
        activeProfileID = id
        mode = p.mode
        persist(.setting(StoreKey.activeProfileID, id.uuidString))
        persist(.setting(StoreKey.mode, p.mode.rawValue))
        pushConfiguration()
    }

    /// Activates the matching profile, or the fallback, when automatic switching is on. The first report (at launch)
    /// only activates a profile that names the network, so the user's chosen profile survives a relaunch.
    public func networkChanged(_ context: NetworkContext) {
        let isFirst = !networkReported
        let isChange = context != network
        networkReported = true
        network = context
        // A new network often means a new place; the first report comes as the locator starts, which reads anyway.
        if isChange, !isFirst { homeLocator?.refresh() }
        if isChange { networkChangedForSpoofDetection() }
        guard settings.switchProfilesAutomatically, isFirst || isChange else { return }
        let target = isFirst ? profiles.sorted { $0.sortOrder < $1.sortOrder }.first { $0.matches(context) }
                             : ProfileSwitcher.select(from: profiles, for: context)
        guard let p = target, p.id != activeProfileID else { return }
        switchProfile(p.id)
    }

    // MARK: - Rules

    public func validate(_ rule: Rule) -> [String] { RuleValidator.validate(rule) }

    /// Adds a rule at the end of its group. Returns `nil` and sets `lastError` if it is invalid.
    @discardableResult
    public func addRule(_ rule: Rule) -> Rule? {
        if let issue = validate(rule).first { fail("Can’t create the rule", issue); return nil }
        var r = rule
        r.sortOrder = (rules.filter { $0.groupID == r.groupID }.map(\.sortOrder).max() ?? -1) + 1
        rules.append(r)
        persist(.rules([r]))
        pushConfiguration()
        return r
    }

    /// Adds a "block everything nothing else allows" rule to the default group: deny, any app,
    /// any server, any port, both directions. Rule precedence never depends on order, so this
    /// only catches what no earlier rule allows — the Stormshield-style "block all at the end".
    @discardableResult
    public func addCatchAllRule() -> Rule? {
        guard let g = defaultGroup else {
            fail("No rule group", "Create a rule group before adding a catch-all rule.")
            return nil
        }
        let condition = RuleCondition(app: .any, server: .any, port: .any, transport: .any, direction: .both)
        return addRule(Rule(name: "Catch-All",
                            notes: "Blocks everything no earlier rule allows. Add specific allow rules above this one.",
                            action: .deny, condition: condition, groupID: g.id))
    }

    public func updateRule(_ rule: Rule) {
        guard let i = rules.firstIndex(where: { $0.id == rule.id }) else { return }
        if let issue = validate(rule).first { fail("Can’t save the rule", issue); return }
        // Saving is a change to the rule itself — the "Modified" smart list keys off this.
        var updated = rule
        updated.modifiedAt = Date()
        rules[i] = updated
        persist(.rules([updated]))
        pushConfiguration()
    }

    @discardableResult
    public func deleteRule(_ id: UUID) -> Bool {
        guard rule(id: id) != nil else { return false }
        rules.removeAll { $0.id == id }
        if selectedRuleID == id { selectedRuleID = nil }
        persist(.deleteRules([id]))
        pushConfiguration()
        return true
    }

    @discardableResult
    public func duplicateRule(_ id: UUID) -> Rule? {
        guard var r = rule(id: id) else { return nil }
        r.id = UUID(); r.matchCount = 0; r.lastMatchedAt = nil; r.modifiedAt = nil; r.createdAt = Date()
        if !r.name.isEmpty { r.name += " copy" }
        return addRule(r)
    }

    public func toggleRule(_ id: UUID) {
        guard let i = rules.firstIndex(where: { $0.id == id }) else { return }
        rules[i].isEnabled.toggle()
        rules[i].modifiedAt = Date()
        persist(.rules([rules[i]]))
        pushConfiguration()
    }

    public func setRuleEnabled(_ id: UUID, _ enabled: Bool) {
        guard let i = rules.firstIndex(where: { $0.id == id }), rules[i].isEnabled != enabled else { return }
        toggleRule(id)
    }

    /// Moves a rule out of the review queue: the user has looked at it, so it is no longer auto-made.
    public func approveRule(_ id: UUID) {
        guard let i = rules.firstIndex(where: { $0.id == id }), rules[i].isUnapproved else { return }
        rules[i].isUnapproved = false
        persist(.rules([rules[i]]))
    }

    /// Approves every rule in the review queue in one go.
    public func approveAllUnapproved() {
        let ids = rules.filter(\.isUnapproved).map(\.id)
        guard !ids.isEmpty else { return }
        for id in ids { approveRule(id) }
    }

    public func setRuleAction(_ id: UUID, _ action: RuleAction) {
        guard var r = rule(id: id) else { return }
        r.action = action
        updateRule(r)
    }

    /// Reorders rules inside a group. Order is display-only; precedence never depends on it.
    public func moveRules(in group: RuleGroup, fromOffsets: IndexSet, toOffset: Int) {
        var ordered = rules(in: group)
        ordered.move(fromOffsets: fromOffsets, toOffset: toOffset)
        for (i, r) in ordered.enumerated() { if let idx = rules.firstIndex(where: { $0.id == r.id }) { rules[idx].sortOrder = i } }
        persist(.rules(ordered.compactMap { rule(id: $0.id) }))
    }

    public func moveRule(_ id: UUID, toGroup groupID: UUID) {
        guard var r = rule(id: id), group(id: groupID) != nil, r.groupID != groupID else { return }
        r.groupID = groupID
        r.sortOrder = (rules.filter { $0.groupID == groupID }.map(\.sortOrder).max() ?? -1) + 1
        updateRule(r)
    }

    /// Updates the rule previously created for the same app, host and port, or creates one in "My Rules".
    @discardableResult
    public func setDecision(_ action: RuleAction, for c: Connection) -> Rule? {
        let ref = c.app.ref()
        let server: ServerMatcher = c.endpoint.host.map { .host($0) } ?? CIDR(c.endpoint.ip).map { .cidr($0) } ?? .any
        let cond = RuleCondition(app: .app(ref), server: server, port: .single(c.servicePort), transport: .any,
                                 direction: c.direction == .incoming ? .incoming : .outgoing)
        let stored: Rule
        if var existing = rules.first(where: { $0.condition == cond && $0.lifetime == .forever && $0.action != .pass }) {
            existing.action = action
            updateRule(existing)
            stored = existing
        } else {
            guard let g = defaultGroup else { fail("No rule group", "Create a rule group first."); return nil }
            guard let added = addRule(Rule(action: action, condition: cond, groupID: g.id)) else { return nil }
            stored = added
        }
        ensureDecides(stored, for: ConnectionRequest(app: c.app, endpoint: c.endpoint, direction: c.direction, interface: c.interface))
        reevaluateVerdictNow(ofFlow: c.id)
        return stored
    }

    // MARK: - Rule groups

    /// A color no rule group uses yet, else the next one in turn.
    var nextGroupColor: GroupColor {
        let used = Set(groups.map(\.color))
        return GroupColor.allCases.first { !used.contains($0) } ?? GroupColor.allCases[groups.count % GroupColor.allCases.count]
    }

    @discardableResult
    public func addGroup(name: String, color: GroupColor = .blue) -> RuleGroup {
        let g = RuleGroup(name: name, color: color, sortOrder: (groups.map(\.sortOrder).max() ?? -1) + 1)
        groups.append(g)
        persist(.groups([g]))
        // Enable the new group in the active profile so its rules take effect.
        if var p = activeProfile { p.enabledGroupIDs.insert(g.id); updateProfile(p) }
        return g
    }

    public func updateGroup(_ group: RuleGroup) {
        guard let i = groups.firstIndex(where: { $0.id == group.id }) else { return }
        groups[i] = group
        persist(.groups([group]))
        pushConfiguration()
    }

    @discardableResult
    public func deleteGroup(_ id: UUID) -> Bool {
        guard group(id: id) != nil else { return false }
        let doomed = rules.filter { $0.groupID == id }.map(\.id)
        rules.removeAll { $0.groupID == id }
        groups.removeAll { $0.id == id }
        for i in profiles.indices where profiles[i].enabledGroupIDs.remove(id) != nil { persist(.profiles([profiles[i]])) }
        persist(.deleteRules(doomed)); persist(.deleteGroup(id))
        pushConfiguration()
        return true
    }

    // MARK: - Apple Services

    /// True when a built-in Apple Services group, or any rule for Apple services, exists.
    public var hasAppleServices: Bool {
        groups.contains { $0.id == AppleServices.groupID } || rules.contains { $0.condition.app == .appleServices }
    }

    /// Answers the one-time offer an existing user gets: creates the Apple Services group, enabled in every profile.
    public func acceptAppleServicesOffer() {
        appleServicesOfferPending = false
        if !hasAppleServices { insertAppleServices() }
        persist(.setting(StoreKey.appleServicesOffered, "1"))
        pushConfiguration()
    }

    public func declineAppleServicesOffer() {
        appleServicesOfferPending = false
        persist(.setting(StoreKey.appleServicesOffered, "1"))
    }

    func insertAppleServices() {
        let now = clock()
        let next = (groups.map(\.sortOrder).max() ?? -1) + 1
        add(AppleServices.group(sortOrder: next), rules: AppleServices.rules(createdAt: now), enabledIn: Set(profiles.map(\.id)))
        insertAppleICloud(isEnabled: true, enabledIn: Set(profiles.map(\.id)), createdAt: now)
        persist(.setting(StoreKey.appleServicesOffered, "1"))
    }

    /// Replaces the earlier "every background service to any server" rule with the domain rules, where the user
    /// left it as shipped. The new groups are on wherever the old one was.
    func replaceLegacyAppleServices() {
        guard let legacy = rules.first(where: AppleServices.isUntouchedLegacyRule),
              let old = group(id: legacy.groupID) else { return }
        let enabledIn = Set(profiles.filter { $0.enabledGroupIDs.contains(old.id) }.map(\.id))
        let now = clock()
        rules.removeAll { $0.id == legacy.id }
        if selectedRuleID == legacy.id { selectedRuleID = nil }
        persist(.deleteRules([legacy.id]))
        add(old, rules: AppleServices.rules(createdAt: now), enabledIn: [])
        insertAppleICloud(isEnabled: old.isEnabled, enabledIn: enabledIn, createdAt: now)
    }

    /// Reuses a group the user already named "Apple iCloud".
    private func insertAppleICloud(isEnabled: Bool, enabledIn: Set<UUID>, createdAt: Date) {
        let existing = groups.first { $0.id == AppleServices.iCloudGroupID || $0.name == AppleServices.iCloudGroupName }
        var new = AppleServices.iCloudGroup(sortOrder: (groups.map(\.sortOrder).max() ?? -1) + 1)
        new.isEnabled = isEnabled
        add(existing ?? new, rules: AppleServices.iCloudRules(createdAt: createdAt), enabledIn: existing == nil ? enabledIn : [])
    }

    /// Adds `group` if it is missing and every rule it does not already hold.
    private func add(_ group: RuleGroup, rules new: [Rule], enabledIn profileIDs: Set<UUID>) {
        if !groups.contains(where: { $0.id == group.id }) {
            groups.append(group)
            persist(.groups([group]))
        }
        let held = rules.filter { $0.groupID == group.id }
        var next = (held.map(\.sortOrder).max() ?? -1) + 1
        let missing = new.compactMap { rule -> Rule? in
            guard !held.contains(where: { $0.condition == rule.condition }) else { return nil }
            var rule = rule
            rule.groupID = group.id
            rule.sortOrder = next
            next += 1
            return rule
        }
        rules.append(contentsOf: missing)
        persist(.rules(missing))
        for i in profiles.indices where profileIDs.contains(profiles[i].id) {
            profiles[i].enabledGroupIDs.insert(group.id)
            persist(.profiles([profiles[i]]))
        }
    }

    public func setGroupEnabled(_ id: UUID, _ enabled: Bool) {
        guard var g = group(id: id) else { return }
        g.isEnabled = enabled
        updateGroup(g)
    }

    // MARK: - Application groups

    @discardableResult
    public func addAppGroup(name: String, members: [AppRef] = []) -> AppGroup {
        let members = members.map(\.unpinned)
        let g = AppGroup(name: name, members: members)
        appGroups.append(g)
        persist(.appGroups([g]))
        pushConfiguration()
        return g
    }

    public func updateAppGroup(_ group: AppGroup) {
        var group = group
        group.members = group.members.map(\.unpinned)
        guard let i = appGroups.firstIndex(where: { $0.id == group.id }) else { return }
        appGroups[i] = group
        persist(.appGroups([group]))
        pushConfiguration()
    }

    /// Rules targeting the group are deleted with it when `deletingRules` is true; otherwise nothing is deleted
    @discardableResult
    public func deleteAppGroup(_ id: UUID, deletingRules: Bool) -> Bool {
        guard let group = appGroups.first(where: { $0.id == id }) else { return false }
        let targeting = rules(targeting: group)
        if !targeting.isEmpty {
            guard deletingRules else { return false }
            let ids = Set(targeting.map(\.id))
            rules.removeAll { ids.contains($0.id) }
            if let selected = selectedRuleID, ids.contains(selected) { selectedRuleID = nil }
            persist(.deleteRules(Array(ids)))
        }
        appGroups.removeAll { $0.id == id }
        persist(.deleteAppGroup(id))
        pushConfiguration()
        return true
    }

    @discardableResult
    public func setAppWideDecision(_ action: RuleAction, for app: AppIdentity) -> Rule? {
        if var existing = appWideRule(for: app, action: action) {
            existing.action = action
            existing.isEnabled = true
            updateRule(existing)
            return existing
        }
        guard let g = defaultGroup else { fail("No rule group", "Create a rule group first."); return nil }
        let added = addRule(Rule(action: action, condition: appWideCondition(for: app, action: action), groupID: g.id))
        if action == .deny { placeOnTop(added) }
        return added
    }

    // MARK: - Profiles

    @discardableResult
    public func addProfile(name: String) -> Profile {
        let p = Profile(name: name, autoSwitch: false, enabledGroupIDs: Set(groups.filter(\.isEnabled).map(\.id)),
                        enabledBlocklistIDs: Set(blocklists.filter(\.isEnabled).map(\.id)), sortOrder: (profiles.map(\.sortOrder).max() ?? -1) + 1)
        profiles.append(p)
        persist(.profiles([p]))
        return p
    }

    /// Exactly one profile is the fallback: marking this one clears the others; clearing the current fallback is ignored.
    public func updateProfile(_ profile: Profile) {
        guard let i = profiles.firstIndex(where: { $0.id == profile.id }) else { return }
        var p = profile
        if profiles[i].isFallback { p.isFallback = true }
        let modeEdited = profiles[i].mode != p.mode
        profiles[i] = p
        persist(.profiles([p]))
        if p.isFallback {
            for j in profiles.indices where j != i && profiles[j].isFallback {
                profiles[j].isFallback = false
                persist(.profiles([profiles[j]]))
            }
        }
        if p.id == activeProfileID {
            // Only editing the profile's mode changes the operating mode; the menu bar may have set another one.
            if modeEdited { mode = p.mode; persist(.setting(StoreKey.mode, p.mode.rawValue)) }
            pushConfiguration()
        }
    }

    public func deletionBlocker(for profile: Profile) -> String? {
        if profiles.count <= 1 { return "The last profile can’t be deleted." }
        if profile.id == activeProfileID { return "“\(profile.name)” is active. Activate another profile before deleting it." }
        if profile.isFallback { return "“\(profile.name)” is the fallback profile. Make another profile the fallback before deleting it." }
        return nil
    }

    @discardableResult
    public func duplicateProfile(_ id: UUID) -> Profile? {
        guard var p = profiles.first(where: { $0.id == id }) else { return nil }
        p.id = UUID(); p.name += " copy"; p.isFallback = false; p.autoSwitch = false
        p.sortOrder = (profiles.map(\.sortOrder).max() ?? -1) + 1
        profiles.append(p)
        persist(.profiles([p]))
        return p
    }

    @discardableResult
    public func deleteProfile(_ id: UUID) -> Bool {
        guard let profile = profiles.first(where: { $0.id == id }), deletionBlocker(for: profile) == nil else { return false }
        profiles.removeAll { $0.id == id }
        persist(.deleteProfile(id))
        return true
    }

    public func setGroup(_ groupID: UUID, enabled: Bool, in profileID: UUID) {
        guard var p = profiles.first(where: { $0.id == profileID }) else { return }
        if enabled { p.enabledGroupIDs.insert(groupID) } else { p.enabledGroupIDs.remove(groupID) }
        updateProfile(p)
    }

    public func setBlocklist(_ listID: UUID, enabled: Bool, in profileID: UUID) {
        guard var p = profiles.first(where: { $0.id == profileID }) else { return }
        if enabled { p.enabledBlocklistIDs.insert(listID) } else { p.enabledBlocklistIDs.remove(listID) }
        updateProfile(p)
    }

    public func addCurrentNetwork(to profileID: UUID) {
        guard let ssid = network.ssid, var p = profiles.first(where: { $0.id == profileID }), !p.wifiNetworks.contains(ssid) else { return }
        p.wifiNetworks.append(ssid)
        updateProfile(p)
    }

    // MARK: - Blocklists

    public func toggleBlocklist(_ id: UUID) {
        guard let i = blocklists.firstIndex(where: { $0.id == id }) else { return }
        blocklists[i].isEnabled.toggle()
        persist(.blocklist(blocklists[i], withEntries: false))
        pushConfiguration()
    }

    /// Reads the file as data only. Re-importing a file that is already a list replaces its entries.
    @discardableResult
    public func importBlocklist(url: URL) async throws -> Blocklist {
        let name = url.lastPathComponent
        let path = Self.normalizedPath(url.path)
        let parsed = try await Task.detached(priority: .userInitiated) { () throws -> BlocklistParser.Result in
            let values = try url.resourceValues(forKeys: [.fileSizeKey])
            if let size = values.fileSize, size > BlocklistParser.maxBytes { throw CocoaError(.fileReadTooLarge) }
            let data = try Data(contentsOf: url)
            return BlocklistParser.parse(String(decoding: data, as: UTF8.self))
        }.value
        if parsed.isOverLimit {
            throw NSError(domain: "io.egron", code: 4, userInfo: [NSLocalizedDescriptionKey: "“\(name)” has more than \(BlocklistParser.maxEntries.formatted()) entries."])
        }
        guard !parsed.entries.isEmpty else {
            throw NSError(domain: "io.egron", code: 1, userInfo: [NSLocalizedDescriptionKey: "“\(name)” has no valid domains, addresses or ranges."])
        }
        // Looked up after the await so two overlapping imports of one file cannot both create a list.
        if let i = blocklists.firstIndex(where: { if case .imported(let p) = $0.source { Self.normalizedPath(p) == path } else { false } }) {
            blocklists[i].entries = parsed.entries
            blocklists[i].updatedAt = Date()
            blocklists[i].skippedLines = parsed.rejectedLines
            persist(.blocklist(blocklists[i], withEntries: true))
            pushConfiguration()
            return blocklists[i]
        }
        var list = Blocklist(name: name, summary: "A plain-text list you imported. Egron reads it as data only: one domain, address or range per line. Import the file again to refresh the list.",
                             source: .imported(path: path), entries: parsed.entries, updatedAt: Date(),
                             sortOrder: (blocklists.map(\.sortOrder).max() ?? -1) + 1)
        list.skippedLines = parsed.rejectedLines
        blocklists.append(list)
        if var p = activeProfile { p.enabledBlocklistIDs.insert(list.id); updateProfile(p) }
        persist(.blocklist(list, withEntries: true))
        pushConfiguration()
        return list
    }

    private static func normalizedPath(_ path: String) -> String {
        URL(fileURLWithPath: path).resolvingSymlinksInPath().standardizedFileURL.path
    }

    public func exportBlocklist(_ id: UUID, to url: URL) throws {
        guard let list = blocklists.first(where: { $0.id == id }) else {
            throw NSError(domain: "io.egron", code: 2, userInfo: [NSLocalizedDescriptionKey: "The list no longer exists."])
        }
        try (list.entries.map(\.value).joined(separator: "\n") + "\n").write(to: url, atomically: true, encoding: .utf8)
    }

    /// The built-in Known Trackers list cannot be removed, only turned off.
    public func removeBlocklist(_ id: UUID) {
        guard blocklists.first(where: { $0.id == id })?.isBuiltIn != true else { return }
        if blocklists.contains(where: { $0.id == id && $0.feedAuth != nil }) { feedCredentials.removeAPIKey(for: id) }
        blocklists.removeAll { $0.id == id }
        for i in profiles.indices where profiles[i].enabledBlocklistIDs.remove(id) != nil { persist(.profiles([profiles[i]])) }
        if selectedBlocklistID == id { selectedBlocklistID = nil }
        persist(.deleteBlocklist(id))
        pushConfiguration()
    }

    // MARK: - Alerts

    /// Creates the rule the decision implies, unless it is "Once", tells the backend and dequeues the alert and its duplicates.
    public func resolveAlert(_ alert: PendingAlert, decision: AlertDecision) async {
        if answeredTestAlert(alert, decision: decision) { return }
        let answered = alertQueue?.resolve(alert) ?? [alert]
        // Allowing a program that changed since its rules were made moves those rules to the new build. When they
        // now decide the connection as answered, no further rule is needed.
        let repinned = decision.action == .allow ? repinChangedProgramRules(for: alert.app) : []
        let settled = !repinned.isEmpty && evaluate(alert.request).map { $0.action == decision.action && $0.isExplicit } == true
        if !settled, let g = defaultGroup, let rule = decision.makeRule(for: alert, groupID: g.id) {
            // A rule the app made from an alert answer is auto-made, not user-authored; when the setting asks for it,
            // it lands in the review queue instead of silently joining the main list.
            var made = rule
            if settings.markAutoRulesUnapproved { made.isUnapproved = true }
            ensureDecides(addRule(made), for: alert.request)
        }
        if decision.remember == .untilQuit { for a in answered { if let pid = a.pid { watchProcess(pid, of: a.app) } } }
        guard let backend else { return }
        for a in answered { await backend.resolve(alert: a, decision: decision) }
    }

    /// Answers every queued alert with the same choice, sharing identical rules and skipping ones that already exist.
    public func resolveAllAlerts(decision: AlertDecision) async {
        let queued = pendingAlerts
        guard !queued.isEmpty else { return }
        var answered: [PendingAlert] = []
        var made: [Rule] = []
        // One instant for all, so identical timed answers make one rule.
        let now = Date()
        for alert in queued {
            if answeredTestAlert(alert, decision: decision) { continue }
            answered += alertQueue?.resolve(alert) ?? [alert]
            // As in `resolveAlert`: a changed program's rules move to the new build, and may decide it already.
            if decision.action == .allow, !repinChangedProgramRules(for: alert.app).isEmpty,
               evaluate(alert.request).map({ $0.action == decision.action && $0.isExplicit }) == true { continue }
            guard let g = defaultGroup, var rule = decision.makeRule(for: alert, groupID: g.id, now: now) else { continue }
            if settings.markAutoRulesUnapproved { rule.isUnapproved = true }
            let same: (Rule) -> Bool = { $0.action == rule.action && $0.condition == rule.condition && $0.lifetime == rule.lifetime }
            guard !made.contains(where: same), !rules.contains(where: same), validate(rule).isEmpty else { continue }
            made.append(rule)
        }
        if !made.isEmpty {
            var next = rules.filter { $0.groupID == made[0].groupID }.map(\.sortOrder).max() ?? -1
            for i in made.indices { next += 1; made[i].sortOrder = next }
            rules.append(contentsOf: made)
            persist(.rules(made))
            pushConfiguration()
            for rule in made {
                if let alert = answered.first(where: { decision.makeRule(for: $0, groupID: rule.groupID, now: now)?.condition == rule.condition }) {
                    ensureDecides(rule, for: alert.request)
                }
            }
        }
        if decision.remember == .untilQuit { for a in answered { if let pid = a.pid { watchProcess(pid, of: a.app) } } }
        guard let backend else { return }
        for a in answered { await backend.resolve(alert: a, decision: decision) }
    }

    public func quickResolve(_ alert: PendingAlert, _ action: RuleAction) async {
        var d = AlertDecision(action: action, serverScope: settings.defaultAlertScope, portScope: .one, remember: settings.defaultAlertRemember)
        if d.remember == .once { d.remember = .forever }
        await resolveAlert(alert, decision: d)
    }

    /// The rule already exists, so only the queue and the backend are told; skipped when the rule is `.ask`.
    func answerAlert(_ alert: PendingAlert, savedRuleAction action: RuleAction) {
        guard action != .ask, pendingAlerts.contains(where: { $0.id == alert.id }) else { return }
        let answered = alertQueue?.resolve(alert) ?? []
        guard let backend else { return }
        let decision = AlertDecision(action: action)
        Task { for a in answered { await backend.resolve(alert: a, decision: decision) } }
    }

    public func showNextAlert() { alertQueue?.showNext() }
    public func showPreviousAlert() { alertQueue?.showPrevious() }

    // MARK: - Rule editor

    public func presentNewRuleEditor(for connection: Connection? = nil) {
        newRuleAnchor = nil
        guard let g = defaultGroup else { fail("No rule group", "Create a rule group first."); return }
        var rule = Rule(action: .allow, condition: RuleCondition(), groupID: g.id)
        var context: String?
        if let c = connection {
            rule = connectionRule(.allow, for: c, groupID: g.id) ?? rule
            context = "From the connection to \(c.endpoint.displayHost)"
        }
        ruleEditorRequest = RuleEditorRequest(rule: rule, isNew: true, context: context)
        windowOpener?()
    }

    public func presentNewRuleEditor(for alert: PendingAlert, decision: AlertDecision? = nil) {
        guard let g = defaultGroup else { fail("No rule group", "Create a rule group first."); return }
        let d = decision ?? AlertDecision(action: .allow, serverScope: settings.defaultAlertScope, portScope: .one, remember: .forever)
        let rule = d.makeRule(for: alert, groupID: g.id)
            ?? Rule(action: d.action, condition: RuleCondition(app: .app(alert.app.ref()), server: .host(alert.endpoint.displayHost), port: .single(alert.endpoint.servicePort(alert.direction))), groupID: g.id)
        ruleEditorRequest = RuleEditorRequest(rule: rule, isNew: true, context: "From the connection to \(alert.endpoint.displayHost)", alert: alert)
        windowOpener?()
    }

    public func presentNewRuleEditor(forApp app: AppIdentity) {
        guard let g = defaultGroup else { fail("No rule group", "Create a rule group first."); return }
        let rule = Rule(action: .allow, condition: RuleCondition(app: .app(app.ref()), direction: .outgoing), groupID: g.id)
        ruleEditorRequest = RuleEditorRequest(rule: rule, isNew: true, context: "For \(app.name)")
        windowOpener?()
    }

    public func presentRuleEditor(editing rule: Rule) {
        ruleEditorRequest = RuleEditorRequest(rule: rule, isNew: false, context: nil)
    }

    @discardableResult
    public func commitRuleEditor(_ request: RuleEditorRequest) -> Bool {
        if !validate(request.rule).isEmpty { return false }
        if request.isNew {
            guard addRule(request.rule) != nil else { return false }
            if let anchor = newRuleAnchor, rule(id: anchor) != nil { moveInOrder([request.rule.id], before: anchor, separator: section(anchor)) }
        } else {
            updateRule(request.rule)
        }
        newRuleAnchor = nil
        selectedRuleID = request.rule.id
        ruleEditorRequest = nil
        if let alert = request.alert { answerAlert(alert, savedRuleAction: request.rule.action) }
        return true
    }

    public func dismissRuleEditor() {
        ruleEditorRequest = nil
        newRuleAnchor = nil
    }

    // MARK: - Navigation

    public func select(_ route: Route) {
        if self.route != route { searchText = "" }
        self.route = route
        rememberRoute()
    }

    func rememberRoute() { UserDefaults.standard.set(route.rawValue, forKey: AppModel.lastRouteKey) }

    /// Opens the main window if closed. Going to the Network Monitor with a search term also resets its filters.
    public func navigate(to route: Route, search: String = "") {
        if self.route != route || !search.isEmpty { searchText = search }
        if route == .networkMonitor && !search.isEmpty { monitorFilter = MonitorFilter() }
        // Any navigation leaves the rules-list focus behind; the monitor's own banner clears it explicitly.
        monitorFocusApp = nil
        monitorFocusSeparator = nil
        applicationsGroupID = nil
        self.route = route
        rememberRoute()
        windowOpener?()
    }

    public func showInMonitor(_ c: Connection) {
        selectedConnectionID = c.id
        navigate(to: .networkMonitor, search: c.endpoint.displayHost)
    }

    public func showDeniedInMonitor() {
        monitorFilter = MonitorFilter()
        monitorFilter.decision = .denied
        if !connectionsInRange(monitorRange).contains(where: \.isDenied), let denied = connections.first(where: \.isDenied),
           let wider = TrafficRange.monitorRanges.first(where: { $0.duration >= Date().timeIntervalSince(denied.lastSeen) }) {
            monitorRange = wider
        }
        navigate(to: .networkMonitor)
        searchText = ""
    }

    public func appDidQuit(appID: String) {
        let doomed = rules.filter { r in
            guard r.lifetime == .untilQuit, case .app(let ref) = r.condition.app else { return false }
            return ref.bundleID == appID || ref.path == appID
        }
        guard !doomed.isEmpty else { return }
        let ids = Set(doomed.map(\.id))
        rules.removeAll { ids.contains($0.id) }
        persist(.deleteRules(Array(ids)))
        pushConfiguration()
    }

    // MARK: - Settings, history, import/export

    public func updateSettings(by origin: ChangeOrigin = .app, _ change: (inout AppSettings) -> Void) {
        var updated = settings
        change(&updated)
        guard updated != settings else { return }   // no-op writes must not invalidate observers
        guard permitsChange(by: origin) else { return }
        if updated.launchAtLogin != settings.launchAtLogin { updated.launchAtLogin = applyLoginItem(updated.launchAtLogin) }
        guard updated != settings else { return }
        // Turning the lock on must not lock out the user who just did it; it locks when Settings closes.
        if updated.settingsEditingProtected && !settings.settingsEditingProtected { settingsUnlocked = true }
        if updated.showLocations != settings.showLocations {
            dataVersion &+= 1
            if !updated.showLocations && monitorGrouping == .countries { monitorGrouping = .apps }
        }
        let alertsSwitchedOff = settings.showAlerts && !updated.showAlerts
        let allowancesChanged = updated.allowIncomingFromLocalNetwork != settings.allowIncomingFromLocalNetwork
        let homeSourceChanged = updated.homeLocationSource != settings.homeLocationSource
        let dnsChanged = updated.dnsProtectionEnabled != settings.dnsProtectionEnabled
            || updated.dnsUpstreamURL != settings.dnsUpstreamURL
            || updated.dnsBlockedSuffixes != settings.dnsBlockedSuffixes
            || updated.dnsOverrides != settings.dnsOverrides
            || updated.dnsBlockedTypes != settings.dnsBlockedTypes
            || updated.dnsSinkholeAddress != settings.dnsSinkholeAddress
            || updated.dnsSinkholeBlocklists != settings.dnsSinkholeBlocklists
        let tripwiresChanged = updated.tripwireCanariesEnabled != settings.tripwireCanariesEnabled
            || updated.tripwireCanaryLocation != settings.tripwireCanaryLocation
            || updated.honeyPortEnabled != settings.honeyPortEnabled
            || updated.spoofDetectionEnabled != settings.spoofDetectionEnabled
        settings = updated
        if allowancesChanged { pushConfiguration() }
        if homeSourceChanged { syncHomeLocator() } else { refreshHomeLocation() }
        if tripwiresChanged { applyTripwireSettings() }
        // The resolver holds an immutable policy and upstream set, so any DNS setting
        // change means a restart (see AppModel+DNSResolver).
        if dnsChanged { refreshDNSResolver() }
        syncControlServer()
        if alertsSwitchedOff, let queue = alertQueue {
            releaseUnasked(queue.alerts.flatMap { queue.resolve($0) })
        }
        persist(.appSettings(settings))
        onSettingsChanged?(settings)
    }

    /// Returns whether the login item is now on; a failure goes to `lastError` and leaves the system's state.
    private func applyLoginItem(_ on: Bool) -> Bool {
        do { try loginItem.setEnabled(on) }
        catch {
            fail(on ? "Couldn’t open Egron at login" : "Couldn’t remove Egron from login items", error.localizedDescription)
        }
        loginItemStatus = loginItem.status
        return loginItemStatus.isOn
    }

    /// The user can remove the login item in System Settings at any time; call when the Settings screen appears.
    public func syncLoginItem() {
        loginItemStatus = loginItem.status
        guard settings.launchAtLogin != loginItemStatus.isOn else { return }
        settings.launchAtLogin = loginItemStatus.isOn
        persist(.appSettings(settings))
    }

    public var geoIPFolderURL: URL {
        Store.defaultURL().deletingLastPathComponent().appendingPathComponent("GeoIP", isDirectory: true)
    }

    public func revealGeoIPFolder() {
        let folder = geoIPFolderURL
        do {
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            NSWorkspace.shared.open(folder)
        } catch {
            fail("Couldn’t open the GeoIP folder", error.localizedDescription)
        }
    }

    /// Only the network name is read here, never the location (`HomeLocator` reads that, and only when the user
    /// chose Location Services for the map). Call only from a button the user pressed.
    public func requestWiFiNameAccess() { networkWatcher?.requestAccess() }

    public func openLocationPrivacySettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices") { NSWorkspace.shared.open(url) }
    }

    public func openLoginItemSettings() { loginItem.openSystemSettings() }

    public func clearHistory() {
        flows.removeAll(); dirtyFlowIDs.removeAll(); flowChanges = FlowChanges(); connections = []
        ledger.removeAll()
        pendingLog.removeAll(); logRevision &+= 1
        for i in blocklists.indices { blocklists[i].blockedToday = 0; dirtyBlocklistIDs.insert(blocklists[i].id) }
        for i in rules.indices { rules[i].matchCount = 0; rules[i].lastMatchedAt = nil; dirtyRuleIDs.insert(rules[i].id) }
        selectedConnectionID = nil
        persist(.clearHistory)
        // Cached verdicts name addresses this Mac contacted; the day's request count stays.
        threatVerdicts = [:]
        threatIntelCache.forgetVerdicts()
        if let data = try? JSONEncoder().encode(threatIntelCache) {
            persist(.setting(StoreKey.threatIntelCache, String(decoding: data, as: UTF8.self)))
        }
    }

    /// All rules and groups as pretty-printed JSON, without session-only "until quit" and "until restart" rules.
    public func exportRulesJSON() throws -> Data {
        let exportable = rules.filter { ![.untilQuit, .untilRestart, .untilLogout].contains($0.lifetime) }
        let ids = Set(exportable.map(\.id))
        let order = evaluationOrder?.filter { id in ids.contains(id) || blocklists.contains { $0.id == id } }
        let names = order.map { order in
            Dictionary(uniqueKeysWithValues: blocklists.filter { order.contains($0.id) }.map { ($0.id.uuidString, $0.name) })
        }
        return try RulesArchive(groups: groups, rules: exportable, appGroups: appGroups, hostGroups: hostGroups, portGroups: portGroups,
                                separators: archivedSeparators(rules: ids), order: order, listNames: names).encoded()
    }

    /// The file is decoded and validated as data only; an invalid file changes nothing.
    @discardableResult
    public func importRules(from data: Data, mode importMode: RulesImportMode = .merge) throws -> RulesImportSummary {
        let archive = try RulesArchive.decode(data)
        var summary = RulesImportSummary(addedRules: 0, skippedRules: 0, addedGroups: 0)
        var importedRules = archive.rules
        switch importMode {
        case .replace:
            let previousGroupIDs = Set(groups.map(\.id))
            groups = archive.groups.enumerated().map { var g = $1; g.sortOrder = $0; return g }
            rules = importedRules
            appGroups = archive.appGroups
            hostGroups = archive.hostGroups ?? []
            persistHostGroups()
            portGroups = archive.portGroups ?? []
            persistPortGroups()
            // Every profile, not only the active one: a profile left naming only the replaced groups would apply no
            // rule at all once it becomes active. A group kept by id keeps each profile's choice; new groups are on.
            let importedIDs = Set(groups.map(\.id))
            for var p in profiles {
                let kept = p.enabledGroupIDs.intersection(importedIDs)
                p.enabledGroupIDs = kept.union(importedIDs.subtracting(previousGroupIDs))
                updateProfile(p)
            }
            persist(.replaceRules(groups: groups, rules: rules))
            persist(.appGroups(appGroups))
            summary.addedRules = rules.count; summary.addedGroups = groups.count
            summary.evaluationNote = restoreLayout(from: archive)
        case .merge:
            var idMap: [UUID: UUID] = [:]
            var addedGroupIDs: Set<UUID> = []
            for g in archive.groups {
                if let existing = groups.first(where: { $0.id == g.id || $0.name == g.name }) { idMap[g.id] = existing.id }
                else {
                    var n = g; n.sortOrder = (groups.map(\.sortOrder).max() ?? -1) + 1
                    groups.append(n); idMap[g.id] = n.id; summary.addedGroups += 1
                    addedGroupIDs.insert(n.id)
                    persist(.groups([n]))
                    if var p = activeProfile { p.enabledGroupIDs.insert(n.id); updateProfile(p) }
                }
            }
            let known = Set(rules.map(\.id))
            importedRules = importedRules.compactMap { r in
                if known.contains(r.id) { summary.skippedRules += 1; return nil }
                var n = r; n.groupID = idMap[r.groupID] ?? r.groupID; return n
            }
            for g in archive.appGroups where !appGroups.contains(where: { $0.id == g.id }) { appGroups.append(g); persist(.appGroups([g])) }
            let added = (archive.hostGroups ?? []).filter { g in !hostGroups.contains { $0.id == g.id } }
            if !added.isEmpty {
                hostGroups += added
                persistHostGroups()
            }
            let addedPorts = (archive.portGroups ?? []).filter { g in !portGroups.contains { $0.id == g.id } }
            if !addedPorts.isEmpty {
                portGroups += addedPorts
                persistPortGroups()
            }
            for var r in importedRules {
                r.sortOrder = (rules.filter { $0.groupID == r.groupID }.map(\.sortOrder).max() ?? -1) + 1
                rules.append(r); summary.addedRules += 1
            }
            persist(.rules(rules.filter { r in importedRules.contains { $0.id == r.id } }))
            summary.evaluationNote = mergeLayout(from: archive, added: Set(importedRules.map(\.id)),
                                                 addedGroups: addedGroupIDs, groupIDs: idMap)
        }
        pushConfiguration()
        return summary
    }
}

/// What a rule file import changed. Warnings carry everything the importer could not map
/// faithfully (bpf rules, app groups, invalid entries) so the summary can be honest about them.
public struct RuleFileImportSummary: Sendable {
    public var addedRules: Int
    public var addedBlocklists: Int
    public var updatedBlocklists: Int
    public var listEntries: Int
    public var skippedRules: Int
    public var addedGroups: Int
    public var warnings: [String]

    public init(addedRules: Int = 0, addedBlocklists: Int = 0, updatedBlocklists: Int = 0,
                listEntries: Int = 0, skippedRules: Int = 0, addedGroups: Int = 0, warnings: [String] = []) {
        self.addedRules = addedRules; self.addedBlocklists = addedBlocklists
        self.updatedBlocklists = updatedBlocklists; self.listEntries = listEntries
        self.skippedRules = skippedRules; self.addedGroups = addedGroups; self.warnings = warnings
    }
}

extension AppModel {

    /// Imports a JSON rule file (`.lsrules`). Rule conversion lives in
    /// `RuleFileImport`; this method places the result: list rules become blocklists whose
    /// entries are also written to `Application Support/Egron/imports/` so the normal imported-list
    /// flow can re-read them, the rules land in one group (reused by name on re-import), and rules
    /// that already exist with the same action and condition are skipped — re-importing refreshes
    /// lists without duplicating rules.
    @discardableResult
    public func importRuleFile(from data: Data) throws -> RuleFileImportSummary {
        try importRuleFile(try RuleFileImport.parse(data))
    }

    @discardableResult
    public func importRuleFile(_ result: RuleFileImport.Result) throws -> RuleFileImportSummary {
        var summary = RuleFileImportSummary(skippedRules: result.skippedRules, warnings: result.warnings)

        // 1. Blocklists distilled from "remote": "list" deny rules. Entry files live next to the
        // database so the normal imported-list flow can re-read them; an in-memory store (tests)
        // keeps the entries in the database only and writes no files.
        let importsDir = (store.url?.deletingLastPathComponent() ?? Store.defaultURL().deletingLastPathComponent())
            .appendingPathComponent("imports", isDirectory: true)
        let writeFiles = store.url != nil
        if writeFiles {
            try FileManager.default.createDirectory(at: importsDir, withIntermediateDirectories: true)
        }
        for lb in result.blocklists where !lb.entries.isEmpty {
            let fileURL = importsDir.appendingPathComponent(Self.safeListFileName(lb.name))
            if writeFiles {
                try lb.entries.map(\.value).joined(separator: "\n").write(to: fileURL, atomically: true, encoding: .utf8)
            }
            // A re-import of the same file finds its list by the file it was written to, never by name alone.
            if let idx = blocklists.firstIndex(where: { $0.source == .imported(path: fileURL.path) }) {
                blocklists[idx].entries = lb.entries
                blocklists[idx].updatedAt = Date()
                persist(.blocklist(blocklists[idx], withEntries: true))
                summary.updatedBlocklists += 1
            } else {
                var list = Blocklist(name: lb.name, summary: "Imported from a rule file",
                                     source: .imported(path: fileURL.path), entries: lb.entries)
                list.sortOrder = (blocklists.map(\.sortOrder).max() ?? -1) + 1
                blocklists.append(list)
                persist(.blocklist(list, withEntries: true))
                if var p = activeProfile { p.enabledBlocklistIDs.insert(list.id); updateProfile(p) }
                summary.addedBlocklists += 1
            }
            summary.listEntries += lb.entries.count
        }

        // 2. One group for the imported rules, reused by name so re-imports do not pile up.
        let group: RuleGroup
        if let existing = groups.first(where: { $0.name == result.group.name }) {
            group = existing
        } else {
            var g = result.group
            g.sortOrder = (groups.map(\.sortOrder).max() ?? -1) + 1
            groups.append(g)
            persist(.groups([g]))
            if var p = activeProfile { p.enabledGroupIDs.insert(g.id); updateProfile(p) }
            group = g
            summary.addedGroups = 1
        }

        // 3. Rules: skip duplicates (same action and condition already in the group), keep order.
        // Identity includes the flags: a disabled or priority twin of an existing rule is a
        // different construct in the file, and dropping it would silently lose the flag.
        struct RuleIdentity: Hashable { let action: RuleAction; let condition: RuleCondition; let isEnabled: Bool; let isPriority: Bool }
        var known = Set(rules.filter { $0.groupID == group.id }
            .map { RuleIdentity(action: $0.action, condition: $0.condition, isEnabled: $0.isEnabled, isPriority: $0.isPriority) })
        var nextSort = (rules.filter { $0.groupID == group.id }.map(\.sortOrder).max() ?? -1) + 1
        var newRules: [Rule] = []
        for var r in result.rules {
            r.groupID = group.id
            if let issue = validate(r).first {
                summary.skippedRules += 1
                summary.warnings.append("\(r.title(appGroups: appGroups)): \(issue): skipped")
                continue
            }
            guard known.insert(RuleIdentity(action: r.action, condition: r.condition, isEnabled: r.isEnabled, isPriority: r.isPriority)).inserted else {
                summary.skippedRules += 1; continue
            }
            r.sortOrder = nextSort; nextSort += 1
            newRules.append(r)
        }
        rules.append(contentsOf: newRules)
        persist(.rules(newRules))
        summary.addedRules = newRules.count
        pushConfiguration()
        return summary
    }

    /// Filesystem-safe name for a distilled list file ("Imported list 3" → "imported-list-3.txt").
    static func safeListFileName(_ name: String) -> String {
        let slug = name.lowercased()
            .components(separatedBy: CharacterSet.alphanumerics.inverted)
            .filter { !$0.isEmpty }
            .joined(separator: "-")
        return (slug.isEmpty ? "imported-list" : slug) + ".txt"
    }
}
