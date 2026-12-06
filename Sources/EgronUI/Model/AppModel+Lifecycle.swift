import AppKit
import EgronCore

extension AppModel {
    /// Idempotent.
    public func start() async {
        guard !started else { return }
        started = true
        if !isLoaded { await load() }
        syncLoginItem()
        SystemNotifier.requestAuthorizationIfNeeded()
        SystemNotifier.actionHandler = { [weak self] _, actionID in
            guard let self else { return }
            self.windowOpener?()
            switch actionID {
            case "manageRules": self.navigate(to: .rules)
            case "reviewDevices": self.navigate(to: .traffic)
            default: break  // "open" and the default tap just need the window up front
            }
        }
        scheduleVerdictReevaluation()
        if watchesNetwork {
            networkWatcher = NetworkWatcher(onChange: { [weak self] in self?.networkChanged($0) },
                                            onAccess: { [weak self] in self?.wifiNameAccess = $0 })
        }
        syncHomeLocator()
        onSettingsChanged?(settings)
        exitWatcher = ProcessExitWatcher { [weak self] appID in
            Task { @MainActor in self?.appDidQuit(appID: appID) }
        }
        watchUntilQuitApps()
        startLicenseChecks()
        // mDNS browsing: printers, TVs, HomeKit bridges — devices macOS never put in ARP.
        lanBonjour.start()
        lanBonjourTask = Task { [weak self] in
            guard let watcher = self?.lanBonjour else { return }
            for await observation in watcher.results() {
                await MainActor.run { [weak self] in
                    guard let self else { return }
                    var device = observation.device
                    if device.hostname == nil { device.hostname = observation.kind.kindHint }
                    self.lanDevices = LanDevices.merge(self.lanDevices, [self.applyBaselineTrust(device)], at: Date())
                }
            }
        }
        // Canaries, honeyport and spoof detection follow their settings from launch on.
        applyTripwireSettings()
        // History saved with an older (or a since-removed) database moves to the one in use now.
        refreshLocations()
        checkCityDatabaseUpdate()
        checkCountryDatabaseUpdate()
        refreshDueBlocklists()
        tasks.append(Task { [weak self] in
            var tick = 0
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                tick += 1
                self?.secondTick(tick)
            }
        })
        guard let backend else { status = .unavailable(reason: "Filter extension not installed"); return }
        tasks.append(Task { [weak self] in for await s in backend.statusStream { self?.status = s } })
        tasks.append(Task { [weak self] in for await e in backend.connectionEvents { self?.handle(e) } })
        tasks.append(Task { [weak self] in for await t in backend.trafficSamples { self?.handle(t) } })
        tasks.append(Task { [weak self] in for await a in backend.pendingAlerts { self?.enqueueAlert(a) } })
        await backend.start()
        await backend.setEnabled(filterEnabled)
        await backend.apply(configuration: engineConfiguration)
    }

    public func stop() async {
        // The root tcpdump would otherwise outlive the app until its time runs out.
        captures.stop()
        tasks.forEach { $0.cancel() }
        tasks.removeAll()
        networkWatcher = nil
        homeLocator = nil
        exitWatcher?.stopAll()
        exitWatcher = nil
        pauseExpiry?.cancel()
        lanBonjourTask?.cancel()
        lanBonjourTask = nil
        lanBonjour.stop()   // dns_sd refs leak unless the watcher is torn down
        stopTripwires()
        dnsResolver?.stop()
        dnsResolver = nil
        dnsResolverRunning = false
        await backend?.stop()
        await flushPersistence()
        started = false
    }

    func load() async {
        do {
            settings = try await store.loadAppSettings()
            refreshHomeLocation()
            let retention = Date().addingTimeInterval(-Double(max(1, settings.historyRetentionDays)) * 86_400)
            let snapshot = try await store.loadSnapshot(connectionsSince: retention)
            let freshInstall = snapshot.groups.isEmpty && snapshot.rules.isEmpty && snapshot.profiles.isEmpty
            rules = snapshot.rules; groups = snapshot.groups; appGroups = snapshot.appGroups
            profiles = snapshot.profiles; blocklists = snapshot.blocklists
            restoreFeedCredentials()
            // Whatever was live when the app last ran has ended since.
            flows = Dictionary(snapshot.connections.map { c in
                var c = c
                c.isLive = false
                if c.state == .established || c.state == .datagram { c.state = .closed }
                return (c.id, c)
            }, uniquingKeysWith: { first, _ in first })
            ledger = TrafficLedger()
            ledger.load(rows: snapshot.trafficRows)
            for app in try await store.loadApps() { ledger.registerApp(app) }
            for c in snapshot.connections { ledger.registerApp(c.app) }
            if let raw = try await store.setting(StoreKey.mode), let m = OperatingMode(rawValue: raw) { mode = m }
            if let raw = try await store.setting(StoreKey.activeProfileID), let id = UUID(uuidString: raw), profiles.contains(where: { $0.id == id }) { activeProfileID = id }
            filterEnabled = try await store.setting(StoreKey.filterEnabled) != "0"
            monitorOnly = try await store.setting(StoreKey.monitorOnly) == "1"
            blockedTodayStart = try await store.setting(StoreKey.blockedTodayStart).flatMap(Int.init)
            if let raw = try await store.setting(StoreKey.pause), let saved = try? JSONDecoder().decode(FilterPause.self, from: Data(raw.utf8)) {
                if saved.isCurrent(at: clock(), boot: systemBoot()) { pause = saved; schedulePauseExpiry() } else { persist(.setting(StoreKey.pause, "")) }
            }
            lockdown = try await store.setting(StoreKey.lockdown) == "1"
            if let raw = try await store.setting(StoreKey.aiSeenContacts),
               let keys = try? JSONDecoder().decode([String].self, from: Data(raw.utf8)) { aiSeenContacts = Set(keys) }
            if let raw = try await store.setting(StoreKey.handledCriticalAlerts),
               let handled = try? JSONDecoder().decode([String: Date].self, from: Data(raw.utf8)) { handledCriticals = handled }
            if let raw = try await store.setting(StoreKey.volumeBaselines),
               let state = try? JSONDecoder().decode(VolumeBaselineState.self, from: Data(raw.utf8)) {
                volumeBaselines = state.baselines
                baselineLastBucket = state.lastBucket
            }
            if let raw = try await store.setting(StoreKey.alertFeedback),
               let ledger = try? JSONDecoder().decode(AlertFeedbackLedger.self, from: Data(raw.utf8)) {
                alertFeedback = ledger
            }
            if let raw = try await store.setting(StoreKey.detectionPolicies),
               let policies = try? JSONDecoder().decode([String: DetectionPolicy].self, from: Data(raw.utf8)) {
                detectionPolicies = policies
            }
            if let raw = try await store.setting(StoreKey.handledReactions),
               let handled = try? JSONDecoder().decode([String: Date].self, from: Data(raw.utf8)) { handledReactions = handled }
            if let raw = try await store.setting(StoreKey.offenseLedger),
               let ledger = try? JSONDecoder().decode(OffenseLedger.self, from: Data(raw.utf8)) {
                offenseLedger = ledger
            }
            if let raw = try await store.setting(StoreKey.ruleSeparators),
               let separators = try? JSONDecoder().decode([RuleSeparator].self, from: Data(raw.utf8)) { ruleSeparators = separators }
            if let raw = try await store.setting(StoreKey.hostGroups),
               let groups = try? JSONDecoder().decode([HostGroup].self, from: Data(raw.utf8)) { hostGroups = groups }
            if let raw = try await store.setting(StoreKey.hostsProfiles),
               let found = try? JSONDecoder().decode([HostsProfile].self, from: Data(raw.utf8)) { hostsProfiles = found }
            hostsOriginal = try await store.setting(StoreKey.hostsOriginal)
            if let raw = try await store.setting(StoreKey.schedules),
               let found = try? JSONDecoder().decode([Schedule].self, from: Data(raw.utf8)) { schedules = found }
            if let raw = try await store.setting(StoreKey.portGroups),
               let groups = try? JSONDecoder().decode([PortGroup].self, from: Data(raw.utf8)) { portGroups = groups }
            if let raw = try await store.setting(StoreKey.separatorPlaces),
               let places = try? JSONDecoder().decode([UUID: UUID].self, from: Data(raw.utf8)) { separatorPlaces = places }
            if let raw = try await store.setting(StoreKey.evaluationOrder),
               let order = try? JSONDecoder().decode([UUID].self, from: Data(raw.utf8)) { evaluationOrder = order }
            if let raw = try await store.setting(StoreKey.customAlertRules) {
                let (rules, _) = CustomAlertRuleJSON.importRules(raw)
                customRules = CustomAlertRuleSet(rules)
            }
            if let raw = try await store.setting(StoreKey.lanBaseline),
               let baseline = try? JSONDecoder().decode(LanBaselineStore.self, from: Data(raw.utf8)) {
                lanBaseline = baseline
            }
            if let raw = try await store.setting(StoreKey.tripwireCanaries), !raw.isEmpty {
                canaryMonitor = TripwireMonitor.decodeFromJSON(Data(raw.utf8))
            }
            bootstrapDefaults(freshInstall: freshInstall)
            replaceLegacyAppleServices()
            if let raw = try await store.setting(StoreKey.threatIntelCache),
               let cache = try? JSONDecoder().decode(ThreatIntelCache.self, from: Data(raw.utf8)) {
                threatIntelCache = cache
                threatVerdicts = cache.verdicts
            }
            if !freshInstall, !hasAppleServices, try await store.setting(StoreKey.appleServicesOffered) == nil { appleServicesOfferPending = true }
            // New installs are asked too: the list is never turned on without an answer.
            if !hasTrackerList, !trackerCatalog.isEmpty,
               try await store.setting(StoreKey.trackerListOffered) == nil { trackerListOfferPending = true }
            refreshTrackerList()
            resetDailyCounters(now: clock())
            refreshConnections()
            await purgeSessionRules()
            await pinTeamlessAppRefs()
            refreshDNSResolver()
        } catch {
            persistenceFailed(error)
            bootstrapDefaults()
        }
        isLoaded = true
        reconcileOrder()
        auditRules()
        syncControlServer()
    }

    /// `freshInstall` also turns on the built-in Apple groups. It is false when loading failed, so a
    /// store that could not be read never counts as a new install.
    func bootstrapDefaults(freshInstall: Bool = false) {
        if groups.isEmpty {
            let g = RuleGroup(name: "My Rules", color: .blue, sortOrder: 0)
            groups = [g]
            persist(.groups([g]))
        }
        if freshInstall && !hasAppleServices { insertAppleServices() }
        if profiles.isEmpty {
            let p = Profile(name: "Default", symbolName: "person.crop.circle", mode: .alert, isFallback: true,
                            enabledGroupIDs: Set(groups.map(\.id)), enabledBlocklistIDs: Set(blocklists.map(\.id)), sortOrder: 0)
            profiles = [p]
            persist(.profiles([p]))
        }
        enforceSingleFallback()
        if activeProfileID == nil || !profiles.contains(where: { $0.id == activeProfileID }) {
            activeProfileID = profiles.first?.id
            if let id = activeProfileID { persist(.setting(StoreKey.activeProfileID, id.uuidString)) }
        }
    }

    func enforceSingleFallback() {
        guard !profiles.isEmpty, profiles.filter(\.isFallback).count != 1 else { return }
        let keep = (profiles.filter(\.isFallback).isEmpty ? profiles : profiles.filter(\.isFallback))
            .min { $0.sortOrder != $1.sortOrder ? $0.sortOrder < $1.sortOrder : $0.name < $1.name }?.id
        for i in profiles.indices where profiles[i].isFallback != (profiles[i].id == keep) {
            profiles[i].isFallback = profiles[i].id == keep
            persist(.profiles([profiles[i]]))
        }
    }

    func resetDailyCounters(now: Date) {
        let start = Int(Calendar.current.startOfDay(for: now).timeIntervalSince1970)
        guard blockedTodayStart != start else { return }
        blockedTodayStart = start
        for i in blocklists.indices where blocklists[i].blockedToday != 0 {
            blocklists[i].blockedToday = 0
            dirtyBlocklistIDs.insert(blocklists[i].id)
        }
        persist(.setting(StoreKey.blockedTodayStart, String(start)))
    }

    /// Plays the alert sound once per burst of new alerts.
    func enqueueAlert(_ alert: PendingAlert) {
        guard let queue = alertQueue else { return }
        // Alerts are off and nobody can be asked, so do not leave the connection waiting.
        guard settings.showAlerts else { releaseUnasked([alert]); return }
        let before = queue.alerts.count
        queue.enqueue(alert)
        if queue.alerts.count > before {
            overflowNoticed = false
            notifyPrompt(alert)
            let now = Date()
            if settings.playAlertSound, now.timeIntervalSince(lastAlertSoundAt) >= Self.alertSoundInterval {
                lastAlertSoundAt = now
                alertSound()
            }
        }
    }

    /// Denies the connection once, and tells the user only the first time the queue is full.
    public func alertQueueOverflowed(_ alert: PendingAlert) {
        if !overflowNoticed {
            overflowNoticed = true
            let waiting = pendingAlerts.count
            lastError = ModelError(title: "Too many alerts are waiting",
                                   message: "\(waiting) connections are waiting for an answer, so Egron is denying new ones without asking, starting with one from \(alert.app.name). Answer the waiting alerts, or switch to Silent Allow or Silent Deny.")
        }
        guard let backend else { return }
        Task { await backend.resolve(alert: alert, decision: AlertDecision(action: .deny, remember: .once, origin: .queueFull)) }
    }

    /// Lets held connections through once when no alert will be shown; holding them would only time out.
    func releaseUnasked(_ alerts: [PendingAlert]) {
        guard let backend, !alerts.isEmpty else { return }
        let decision = AlertDecision(action: .allow, remember: .once, origin: .alertsOff)
        Task { for a in alerts { await backend.resolve(alert: a, decision: decision) } }
    }

    /// Rules saved by early versions name an app picked from a list by bundle identifier alone. A signature rule
    /// without a team now means Apple's own software (`AppRef.matches`), so the team of the app installed with that
    /// identifier is pinned in, once. An app that is gone, or whose signature does not validate, keeps the rule as it
    /// was (it then matches only Apple-signed code).
    func pinTeamlessAppRefs() async {
        let teamless: (AppRef) -> Bool = { $0.identifyBy == .signature && $0.teamID == nil && $0.bundleID != nil }
        var refs: [AppRef] = rules.compactMap { if case .app(let r) = $0.condition.app, teamless(r) { r } else { nil } }
        refs += appGroups.flatMap(\.members).filter(teamless)
        guard !refs.isEmpty else { return }
        let lookups = Dictionary(refs.map { ($0.bundleID!, $0.path) }, uniquingKeysWith: { first, _ in first })
        let teams: [String: String] = await Task.detached(priority: .utility) {
            let resolver = AppIdentityResolver()
            var found: [String: String] = [:]
            for (bundleID, path) in lookups {
                let installed = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID).flatMap { Bundle(url: $0)?.executableURL?.path }
                for candidate in [path, installed].compactMap({ $0 }) {
                    let app = resolver.identity(executablePath: candidate)
                    guard app.bundleID == bundleID || app.helperBundleID == bundleID,
                          app.signing.kind == .developerID, let team = app.signing.teamID else { continue }
                    found[bundleID] = team
                    break
                }
            }
            return found
        }.value
        guard !teams.isEmpty else { return }
        let pinned: (AppRef) -> AppRef = { ref in
            guard teamless(ref), let team = teams[ref.bundleID!] else { return ref }
            var r = ref; r.teamID = team; return r
        }
        var changedRules: [Rule] = []
        for i in rules.indices {
            guard case .app(let ref) = rules[i].condition.app, pinned(ref) != ref else { continue }
            rules[i].condition.app = .app(pinned(ref))
            changedRules.append(rules[i])
        }
        if !changedRules.isEmpty { persist(.rules(changedRules)) }
        for i in appGroups.indices {
            let members = appGroups[i].members.map(pinned)
            guard members != appGroups[i].members else { continue }
            appGroups[i].members = members
            persist(.appGroups([appGroups[i]]))
        }
    }

    /// Removes expired rules, "until quit" rules from a previous run, "until restart" rules after a reboot and
    /// "until logout" rules once the login session that saw the last launch is over.
    ///
    /// A reboot is a boot time later than the one saved last launch. Older builds saved `now - systemUptime`,
    /// which leaves out time asleep and so is later than the real boot time, never earlier: comparing one way keeps
    /// those values from looking like a reboot.
    func purgeSessionRules() async {
        let now = clock()
        let boot = Int(systemBoot().timeIntervalSince1970)
        let previousBoot = (try? await store.setting(StoreKey.bootTime)).flatMap { $0 }.flatMap(Int.init)
        let rebooted = previousBoot.map { $0 < boot - 120 } ?? false
        persist(.setting(StoreKey.bootTime, String(boot)))
        let session = loginSession()
        let previousSession = (try? await store.setting(StoreKey.loginSession)).flatMap { $0 }.flatMap(Int.init)
        // Session numbers can repeat after a restart, so a restart ends the session whatever the number says.
        let loggedOut = rebooted || (session != nil && previousSession != nil && session != previousSession)
        if let session { persist(.setting(StoreKey.loginSession, String(session))) }
        let doomed = rules.filter { r in
            switch r.lifetime {
            case .forever: false
            case .untilQuit: true
            case .untilRestart: rebooted
            case .untilLogout: loggedOut
            case .until(let d): d <= now
            }
        }
        guard !doomed.isEmpty else { return }
        let ids = Set(doomed.map(\.id))
        rules.removeAll { ids.contains($0.id) }
        persist(.deleteRules(Array(ids)))
    }

    // MARK: - Events

    func handle(_ event: ConnectionEvent) {
        switch event {
        case .opened(var c):
            if c.endpoint.geo == nil { c.endpoint.geo = geoIP?.lookup(ip: c.endpoint.ip) }
            let listed = flows[c.id]?.lastSeen
            let isNew = flows[c.id] == nil
            if var existing = flows[c.id] {
                existing.connectionCount += c.connectionCount
                existing.state = c.state; existing.verdict = c.verdict; existing.isLive = c.isLive
                existing.lastSeen = c.lastSeen; existing.establishedAt = c.establishedAt ?? existing.establishedAt; existing.pid = c.pid ?? existing.pid
                flows[c.id] = existing
            } else {
                flows[c.id] = c
            }
            ledger.record(app: c.app, at: c.lastSeen, connections: c.connectionCount, denied: c.isDenied ? c.connectionCount : 0)
            noteMatch(c.verdict, count: c.connectionCount, at: c.lastSeen)
            // Denied connections count too: a "Deny, Until Quit" rule must end as well.
            if let pid = c.pid, untilQuitApps().contains(where: { $0.matches(c.app) }) { watchProcess(pid, of: c.app) }
            flowChanged(c.id, listedAt: listed)
            pendingLog.append(LogEntry(c))
            if isNew { runExtras(for: c) }
        case .traffic(let id, let sent, let recv, let at):
            guard var c = flows[id] else { return }
            let listed = c.lastSeen
            c.bytesSent &+= sent; c.bytesReceived &+= recv; c.lastSeen = at; c.isLive = true
            flows[id] = c
            // Fold into the per-rule accumulators so the Rules screen can show what each
            // rule is actually letting through, not only how many times it matched.
            if let ruleID = c.verdict.matchedRuleID {
                accumulatedRuleOut[ruleID, default: 0] += Double(sent)
                accumulatedRuleIn[ruleID, default: 0] += Double(recv)
            }
            flowChanged(id, listedAt: listed)
        case .closed(let id, let at):
            guard var c = flows[id] else { return }
            let listed = c.lastSeen
            c.isLive = false; c.lastSeen = at
            if c.state == .established || c.state == .datagram { c.state = .closed }
            flows[id] = c
            flowChanged(id, listedAt: listed)
        case .appTerminated(let appID, _):
            appDidQuit(appID: appID)
        case .alertWithdrawn(let id):
            alertQueue?.withdraw(id: id)
        }
    }

    /// The apps that "Until Quit" rules are for.
    func untilQuitApps() -> [AppRef] {
        rules.compactMap { r in
            guard r.lifetime == .untilQuit, case .app(let ref) = r.condition.app else { return nil }
            return ref
        }
    }

    /// Watches the running processes of every app an "Until Quit" rule is for, so the rule ends when the last one
    /// exits. `NSWorkspace` reports only apps with a user interface; this covers command-line tools and daemons.
    func watchUntilQuitApps() {
        guard exitWatcher != nil else { return }
        let refs = untilQuitApps()
        guard !refs.isEmpty else { return }
        let recent = Date().addingTimeInterval(-600)
        for c in flows.values where c.isLive || c.lastSeen >= recent {
            guard let pid = c.pid, refs.contains(where: { $0.matches(c.app) }) else { continue }
            watchProcess(pid, of: c.app)
        }
    }

    /// Watches `pid` as a process of `app`, unless the pid now runs another executable (it was reused).
    func watchProcess(_ pid: Int32, of app: AppIdentity) {
        guard let exitWatcher, !app.path.isEmpty, AppIdentityResolver.executablePath(pid: pid) == app.path else { return }
        exitWatcher.watch(pid: pid, key: app.id)
    }

    /// `listedAt` is the `lastSeen` the flow had before the change (`nil` for a new flow): where the list still holds it.
    func flowChanged(_ id: String, listedAt previous: Date?) {
        dirtyFlowIDs.insert(id)
        flowChanges.note(id, listedAt: previous)
    }

    func handle(_ t: TrafficSampleEvent) {
        ledger.record(app: t.app, at: t.at, bytesIn: t.bytesIn, bytesOut: t.bytesOut)
        accumulatedIn += Double(t.bytesIn); accumulatedOut += Double(t.bytesOut)
        accumulatedByApp[t.app.id, default: 0] += Double(t.bytesIn + t.bytesOut)
    }

    func countMatch(of ruleID: UUID, at date: Date) {
        guard let i = rules.firstIndex(where: { $0.id == ruleID }) else { return }
        rules[i].matchCount += 1; rules[i].lastMatchedAt = date
        dirtyRuleIDs.insert(ruleID)
    }

    private func noteMatch(_ verdict: Verdict, count: Int, at date: Date) {
        if let id = verdict.matchedRuleID, let i = rules.firstIndex(where: { $0.id == id }) {
            rules[i].matchCount += count; rules[i].lastMatchedAt = date
            dirtyRuleIDs.insert(id)
        } else if let id = verdict.matchedBlocklistID, let i = blocklists.firstIndex(where: { $0.id == id }) {
            blocklists[i].blockedToday += count
            dirtyBlocklistIDs.insert(id)
        }
    }

    /// Moves only changed flows within the sorted list; falls back to `rebuildConnections()` when most changed or it disagrees.
    func refreshConnections() {
        let changes = flowChanges
        flowChanges = FlowChanges()
        let changedCount = changes.listed.count + changes.added.count
        guard connections.count + changes.added.count == flows.count, changedCount * 2 <= flows.count else { return rebuildConnections() }
        guard changedCount > 0 else { return }
        guard let head = Self.mergedHead(of: connections, changes: changes, flows: flows) else { return rebuildConnections() }
        connections.replaceSubrange(0..<head.cut, with: head.rows)
        dataVersion &+= 1
    }

    nonisolated static func mergedHead(of list: [Connection], changes: FlowChanges, flows: [String: Connection]) -> (cut: Int, rows: [Connection])? {
        var stale: [Int] = []
        stale.reserveCapacity(changes.listed.count)
        var changed: [Connection] = []
        changed.reserveCapacity(changes.listed.count + changes.added.count)
        for (id, listedAt) in changes.listed {
            let i = listIndex(lastSeen: listedAt, id: id, in: list)
            guard i < list.count, list[i].id == id, let now = flows[id] else { return nil }
            stale.append(i)
            changed.append(now)
        }
        for id in changes.added {
            guard let now = flows[id] else { return nil }
            changed.append(now)
        }
        stale.sort()
        changed.sort(by: listedBefore)
        guard let last = changed.last else { return (0, []) }

        let cut = max((stale.last ?? -1) + 1, listIndex(lastSeen: last.lastSeen, id: last.id, in: list))
        var rows: [Connection] = []
        rows.reserveCapacity(cut - stale.count + changed.count)
        var next = 0, skip = 0
        for i in 0..<cut {
            if skip < stale.count, stale[skip] == i { skip += 1; continue }
            let kept = list[i]
            while next < changed.count, listedBefore(changed[next], kept) { rows.append(changed[next]); next += 1 }
            rows.append(kept)
        }
        rows.append(contentsOf: changed[next...])
        return (cut, rows)
    }

    func rebuildConnections() {
        flowChanges = FlowChanges()
        connections = flows.values.sorted(by: Self.listedBefore)
        dataVersion &+= 1
    }

    nonisolated static func listedBefore(_ a: Connection, _ b: Connection) -> Bool {
        a.lastSeen != b.lastSeen ? a.lastSeen > b.lastSeen : a.id < b.id
    }

    nonisolated static func listIndex(lastSeen: Date, id: String, in list: [Connection]) -> Int {
        var low = 0, high = list.count
        while low < high {
            let mid = (low + high) / 2
            let c = list[mid]
            if c.lastSeen != lastSeen ? c.lastSeen > lastSeen : c.id < id { low = mid + 1 } else { high = mid }
        }
        return low
    }

    /// Observable state is written only when it changed, so an idle second redraws nothing.
    func secondTick(_ n: Int) {
        let now = Date()
        if n % 20 == 0 { applySchedules(at: now) }
        let dt = max(0.25, now.timeIntervalSince(lastTick))
        lastTick = now
        let inRate = accumulatedIn / dt, outRate = accumulatedOut / dt
        let rates = accumulatedByApp.mapValues { $0 / dt }
        if liveInRate != inRate { liveInRate = inRate }
        if liveOutRate != outRate { liveOutRate = outRate }
        if appRates != rates { appRates = rates }
        var ruleRateMap: [UUID: RuleRate] = [:]
        for (id, out) in accumulatedRuleOut { ruleRateMap[id] = RuleRate(up: out / dt, down: accumulatedRuleIn[id, default: 0] / dt) }
        for (id, down) in accumulatedRuleIn where ruleRateMap[id] == nil { ruleRateMap[id] = RuleRate(up: 0, down: down / dt) }
        if ruleRates != ruleRateMap { ruleRates = ruleRateMap }
        accumulatedRuleIn.removeAll(keepingCapacity: true); accumulatedRuleOut.removeAll(keepingCapacity: true)
        if settings.menuBarItem.drawsHistory {
            speedHistory.append(RatePoint(received: inRate, sent: outRate))
            if speedHistory.count > MenuBarItemImage.historyLength { speedHistory.removeFirst() }
        } else if !speedHistory.isEmpty {
            speedHistory = []
        }
        accumulatedIn = 0; accumulatedOut = 0; accumulatedByApp.removeAll(keepingCapacity: true)
        if !flowChanges.isEmpty { refreshConnections() }
        // Refresh traffic views when data arrived or the 10-second bucket rolled over.
        let bucket = TrafficLedger.bucketStart(clock(), .tenSeconds)
        if bucket != tickedBucket { dataVersion &+= 1 }
        if dataVersion != tickedDataVersion {
            trafficRevision &+= 1
            tickedDataVersion = dataVersion; tickedBucket = bucket
        }
        resetDailyCounters(now: clock())
        if n % 5 == 0 { flushDirtyState() }
        if n % 60 == 0 { housekeeping(now) }
    }

    func housekeeping(_ now: Date) {
        checkCityDatabaseUpdate(now: now)
        checkCountryDatabaseUpdate(now: now)
        refreshDueBlocklists(now: now)
        extendTrackerBlocks()
        checkThreatIntelligence(now: now)
        pollTripwires(now: now)
        // False-positive marks expire, so an old mark can never suppress today's finding.
        if alertFeedback.prune(before: now.addingTimeInterval(-AlertFeedbackLedger.markLifetime)) > 0 {
            persistAlertFeedback()
        }
        // Offense history expires with the escalation lookback.
        if offenseLedger.prune(before: now.addingTimeInterval(-offenseLedger.policy.lookback)) > 0 {
            persistOffenseLedger()
        }
        refreshSecurityIntelligence(now: now)
        refreshLANDevices(now: now)
        lanBonjour.advance()   // rotate the browse window (~35 types, 16 at a time)
        let expired = rules.filter { $0.lifetime.isExpired(at: now) }
        if !expired.isEmpty {
            let ids = Set(expired.map(\.id))
            rules.removeAll { ids.contains($0.id) }
            persist(.deleteRules(Array(ids)))
            pushConfiguration()
        }
        let cutoffs = ledger.prune(now: now)
        persist(.prune(now: now, retentionDays: settings.historyRetentionDays, cutoffs: cutoffs))
        let keep = now.addingTimeInterval(-Double(max(1, settings.historyRetentionDays)) * 86_400)
        refreshConnections()
        let kept = connectionsSince(keep).count
        guard kept < connections.count else { return }
        for c in connections[kept...] { flows[c.id] = nil; dirtyFlowIDs.remove(c.id) }
        connections.removeSubrange(kept...)
        dataVersion &+= 1
    }
}

/// The flows changed since `AppModel.connections` was last brought up to date.
nonisolated struct FlowChanges {
    private(set) var listed: [String: Date] = [:]
    private(set) var added: Set<String> = []

    var isEmpty: Bool { listed.isEmpty && added.isEmpty }

    /// Only the first change since the last refresh matters: `previous` is what the list still holds.
    mutating func note(_ id: String, listedAt previous: Date?) {
        guard listed[id] == nil, !added.contains(id) else { return }
        if let previous { listed[id] = previous } else { added.insert(id) }
    }
}
