import Foundation
import EgronCore

/// Local security intelligence: the alert feed, the hardening audit and the
/// privacy score. All three are computed from Egron's own recorded history —
/// nothing is sent anywhere for them to work.
extension AppModel {
    // MARK: - Recompute

    /// Housekeeping pass: run the detectors over the last 24 hours of flows.
    func refreshSecurityIntelligence(now: Date = Date()) {
        let window = connections.filter { $0.lastSeen >= now.addingTimeInterval(-86_400) }
        let kinds = Set(settings.alertsIgnoredKinds.compactMap(SecurityAlertKind.init(rawValue:)))
        let hosts = Set(settings.alertsIgnoredHosts)
        var result = SecurityAlertEngine.evaluate(connections: window, threatVerdicts: threatVerdicts,
                                                  ignoredKinds: kinds, ignoredHosts: hosts, now: now)
        // Kill-chain escalation (Wiretap's correlator): when distinct detector
        // families hit one entity inside the window, keep the composite alert.
        for alert in result where killChainFed[alert.id].map({ alert.occurredAt > $0 }) ?? true {
            killChainFed[alert.id] = alert.occurredAt
            if let chain = killChain.observe(alert, now: now) { stickyAlerts[chain.id] = chain }
        }
        killChainFed = killChainFed.filter { $0.value >= now.addingTimeInterval(-86_400) }

        // Second detector family: process-shaped findings the per-host engine cannot see.
        var extras: [SecurityAlert] = []
        func allowed(_ kind: SecurityAlertKind, _ entity: String) -> Bool {
            !kinds.contains(kind) && !hosts.contains(entity)
        }
        let outgoing = window.filter { $0.direction == .outgoing && !$0.endpoint.ip.isEmpty }

        // Dual-use / abused binaries with live network traffic.
        struct DualUse { var hit: SuspiciousProcessHit?; var hosts: Set<String> = []; var last = Date.distantPast }
        var dual: [String: DualUse] = [:]
        for c in outgoing {
            guard let hit = SuspiciousProcesses.verdict(for: c.app) else { continue }
            var d = dual[c.app.name] ?? DualUse(hit: hit)
            d.hit = hit; d.hosts.insert(c.endpoint.displayHost); d.last = max(d.last, c.lastSeen)
            dual[c.app.name] = d
        }
        for (process, d) in dual where allowed(.dualUse, process) {
            guard let hit = d.hit else { continue }
            extras.append(SecurityAlert(kind: .dualUse, severity: hit.severity,
                                        message: hit.message(against: d.hosts.sorted().prefix(3).joined(separator: ", ")),
                                        entity: process, appNames: [process], occurredAt: d.last))
        }

        // Shadow AI: first (process, provider) contacts, persisted so restarts stay quiet.
        let (fresh, aiKeys) = AIWatch.firstContacts(connections: outgoing, previous: aiSeenContacts)
        if aiKeys != aiSeenContacts {
            aiSeenContacts = aiKeys
            if let json = try? JSONEncoder().encode(aiKeys.sorted()) {
                persist(.setting(StoreKey.aiSeenContacts, String(decoding: json, as: UTF8.self)))
            }
        }
        for n in fresh where allowed(.shadowAI, n.process) {
            extras.append(SecurityAlert(kind: .shadowAI, severity: .info, message: n.message,
                                        entity: n.process, appNames: [n.process], occurredAt: n.firstSeen))
        }
        if let volume = AIWatch.uploadVolume(connections: outgoing, now: now), volume.bytesOut >= 50_000_000,
           allowed(.aiSpike, "ai-services") {
            extras.append(SecurityAlert(kind: .aiSpike, severity: .warning, message: volume.message,
                                        entity: "ai-services", appNames: volume.providers, occurredAt: now))
        }

        // FlowDNA drift: the process's own metabolism moving against its learned baseline.
        for drift in flowDNA.observe(window, now: now) {
            let alert = drift.alert(kind: .flowDrift)
            stickyAlerts[alert.id] = alert
        }

        // Volume deviation: per-app EWMA baseline over completed minute buckets.
        // Cheap when no minute completed; one alert per episode, kept in the
        // 24-hour feed like the other one-shot findings.
        for alert in updateVolumeBaselines(now: now) {
            stickyAlerts[alert.id] = alert
        }

        // Unattended egress: uploads inside a real idle window (nil idle = unknown, never guessed).
        if let idle = SystemIdleTime.seconds() {
            for hit in presence.observe(connections: window, idleSeconds: idle, at: now) where allowed(.unattendedEgress, hit.process) {
                extras.append(SecurityAlert(kind: .unattendedEgress, severity: hit.severity, message: hit.message,
                                            entity: hit.process, appNames: [hit.process], occurredAt: hit.idleWindowEnd))
            }
        }

        // User-defined alert rules: first match per connection wins; counters move once per real
        // connection progress, not once per recompute over the same window.
        var customHit = false
        for c in window {
            guard let rule = customRules.firstMatch(for: c) else { continue }
            let key = "\(rule.id)|\(c.app.name)|\(c.endpoint.displayHost)"
            if customFed[key].map({ $0 >= c.lastSeen }) ?? false { continue }
            customFed[key] = c.lastSeen
            customRules.recordHit(ruleID: rule.id, at: c.lastSeen)
            customHit = true
            let alert = SecurityAlert(kind: .custom, severity: rule.severity,
                                      message: "\(rule.title): \(c.app.name) → \(c.endpoint.displayHost) (\(rule.phrase))",
                                      entity: c.endpoint.displayHost, appNames: [c.app.name], occurredAt: c.lastSeen)
            stickyAlerts[alert.id] = alert
        }
        if customHit { persistCustomRules() }
        customFed = customFed.filter { $0.value >= now.addingTimeInterval(-86_400) }

        // Attack patterns (port scans, bursts, brute force, exfiltration): feed the
        // stateful engine once per pass; confirmed patterns join the extras so they
        // ride the same ignore/clear/notify pipeline as every other detector.
        extras += refreshAttackPatterns(now: now, ignoredKinds: kinds, ignoredHosts: hosts)

        // One-shot findings (kill chains, flow drift, custom-rule hits) stay in the 24-hour feed.
        stickyAlerts = stickyAlerts.filter { $0.value.occurredAt >= now.addingTimeInterval(-86_400) }
        result.append(contentsOf: extras)
        result.append(contentsOf: stickyAlerts.values.filter { allowed($0.kind, $0.entity) })
        // Findings the user cleared stay cleared even though the detectors re-run the same window.
        if let cleared = settings.alertsClearedAt {
            result.removeAll { $0.occurredAt <= cleared }
        }
        // False-positive feedback: pairs marked suppressAfter times stop surfacing,
        // notifying, and counting toward auto-lockdown until they are unmarked in Settings.
        result.removeAll { alertFeedback.isSuppressed(kind: $0.kind, entity: $0.entity) }
        // A detection turned off stays off for every detector, one-shot findings included.
        result.removeAll { kinds.contains($0.kind) }
        result = applyDetectionPriorities(SecurityAlert.uniqued(result))
        result.sort { ($0.severity, $0.occurredAt, $0.id) > ($1.severity, $1.occurredAt, $1.id) }
        actOnNewCriticals(result, now: now)
        reactToFindings(result, now: now)
        recordFindings(result, now: now)
        // Publish only when something actually changed. The feed renders hundreds of
        // rows; re-assigning an equal array still invalidates every observer and
        // re-renders the whole list on every housekeeping pass.
        if result != securityAlerts {
            securityAlerts = result
        }
        // The fatigue window slides with time even when the feed is unchanged.
        let fatigue = AlertFatigue.analyze(alerts: result, now: now)
        if fatigue != alertFatigue { alertFatigue = fatigue }
        securityAudit = AuditEngine.evaluate(alerts: result, connections: window,
                                             activeRules: rules.filter(\.isEnabled).count, now: now)
        privacyScore = PrivacyScoreEngine.evaluate(connections: window, alerts: result,
                                                   resolvedHosts: resolvedHosts)
        resolveMissingHosts(window: window)
    }

    /// Auto-response for critical findings in the final feed (after the ignore and clear
    /// filters): each one engages auto-lockdown when the user asked for it, notifies and
    /// goes to the webhook once, then stays handled for 24 hours, so lifting lockdown by
    /// hand is not undone by the next pass. The volume kill-switch half of auto-response
    /// is the exfiltration-burst auto-block inside refreshAttackPatterns. Suspending the
    /// offending process (SIGSTOP) is deliberately not done here: killing or freezing a
    /// process from a firewall needs escalation and risks the wrong victim.
    private func actOnNewCriticals(_ alerts: [SecurityAlert], now: Date) {
        let kept = handledCriticals.filter { $0.value >= now.addingTimeInterval(-86_400) }
        let fresh = alerts.filter { $0.severity == .critical && kept[$0.id] == nil }
        var handled = kept
        for alert in fresh { handled[alert.id] = now }
        if handled != handledCriticals {
            handledCriticals = handled
            if let json = try? JSONEncoder().encode(handled) {
                persist(.setting(StoreKey.handledCriticalAlerts, String(decoding: json, as: UTF8.self)))
            }
        }
        guard !fresh.isEmpty else { return }
        if settings.autoLockdownOnCritical, !lockdown { setLockdown(true) }
        notifyThreats(fresh)
        dispatchWebhooks(for: fresh, now: now)
    }

    /// Most completed minutes replayed after a gap (sleep, quit, a disabled detector).
    static let volumeCatchUpBuckets = 15
    /// Baselines whose mean fell below this many bytes per minute are dropped.
    static let volumeBaselineFloor = 1.0

    /// Folds every newly completed minute bucket into the per-app EWMA volume
    /// baselines and returns the deviation alerts raised since the
    /// last pass. Upward deviations only; an app already alerted stays quiet
    /// until its volume returns to normal — the episode memory is per-run.
    func updateVolumeBaselines(now: Date) -> [SecurityAlert] {
        guard settings.volumeBaselineEnabled else { return [] }
        let step = TrafficResolution.minute.rawValue
        let completed = TrafficLedger.bucketStart(now, .minute) - step
        guard completed > baselineLastBucket else { return [] }
        // Replay at most `volumeCatchUpBuckets` missing minutes: a long downtime should
        // not drag the baselines through an hour of zeros the app never actually saw.
        let from = max(baselineLastBucket + step, completed - (Self.volumeCatchUpBuckets - 1) * step)
        var alerts: [SecurityAlert] = []
        var t = from
        while t <= completed {
            let present = Set(ledger.bucketApps(.minute, start: t))
            for appID in present.sorted() {
                let cell = ledger.cell(.minute, start: t, appID: appID)
                if let alert = foldVolume(appID, bucketStart: t, volume: Double(cell.bytesIn &+ cell.bytesOut)) {
                    alerts.append(alert)
                }
            }
            // Apps that already have a baseline and are absent this minute really
            // moved zero — folding that in keeps the baseline honest.
            for appID in volumeBaselines.keys.filter({ !present.contains($0) }).sorted() {
                if let alert = foldVolume(appID, bucketStart: t, volume: 0) { alerts.append(alert) }
            }
            t += step
        }
        baselineLastBucket = completed
        // An app idle long enough for its mean to fall below a byte has nothing left
        // to learn from; dropping it keeps the map (and the persisted JSON) bounded.
        volumeBaselines = volumeBaselines.filter { $0.value.mean >= Self.volumeBaselineFloor }
        persistVolumeBaselines()
        return alerts
    }

    /// Scores one completed minute against the app's pre-update baseline,
    /// raises an alert when a new deviation episode starts, then folds the
    /// minute into the baseline.
    private func foldVolume(_ appID: String, bucketStart: Int, volume: Double) -> SecurityAlert? {
        var baseline = volumeBaselines[appID] ?? TrafficBaseline()
        var alert: SecurityAlert?
        if let z = baseline.deviation(bytes: volume) {
            if !volumeDeviationAlerted.contains(appID) {
                volumeDeviationAlerted.insert(appID)
                let name = ledger.apps[appID]?.name ?? appID
                alert = SecurityAlert(kind: .volumeDeviation, severity: .warning,
                    message: "Volume deviation: \(name) moved \(Formatting.bytes(UInt64(clamping: Int(volume)))) in one minute, \(String(format: "%.1f", z))σ above its own learned baseline (\(Formatting.bytes(UInt64(clamping: Int(baseline.mean)))))",
                    entity: "app:\(name)", appNames: [name],
                    occurredAt: Date(timeIntervalSince1970: TimeInterval(bucketStart + TrafficResolution.minute.rawValue)))
            }
        } else {
            volumeDeviationAlerted.remove(appID)
        }
        baseline.observe(bytes: volume)
        volumeBaselines[appID] = baseline
        return alert
    }

    private func persistVolumeBaselines() {
        let state = VolumeBaselineState(baselines: volumeBaselines, lastBucket: baselineLastBucket)
        if let json = try? JSONEncoder().encode(state) {
            persist(.setting(StoreKey.volumeBaselines, String(decoding: json, as: UTF8.self)))
        }
    }

    /// Runs the macOS security checkup (Security/SecurityCheckup.swift) off the main
    /// actor — it shells out to `csrutil`, `fdesetup`, `lsof` and friends — and stores
    /// the report for the Settings health card.
    public func runSecurityCheckup() {
        guard !checkupRunning else { return }
        checkupRunning = true
        Task.detached(priority: .userInitiated) { [weak self] in
            let report = SecurityCheckup.run(runner: SystemSecurityCommandRunner())
            guard let self else { return }
            await MainActor.run {
                self.securityCheckupReport = report
                self.checkupRunning = false
            }
        }
    }

    /// Lazily name the busiest external IPs the kernel left unnamed, so the
    /// classifier, the privacy score and the graph can label them. PTR-only;
    /// failures are cached as empty strings so they are not retried endlessly.
    private func resolveMissingHosts(window: [Connection]) {
        var bytes: [String: UInt64] = [:]
        for c in window where c.direction == .outgoing && c.endpoint.host == nil {
            let ip = c.endpoint.ip
            guard !ip.isEmpty, resolvedHosts[ip] == nil,
                  c.endpoint.geo?.isLocal != true, c.endpoint.onLocalSubnet != true,
                  IPAddress(ip)?.isLocalNetwork != true else { continue }
            bytes[ip, default: 0] += c.bytesSent + c.bytesReceived
        }
        let queue = bytes.sorted { $0.value > $1.value }.prefix(24).map(\.key)
        guard !queue.isEmpty else { return }
        Task { @MainActor [weak self] in
            var index = 0
            while index < queue.count, let self {
                let chunk = Array(queue[index..<min(index + 6, queue.count)])
                index += 6
                await withTaskGroup(of: (String, String?).self) { group in
                    for ip in chunk { group.addTask { (ip, await ReverseDNS.lookup(ip: ip)) } }
                    for await (ip, name) in group {
                        self.resolvedHosts[ip] = name ?? ""
                    }
                }
            }
        }
    }

    /// The display name for an endpoint: kernel-known host, else the lazily
    /// resolved PTR name, else the IP.
    public func hostName(for endpoint: Endpoint) -> String {
        if let host = endpoint.host { return host }
        if let name = resolvedHosts[endpoint.ip], !name.isEmpty { return name }
        return endpoint.ip
    }

    public var securityAlertCount: Int { securityAlerts.count }

    // MARK: - Ignore ledger (persisted in settings)

    public func ignoreSecurityAlert(_ alert: SecurityAlert, byKind: Bool = false) {
        updateSettings { s in
            if (byKind || alert.entity.hasPrefix("app:")) {
                if !s.alertsIgnoredKinds.contains(alert.kind.rawValue) { s.alertsIgnoredKinds.append(alert.kind.rawValue) }
            } else if !s.alertsIgnoredHosts.contains(alert.entity) {
                s.alertsIgnoredHosts.append(alert.entity)
            }
        }
        refreshSecurityIntelligence()
    }

    public var ignoredSecurityAlerts: [String] { settings.alertsIgnoredKinds + settings.alertsIgnoredHosts }

    public func restoreAllIgnoredSecurityAlerts() {
        updateSettings { s in s.alertsIgnoredKinds = []; s.alertsIgnoredHosts = [] }
        refreshSecurityIntelligence()
    }

    /// Empty the findings feed: everything known up to now is marked cleared, so a re-run of the
    /// detectors over the same 24 h window does not bring it back.
    public func clearAlerts(now: Date = Date()) {
        updateSettings { s in s.alertsClearedAt = now }
        refreshSecurityIntelligence()
    }

    // MARK: - False-positive feedback

    /// Record a "this is normal for me" mark. The `suppressAfter`-th mark for
    /// the same (kind, entity) pair stops the finding from surfacing — and
    /// from notifying — until it is unmarked in Settings.
    public func markSecurityAlertSafe(_ alert: SecurityAlert, now: Date = Date()) {
        alertFeedback.mark(alert, at: now)
        persistAlertFeedback()
        refreshSecurityIntelligence()
    }

    public func unmarkSecurityAlert(kind: String, entity: String) {
        alertFeedback.unmark(kind: kind, entity: entity)
        persistAlertFeedback()
        refreshSecurityIntelligence()
    }

    public func clearAllAlertMarks() {
        alertFeedback = AlertFeedbackLedger()
        persistAlertFeedback()
        refreshSecurityIntelligence()
    }

    func persistAlertFeedback() {
        if let json = try? JSONEncoder().encode(alertFeedback) {
            persist(.setting(StoreKey.alertFeedback, String(decoding: json, as: UTF8.self)))
        }
    }

    // MARK: - Custom alert rules

    public func addCustomRule(_ rule: CustomAlertRule) throws {
        var set = customRules
        try set.add(rule)
        replaceCustomRules(set)
    }

    /// Edits a rule in place: its list position, enabled state and hit counters stay.
    public func updateCustomRule(_ rule: CustomAlertRule) throws {
        var set = customRules
        try set.replace(rule)
        replaceCustomRules(set)
    }

    public func removeCustomRule(id: UUID) {
        var set = customRules
        set.remove(id: id)
        replaceCustomRules(set)
    }

    public func setCustomRuleEnabled(id: UUID, _ enabled: Bool) {
        var set = customRules
        set.setEnabled(id, enabled)
        replaceCustomRules(set)
    }

    /// Import Egron's own JSON export (or a bare array of rules). Returns counts and refused rules.
    @discardableResult
    public func importCustomRulesJSON(_ text: String) -> (added: Int, dropped: [String]) {
        let (rules, dropped) = CustomAlertRuleJSON.importRules(text)
        var set = customRules
        var added = 0
        var refused = dropped
        for rule in rules {
            // Re-importing an export must not create a second rule with the same id.
            if set.containsEquivalent(of: rule) { refused.append("\(rule.title): already present"); continue }
            if (try? set.add(rule)) != nil { added += 1 }
        }
        replaceCustomRules(set)
        return (added, refused)
    }

    /// Import a Sigma file (bounded subset — see `SigmaImport`). Returns rule count and the
    /// honest list of constructs that were left out.
    @discardableResult
    public func importSigmaFile(_ text: String) -> (added: Int, warnings: [String]) {
        var added = 0
        var warnings: [String] = []
        var set = customRules
        do {
            for result in try SigmaImport.convertFile(text) {
                warnings.append(contentsOf: result.warnings)
                for rule in result.rules where !set.containsEquivalent(of: rule) && (try? set.add(rule)) != nil { added += 1 }
            }
        } catch {
            warnings.append("\(error)")
        }
        replaceCustomRules(set)
        return (added, warnings)
    }

    public func exportCustomRulesJSON() throws -> String {
        try CustomAlertRuleJSON.exportRules(customRules.rules)
    }

    private func replaceCustomRules(_ set: CustomAlertRuleSet) {
        customRules = set
        persistCustomRules()
        refreshSecurityIntelligence()
    }

    /// Editor sheets commit a whole edited set at once (an edit is remove + re-add).
    public func replaceCustomRulesFromEditor(_ set: CustomAlertRuleSet) { replaceCustomRules(set) }

    func persistCustomRules() {
        guard let json = try? CustomAlertRuleJSON.exportRules(customRules.rules) else { return }
        persist(.setting(StoreKey.customAlertRules, json))
    }

    // MARK: - Act

    /// One-click block of an alert's destination across every application.
    public func blockSecurityAlert(_ alert: SecurityAlert) {
        guard !alert.entity.hasPrefix("app:") else { return }
        blockHost(alert.entity)
    }

    /// Temporary deny rule for an alert's destination: expires after `hours`
    /// and lands in the review queue unapproved, so answering an alert never
    /// raises a permanent wall by accident. Skipped when an equal-or-stronger
    /// deny rule already covers the destination.
    public func blockSecurityAlertTemporarily(_ alert: SecurityAlert, hours: Int = 24) {
        guard !alert.entity.hasPrefix("app:") else { return }
        blockHost(alert.entity, lifetime: .until(Date().addingTimeInterval(TimeInterval(hours) * 3_600)), unapproved: true)
    }

    /// Deny rule for a host or address, every application, any port.
    public func blockHost(_ host: String, lifetime: RuleLifetime = .forever, unapproved: Bool = false) {
        guard let g = defaultGroup else { return }
        let cond = RuleCondition(app: .any, server: serverMatcher(for: host), port: .any,
                                 transport: .any, direction: .outgoing)
        let same: (Rule) -> Bool = { $0.action == .deny && $0.condition == cond }
        if let existing = rules.first(where: same) {
            // A rule that lasts at least as long already covers the request; a permanent
            // block asked for over a temporary one makes that rule permanent instead.
            guard lifetime == .forever, existing.lifetime != .forever else { return }
            var upgraded = existing
            upgraded.lifetime = .forever
            upgraded.isUnapproved = existing.isUnapproved && unapproved
            updateRule(upgraded)
            return
        }
        addRule(Rule(action: .deny, condition: cond, lifetime: lifetime, groupID: g.id, isUnapproved: unapproved))
    }

    /// The server matcher for a host string: a hostname this machine already
    /// resolved wins, then CIDR literals, then the base domain.
    private func serverMatcher(for host: String) -> ServerMatcher {
        if let known = connections.first(where: { $0.endpoint.displayHost == host })?.endpoint.host {
            return .host(known)
        }
        if let cidr = CIDR(host) { return .cidr(cidr) }
        return .domain(DomainName.baseDomain(of: host))
    }

    /// Wiretap `rebaseline`: accept the process's recent behaviour as its new
    /// baseline — the "legit update, my bad" button for Flow Drift alerts.
    public func rebaselineFlowDNA(_ process: String) {
        guard flowDNA.rebaseline(process: process) else { return }
        refreshSecurityIntelligence()
    }

    /// Jump to the Network Monitor filtered on the alert's entity.
    public func showSecurityAlertInMonitor(_ alert: SecurityAlert) {
        navigate(to: .networkMonitor, search: alert.entity.hasPrefix("app:") ? String(alert.entity.dropFirst(4)) : alert.entity)
    }

    // MARK: - AI over the feed and the audit

    public func askAIAbout(alert: SecurityAlert, id: String) {
        askSecurityAI(id: id, facts: Self.securityAlertFacts(alert, verdicts: threatVerdicts))
    }

    public func askAIForAudit() {
        guard let audit = securityAudit else { return }
        var lines = [
            "Security audit score: \(audit.score)/100 (last 24 h).",
            "Critical alerts: \(audit.critical), warnings: \(audit.warning).",
        ]
        for (kind, count) in audit.alertCounts.sorted(by: { $0.value > $1.value }) { lines.append("\(kind.title): \(count)") }
        askSecurityAI(id: "security-audit", facts: lines.joined(separator: "\n") + "\n" + securityAlerts.prefix(8).map(\.message).joined(separator: "\n"))
    }

    private func askSecurityAI(id: String, facts: String) {
        guard aiConfigured, !aiBusyIDs.contains(id) else { return }
        aiBusyIDs.insert(id)
        let endpoint = settings.aiEndpointURL
        let model = settings.aiModel
        let explainer = aiExplainer
        Task { @MainActor [weak self] in
            defer { self?.aiBusyIDs.remove(id) }
            let request = ChatCompletion(model: model, messages: [
                .init(role: "system", content: """
                You are a security assistant inside Egron, a personal firewall. Given the detected findings, \
                give a short prioritised assessment: what looks genuinely risky, what is probably benign, and \
                the two or three concrete next steps a careful user should take. Plain language, no preamble. \
                End with exactly one final line of this form, naming the single best action for the user: \
                RECOMMENDATION: block | allow | monitor | log | none
                """),
                .init(role: "user", content: facts),
            ])
            do {
                let raw = try await explainer.complete(request, baseURL: endpoint)
                let (text, recommendation) = AlertExplainer.parseReply(raw)
                self?.aiExplanations[id] = text
                if let recommendation { self?.aiRecommendations[id] = recommendation }
            } catch {
                self?.aiExplanations[id] = "The model did not answer: \(error.localizedDescription)"
            }
        }
    }

    private static func securityAlertFacts(_ a: SecurityAlert, verdicts: [String: ThreatIntelVerdict]) -> String {
        var lines = [
            "Finding: \(a.kind.title): \(a.message)",
            "Severity: \(a.severity.rawValue)",
            "Applications involved: \(a.appNames.isEmpty ? "unknown" : a.appNames.joined(separator: ", "))",
        ]
        if let verdict = verdicts[a.entity] {
            lines.append("Reputation (\(verdict.provider.title)): \(verdict.status.rawValue), \(verdict.detail)")
        }
        return lines.joined(separator: "\n")
    }
}
