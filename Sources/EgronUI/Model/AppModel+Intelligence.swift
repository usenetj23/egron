import Foundation
import EgronCore

/// Opt-in intelligence: reputation verdicts for remote addresses and
/// natural-language explanations from a local OpenAI-compatible model.
/// Both are off by default; nothing leaves Egron unless the user turns a
/// feature on and supplies the provider or endpoint.
extension AppModel {
    // MARK: - Threat intelligence

    /// A short description of the threat-intel settings for the Settings screen.
    public var threatIntelSummary: String {
        switch settings.threatIntelProvider {
        case .none: "Off: Egron never asks a provider about your connections."
        case .opencti: "New remote addresses are checked against your OpenCTI platform."
        default: "New remote addresses are checked against \(settings.threatIntelProvider.title)."
        }
    }

    /// The verdict for an address, nil while unknown or when the check failed.
    public func threatVerdict(forIP ip: String) -> ThreatIntelVerdict? { threatVerdicts[ip] }

    /// Housekeeping pass: ask the provider about up to five remote addresses seen
    /// in the last hour that are due (no verdict, an expired one, or a failure whose
    /// back-off ran out; see `ThreatIntelSchedule`). Local addresses are never sent.
    func checkThreatIntelligence(now: Date = Date()) {
        threatIntelSchedule.prune(now: now)
        guard let account = activeThreatAccount(now: now) else { return }
        let provider = account.provider
        let key = account.apiKey
        let window = now.addingTimeInterval(-3_600)
        var candidates: [String] = []
        for connection in connections where connection.lastSeen >= window {
            let ip = connection.endpoint.ip
            guard connection.endpoint.onLocalSubnet != true, ThreatIntelFetcher.isShareable(ip),
                  threatIntelChecks[ip] == nil, !candidates.contains(ip),
                  threatIntelSchedule.isDue(ip: ip, provider: provider, apiKey: key,
                                            verdict: threatVerdicts[ip], now: now) else { continue }
            candidates.append(ip)
        }
        // Addresses never asked about come before refreshing yesterday's answers.
        let unknown = candidates.filter { threatVerdicts[$0] == nil }
        let stale = candidates.filter { threatVerdicts[$0] != nil }
        for ip in (unknown + stale).prefix(5) { startThreatIntelCheck(ip, now: now) }
    }

    /// Checks sent today with the key of this account.
    public func threatChecksToday(_ account: ThreatIntelAccount) -> Int {
        threatIntelCache.used(account.provider, apiKey: account.apiKey, now: clock())
    }

    /// AbuseIPDB checks sent today with the current key.
    public var abuseIPDBChecksToday: Int {
        threatIntelCache.used(.abuseipdb, apiKey: settings.threatIntelAPIKey, now: clock())
    }

    /// Whether this account can take one more check now: under its limit, not blocked by the provider, key not refused.
    func canUse(_ account: ThreatIntelAccount, now: Date) -> Bool {
        threatIntelSchedule.providerAvailable(account.provider, apiKey: account.apiKey, now: now)
            && threatIntelCache.canSend(account.provider, apiKey: account.apiKey, dailyLimit: account.dailyLimit, now: now)
    }

    /// The first provider, main one first, that can take a check now. Nil when none can.
    public func activeThreatAccount(now: Date? = nil) -> ThreatIntelAccount? {
        let now = now ?? clock()
        return settings.threatIntelAccounts.first { canUse($0, now: now) }
    }

    func canSendThreatIntelCheck(now: Date) -> Bool { activeThreatAccount(now: now) != nil }

    func persistThreatIntelCache() {
        guard let data = try? JSONEncoder().encode(threatIntelCache) else { return }
        persist(.setting(StoreKey.threatIntelCache, String(decoding: data, as: UTF8.self)))
    }

    /// Re-check one address, from the inspector or the graph card. An answer that is still fresh is kept.
    public func refreshThreatVerdict(forIP ip: String) {
        guard settings.threatIntelProvider != .none else { return }
        let now = clock()
        guard threatIntelChecks[ip] == nil, canSendThreatIntelCheck(now: now) else { return }
        if let verdict = threatVerdicts[ip], settings.threatIntelAccounts.contains(where: { $0.provider == verdict.provider }),
           ThreatIntelSchedule.isFresh(verdict, now: now) { return }
        startThreatIntelCheck(ip, now: now)
    }

    private func startThreatIntelCheck(_ ip: String, now: Date) {
        guard let account = activeThreatAccount(now: now) else { return }
        let provider = account.provider
        let key = account.apiKey
        let base = account.baseURL
        let fetcher = threatIntelFetcher
        if ThreatIntelFetcher.isShareable(ip) {
            threatIntelCache.spend(provider, apiKey: key, now: now)
            persistThreatIntelCache()
        }
        threatIntelChecks[ip] = Task { @MainActor [weak self] in
            let verdict = await fetcher.check(ip: ip, provider: provider, apiKey: key, baseURL: base)
            guard let self, !Task.isCancelled else { return }
            self.threatIntelChecks[ip] = nil
            self.threatIntelSchedule.record(verdict, apiKey: key, now: self.clock())
            self.threatIntelCache.record(verdict, apiKey: key, now: self.clock())
            self.persistThreatIntelCache()
            guard verdict.status != .error else { return }
            self.threatVerdicts[ip] = verdict
        }
    }

    // MARK: - AI explanations

    public var aiConfigured: Bool {
        guard settings.aiExplanationsEnabled else { return false }
        let provider = settings.aiProvider
        switch provider {
        case .custom: return !settings.aiEndpointURL.trimmingCharacters(in: .whitespaces).isEmpty
        case .apple: return AppleOnDeviceModel.unavailableReason == nil
        default: return !aiModelName.isEmpty && (!provider.needsKey || aiKeyed.contains(provider))
        }
    }

    /// Whether what is asked about leaves this Mac.
    var aiLeavesMac: Bool {
        switch settings.aiProvider {
        case .apple, .ollama: false
        case .custom: !AlertExplainer.isLoopback(settings.aiEndpointURL)
        default: true
        }
    }

    var aiModelName: String {
        let name = settings.aiProvider == .custom ? settings.aiModel : settings.aiProviderModels[settings.aiProvider.rawValue] ?? ""
        return name.trimmingCharacters(in: .whitespaces)
    }

    func setAIModelName(_ name: String) {
        updateSettings(by: .user) { settings in
            if settings.aiProvider == .custom { settings.aiModel = name } else { settings.aiProviderModels[settings.aiProvider.rawValue] = name }
        }
    }

    private static func keyID(_ provider: AIProvider) -> UUID {
        let index = AIProvider.allCases.firstIndex(of: provider) ?? 0
        return UUID(uuid: (0xA1, 0x9E, 0x7A, 0x10, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, UInt8(index)))
    }

    func useAIKeys(_ store: any FeedCredentialStore) {
        aiCredentials = store
        aiKeyed = Set(AIProvider.allCases.filter { $0.needsKey && !(store.apiKey(for: Self.keyID($0)) ?? "").isEmpty })
    }

    /// Saves the key in the Keychain; an empty one removes it.
    func setAIKey(_ key: String, for provider: AIProvider) {
        let key = key.trimmingCharacters(in: .whitespacesAndNewlines)
        aiModelProblem = nil
        guard !key.isEmpty else {
            aiCredentials.removeAPIKey(for: Self.keyID(provider))
            aiKeyed.remove(provider)
            return
        }
        do {
            try aiCredentials.setAPIKey(key, for: Self.keyID(provider))
            aiKeyed.insert(provider)
        } catch {
            aiModelProblem = "The key could not be saved to the Keychain."
        }
    }

    func aiKey(for provider: AIProvider) -> String {
        provider.needsKey ? aiCredentials.apiKey(for: Self.keyID(provider)) ?? "" : ""
    }

    /// Asks the provider which models it offers.
    func loadAIModels() async {
        let provider = settings.aiProvider
        aiModelProblem = nil
        do {
            aiModelChoices[provider] = try await aiExplainer.models(provider: provider, baseURL: settings.aiEndpointURL,
                                                                   apiKey: aiKey(for: provider))
        } catch {
            aiModelProblem = error.localizedDescription
        }
    }

    public func aiExplanation(for id: String) -> String? { aiExplanations[id] }
    public func aiBusy(for id: String) -> Bool { aiBusyIDs.contains(id) }

    /// Ask the model about a connection that was recorded or is waiting in an alert.
    public func askAIAbout(connection: Connection, id: String) { askAI(id: id, facts: connectionFacts(connection)) }
    public func askAIAbout(alert: PendingAlert, id: String) { askAI(id: id, facts: alertFacts(alert)) }
    /// Ask the model whether a rule is sensible, too broad or no longer needed.
    public func askAIAbout(rule: Rule) { askAI(id: Self.aiRuleID(rule), facts: ruleFacts(rule), system: Self.rulePrompt) }
    public static func aiRuleID(_ rule: Rule) -> String { "rule:\(rule.id.uuidString)" }

    public func clearAIExplanation(for id: String) { aiExplanations.removeValue(forKey: id); aiRecommendations.removeValue(forKey: id) }

    public func aiRecommendation(for id: String) -> AIRecommendation? { aiRecommendations[id] }

    /// The most recent recorded connection for a graph node, used as the AI subject.
    public func connectionForGraphHost(_ host: String) -> Connection? {
        connections.filter { $0.endpoint.displayHost == host }.max { $0.lastSeen < $1.lastSeen }
    }

    /// Blocks a Traffic graph node. A node is keyed by the connection's own host name or, when the kernel gave
    /// none, by its address. Address nodes block their addresses (one CIDR rule each), never the reverse-DNS
    /// name shown as their label: that name is chosen by whoever runs the reverse zone and never matches the flow.
    public func blockGraphHost(_ id: String, ips: [String]) {
        guard ips.contains(id) else { blockHost(id); return }
        for ip in ips where CIDR(ip) != nil { blockHost(ip) }
    }

    /// Ask the model about a pcap digest produced by PCAPExport's reader.
    public func askAIAboutPCAP(file: String, digest: String) { askAI(id: "pcap:\(file)", facts: digest) }

    func askAIAboutCapture(file: String, analysis: CaptureAnalysis) {
        askAIAboutPCAP(file: file, digest: analysis.digest(includingText: !aiLeavesMac))
    }

    private static let connectionPrompt = """
        You are a security assistant inside Egron, a personal firewall. Explain the connection \
        in two or three short sentences: what it most likely is, whether it looks risky, and what \
        the user could check or do. Plain language, no preamble, no lists.
        Finish with one final line exactly: RECOMMENDATION: block|allow|monitor|log|none, picking \
        the single most sensible action (block = deny it, allow = keep it, monitor = allow it but ask again \
        each time, log = nothing to do but record it, none = leave it alone). Your text and this line must agree. \
        Addresses of big shared clouds (Google, Amazon, Microsoft, Cloudflare) are often flagged by reputation \
        services because of other tenants, so weigh that.
        """

    static let reportPrompt = """
        You are a security assistant inside Egron, a personal firewall. The user looked up an address, domain or URL at \
        VirusTotal. Judge the result in two or three short sentences: how worrying it is, what the detections or the owner \
        suggest, and what to do about the address and the application if one is given. Detections by a few obscure engines \
        are often false alarms. Plain language, no preamble, no lists.
        Finish with one final line exactly: RECOMMENDATION: block|allow|monitor|log|none, picking \
        the single most sensible action (block = deny it, allow = keep it, monitor = allow it but ask again \
        each time, log = nothing to do but record it, none = leave it alone). Your text and this line must agree. \
        Addresses of big shared clouds (Google, Amazon, Microsoft, Cloudflare) are often flagged by reputation \
        services because of other tenants, so weigh that.
        """

    private static let rulePrompt = """
        You are a security assistant inside Egron, a personal firewall. Review the rule in two or three short \
        sentences: what it allows or blocks, whether it is broader than it needs to be, and whether it looks \
        unused or redundant from its activity. Plain language, no preamble, no lists.
        """

    private func ruleFacts(_ rule: Rule) -> String {
        var lines = [
            "Rule: \(ruleSentence(rule))",
            "Action: \(rule.action.title)",
            "Enabled: \(rule.isEnabled ? "yes" : "no")",
            "Expires: \(rule.lifetime == .forever ? "never" : rule.lifetime.title)",
            "Matches so far: \(rule.matchCount)",
            "Last match: \(rule.lastMatchedAt == nil ? "never" : Formatting.relativeTime(from: rule.lastMatchedAt))",
            "Created: \(Formatting.shortDate(rule.createdAt))",
        ]
        if !rule.notes.isEmpty { lines.append("Notes: \(rule.notes)") }
        return lines.joined(separator: "\n")
    }

    func askAI(id: String, facts: String, system: String? = nil) {
        guard aiConfigured, !aiBusyIDs.contains(id) else { return }
        aiBusyIDs.insert(id)
        let endpoint = settings.aiEndpointURL
        let model = aiModelName
        let provider = settings.aiProvider
        let key = aiKey(for: provider)
        let explainer = aiExplainer
        let system = system ?? Self.connectionPrompt
        Task { @MainActor [weak self] in
            defer { self?.aiBusyIDs.remove(id) }
            let request = ChatCompletion(model: model, messages: [
                .init(role: "system", content: system),
                .init(role: "user", content: facts),
            ])
            do {
                let raw = try await explainer.complete(request, baseURL: endpoint, provider: provider, apiKey: key)
                let (text, recommendation) = AlertExplainer.parseReply(raw)
                self?.aiExplanations[id] = text
                if let recommendation, recommendation != .none { self?.aiRecommendations[id] = recommendation }
            } catch {
                self?.aiExplanations[id] = "The model did not answer: \(error.localizedDescription)"
            }
        }
    }

    func connectionFacts(_ c: Connection) -> String {
        var lines = [
            "App: \(c.app.name)",
            "To: \(c.endpoint.displayHost) port \(c.servicePort) (\(c.endpoint.transport.title), \(c.direction.title))",
            "Verdict at the time: \(c.isDenied ? "blocked by Egron" : "allowed")",
            "Bytes: sent \(c.bytesSent), received \(c.bytesReceived)",
        ]
        if let geo = c.endpoint.geo, !geo.isLocal { lines.append("Where: \(geo.city.isEmpty ? geo.country : geo.city), \(geo.country)") }
        if let shodan = shodanReports[c.endpoint.ip] { lines.append(shodan.summary) }
        if let censys = censysReports[c.endpoint.ip] { lines.append(censys.summary) }
        if let host = c.endpoint.host, let domain = Self.trancoDomain(of: host), let rank = trancoRanks[domain] { lines.append(rank.summary) }
        let answers = reputationFacts(forIP: c.endpoint.ip)
        if !answers.isEmpty {
            lines.append(answers)
        } else if let verdict = threatVerdicts[c.endpoint.ip] {
            lines.append("Reputation (\(verdict.provider.title)): \(verdict.status.rawValue), \(verdict.detail)")
        }
        return lines.joined(separator: "\n")
    }

    func alertFacts(_ a: PendingAlert) -> String {
        let insight = alertInsight(for: a)
        var lines = [
            "App: \(a.app.name)",
            "Wants: \(a.endpoint.displayHost) port \(a.endpoint.servicePort(a.direction)) (\(a.endpoint.transport.title), \(a.direction.title))",
            "Attempts so far: \(a.attemptCount)",
            "Address: \(a.endpoint.ip)",
            "Signature: \(a.app.signing.summary)",
        ]
        if let name = insight.reverseName { lines.append("Reverse DNS name (chosen by the address owner): \(name)") }
        if let owner = insight.owner { lines.append("Network owner: \(owner.organization), AS\(owner.number)") }
        if let match = insight.tracker { lines.append("Known tracker: \(match.tracker.name) by \(match.tracker.company), \(match.tracker.category.title)") }
        if let verdict = threatVerdicts[a.endpoint.ip] {
            lines.append("Reputation (\(verdict.provider.title)): \(verdict.status.rawValue), \(verdict.detail)")
        }
        if let geo = a.endpoint.geo, !geo.isLocal { lines.append("Where: \(geo.city.isEmpty ? geo.country : geo.city), \(geo.country)") }
        return lines.joined(separator: "\n")
    }
}
