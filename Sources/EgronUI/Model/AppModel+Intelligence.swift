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
        let provider = settings.threatIntelProvider
        let key = settings.threatIntelAPIKey
        guard provider != .none, !key.isEmpty else { return }
        threatIntelSchedule.prune(now: now)
        guard threatIntelSchedule.providerAvailable(provider, apiKey: key, now: now) else { return }
        let window = now.addingTimeInterval(-3_600)
        var candidates: [String] = []
        for connection in connections where connection.lastSeen >= window {
            let ip = connection.endpoint.ip
            guard connection.endpoint.onLocalSubnet != true, ThreatIntelFetcher.isShareable(ip),
                  threatIntelChecks[ip] == nil, !candidates.contains(ip),
                  threatIntelSchedule.isDue(ip: ip, provider: provider, apiKey: key,
                                            verdict: threatVerdicts[ip], now: now) else { continue }
            candidates.append(ip)
            if candidates.count >= 5 { break }
        }
        for ip in candidates { startThreatIntelCheck(ip) }
    }

    /// Re-check one address now, from the inspector or the graph card.
    public func refreshThreatVerdict(forIP ip: String) {
        guard settings.threatIntelProvider != .none else { return }
        threatIntelChecks[ip]?.cancel()
        threatIntelChecks[ip] = nil
        startThreatIntelCheck(ip)
    }

    private func startThreatIntelCheck(_ ip: String) {
        let provider = settings.threatIntelProvider
        let key = settings.threatIntelAPIKey
        let base = settings.threatIntelBaseURL
        let fetcher = threatIntelFetcher
        threatIntelChecks[ip] = Task { @MainActor [weak self] in
            let verdict = await fetcher.check(ip: ip, provider: provider, apiKey: key, baseURL: base)
            guard let self, !Task.isCancelled else { return }
            self.threatIntelChecks[ip] = nil
            self.threatIntelSchedule.record(verdict, apiKey: key, now: Date())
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
        the single most sensible action (block = deny it, allow = keep it, monitor = watch it, \
        log = nothing to do but record it, none = leave it alone).
        """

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

    private func connectionFacts(_ c: Connection) -> String {
        var lines = [
            "App: \(c.app.name)",
            "To: \(c.endpoint.displayHost) port \(c.endpoint.port) (\(c.endpoint.transport.title), \(c.direction.title))",
            "Verdict at the time: \(c.isDenied ? "blocked by Egron" : "allowed")",
            "Bytes: sent \(c.bytesSent), received \(c.bytesReceived)",
        ]
        if let geo = c.endpoint.geo, !geo.isLocal { lines.append("Where: \(geo.city.isEmpty ? geo.country : geo.city), \(geo.country)") }
        if let verdict = threatVerdicts[c.endpoint.ip] {
            lines.append("Reputation (\(verdict.provider.title)): \(verdict.status.rawValue), \(verdict.detail)")
        }
        return lines.joined(separator: "\n")
    }

    func alertFacts(_ a: PendingAlert) -> String {
        let insight = alertInsight(for: a)
        var lines = [
            "App: \(a.app.name)",
            "Wants: \(a.endpoint.displayHost) port \(a.endpoint.port) (\(a.endpoint.transport.title), \(a.direction.title))",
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
