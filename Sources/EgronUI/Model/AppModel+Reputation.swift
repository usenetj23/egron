import Foundation
import EgronCore

extension AppModel {
    /// Asks every set-up provider that still has quota about one address, on a click. Each answer is kept under its
    /// provider, so the inspector can show them side by side. Local addresses are never sent.
    public func checkReputation(ofIP ip: String) {
        guard !reputationBusy.contains(ip), ThreatIntelFetcher.isShareable(ip) else { return }
        let now = clock()
        let accounts = settings.threatIntelAccounts.filter { canUse($0, now: now) }
        guard !accounts.isEmpty else { return }
        reputationBusy.insert(ip)
        for account in accounts { threatIntelCache.spend(account.provider, apiKey: account.apiKey, now: now) }
        persistThreatIntelCache()
        let fetcher = threatIntelFetcher
        Task { @MainActor [weak self] in
            await withTaskGroup(of: ThreatIntelVerdict.self) { group in
                for account in accounts {
                    group.addTask { await fetcher.check(ip: ip, provider: account.provider, apiKey: account.apiKey, baseURL: account.baseURL) }
                }
                for await verdict in group {
                    guard let self else { continue }
                    let key = accounts.first { $0.provider == verdict.provider }?.apiKey ?? ""
                    self.threatIntelSchedule.record(verdict, apiKey: key, now: self.clock())
                    self.threatIntelCache.record(verdict, apiKey: key, now: self.clock())
                    self.reputationAnswers[ip, default: [:]][verdict.provider] = verdict
                    if verdict.status != .error { self.threatVerdicts[ip] = verdict }
                }
            }
            self?.reputationBusy.remove(ip)
            self?.persistThreatIntelCache()
        }
    }

    /// The answers for an address in the order the providers are tried.
    public func reputationAnswers(forIP ip: String) -> [ThreatIntelVerdict] {
        let order = settings.threatIntelAccounts.map(\.provider)
        return (reputationAnswers[ip] ?? [:]).values.sorted {
            (order.firstIndex(of: $0.provider) ?? 99, $0.provider.rawValue) < (order.firstIndex(of: $1.provider) ?? 99, $1.provider.rawValue)
        }
    }

    /// Every answer as text for the model.
    func reputationFacts(forIP ip: String) -> String {
        reputationAnswers(forIP: ip).filter { $0.status != .error }
            .map { "Reputation (\($0.provider.title)): \($0.status.rawValue), \($0.detail)" }.joined(separator: "\n")
    }
}
