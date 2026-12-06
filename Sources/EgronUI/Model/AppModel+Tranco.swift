import Foundation
import EgronCore

extension AppModel {
    /// The registrable domain a host name belongs to, or nil for an address or a name without a dot.
    public static func trancoDomain(of host: String) -> String? {
        guard IPAddress(host) == nil, host.contains(".") else { return nil }
        let base = DomainName.baseDomain(of: host)
        return base.contains(".") ? base : nil
    }

    /// Asks Tranco where the domain of a host ranks, only on a click. Only the domain is sent.
    public func lookUpAtTranco(_ domain: String) {
        guard !trancoBusy.contains(domain) else { return }
        trancoBusy.insert(domain)
        let fetcher = threatIntelFetcher
        Task { @MainActor [weak self] in
            do {
                self?.trancoRanks[domain] = try await fetcher.tranco(domain: domain)
                self?.trancoProblems[domain] = nil
            } catch {
                self?.trancoProblems[domain] = (error as? VirusTotalFailure)?.message ?? String(error.localizedDescription.prefix(200))
            }
            self?.trancoBusy.remove(domain)
        }
    }
}
