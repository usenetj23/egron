import Foundation
import EgronCore

extension AppModel {
    public var censysReady: Bool { !settings.censysToken.isEmpty }

    /// Asks Censys about one public address, only on a click, with the token from Settings.
    public func lookUpAtCensys(_ ip: String) {
        guard censysReady, !censysBusy.contains(ip) else { return }
        censysBusy.insert(ip)
        let token = settings.censysToken
        let organization = settings.censysOrganizationID
        let fetcher = threatIntelFetcher
        Task { @MainActor [weak self] in
            do {
                self?.censysReports[ip] = try await fetcher.censys(ip: ip, token: token, organizationID: organization)
                self?.censysProblems[ip] = nil
            } catch {
                self?.censysProblems[ip] = (error as? VirusTotalFailure)?.message ?? String(error.localizedDescription.prefix(200))
            }
            self?.censysBusy.remove(ip)
        }
    }
}
