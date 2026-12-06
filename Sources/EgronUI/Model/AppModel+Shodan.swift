import Foundation
import EgronCore

extension AppModel {
    public var shodanReady: Bool { !settings.shodanAPIKey.isEmpty }

    /// Asks Shodan about one public address, only on a click, with the key from Settings.
    public func lookUpAtShodan(_ ip: String) {
        guard shodanReady, !shodanBusy.contains(ip) else { return }
        shodanBusy.insert(ip)
        let key = settings.shodanAPIKey
        let fetcher = threatIntelFetcher
        Task { @MainActor [weak self] in
            do {
                let report = try await fetcher.shodan(ip: ip, apiKey: key)
                self?.shodanReports[ip] = report
                self?.shodanProblems[ip] = nil
            } catch {
                self?.shodanProblems[ip] = (error as? VirusTotalFailure)?.message ?? String(error.localizedDescription.prefix(200))
            }
            self?.shodanBusy.remove(ip)
        }
    }
}
