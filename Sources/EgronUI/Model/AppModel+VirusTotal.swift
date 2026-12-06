import Foundation
import EgronCore

extension AppModel {
    /// VirusTotal is among the providers and has a key.
    var virusTotalAccount: ThreatIntelAccount? { settings.threatIntelAccounts.first { $0.provider == .virustotal } }
    public var virusTotalReady: Bool { virusTotalAccount != nil }

    /// Asks VirusTotal about an address, a domain or a URL the person typed or picked. One request, only on a click,
    /// counted against the same quota as the checks Egron makes by itself.
    public func checkAtVirusTotal(_ input: String) async -> Result<VirusTotalReport, VirusTotalFailure> {
        guard let account = virusTotalAccount else { return .failure(VirusTotalFailure(message: "Choose VirusTotal and enter its key in Settings, Threat Intelligence.")) }
        guard let target = VirusTotalReport.Target.detect(input) else {
            return .failure(VirusTotalFailure(message: "Enter a public address, a domain or a URL (http, https or ftp)."))
        }
        let now = clock()
        guard canUse(account, now: now) else {
            return .failure(VirusTotalFailure(message: "The request quota for this key is used up for now."))
        }
        let key = account.apiKey
        threatIntelCache.spend(.virustotal, apiKey: key, now: now)
        persistThreatIntelCache()
        do { return .success(try await threatIntelFetcher.virusTotal(target, apiKey: key)) }
        catch let failure as VirusTotalFailure { return .failure(failure) }
        catch { return .failure(VirusTotalFailure(message: String(error.localizedDescription.prefix(200)))) }
    }
}
