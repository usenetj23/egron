import Foundation
import EgronCore

extension AppModel {
    /// VirusTotal is the chosen provider and has a key.
    public var virusTotalReady: Bool { settings.threatIntelProvider == .virustotal && !settings.threatIntelAPIKey.isEmpty }

    /// Asks VirusTotal about an address, a domain or a URL the person typed or picked. One request, only on a click,
    /// counted against the same quota as the checks Egron makes by itself.
    public func checkAtVirusTotal(_ input: String) async -> Result<VirusTotalReport, VirusTotalFailure> {
        guard virusTotalReady else { return .failure(VirusTotalFailure(message: "Choose VirusTotal and enter its key in Settings, Threat Intelligence.")) }
        guard let target = VirusTotalReport.Target.detect(input) else {
            return .failure(VirusTotalFailure(message: "Enter a public address, a domain or a URL (http, https or ftp)."))
        }
        let now = clock()
        guard canSendThreatIntelCheck(now: now) else {
            return .failure(VirusTotalFailure(message: "The request quota for this key is used up for now."))
        }
        let key = settings.threatIntelAPIKey
        threatIntelCache.spend(.virustotal, apiKey: key, now: now)
        persistThreatIntelCache()
        do { return .success(try await threatIntelFetcher.virusTotal(target, apiKey: key)) }
        catch let failure as VirusTotalFailure { return .failure(failure) }
        catch { return .failure(VirusTotalFailure(message: String(error.localizedDescription.prefix(200)))) }
    }
}
