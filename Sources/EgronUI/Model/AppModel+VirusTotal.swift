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
        virusTotalBusy.insert(target.text)
        defer { virusTotalBusy.remove(target.text) }
        do {
            let report = try await threatIntelFetcher.virusTotal(target, apiKey: key)
            virusTotalReports[target.text] = report
            virusTotalProblems[target.text] = nil
            return .success(report)
        } catch {
            let message = (error as? VirusTotalFailure)?.message ?? String(error.localizedDescription.prefix(200))
            virusTotalProblems[target.text] = message
            return .failure(VirusTotalFailure(message: message))
        }
    }

    /// The key an answer is stored under, for the AI text about it.
    public static func virusTotalAIID(_ text: String) -> String { "vt:\(text)" }

    /// Hand the answer, and the connection it was asked for if any, to the model for a judgement and a suggested action.
    public func askAIAboutVirusTotal(_ report: VirusTotalReport, connection: Connection? = nil) {
        var facts = report.summary
        if let connection { facts = connectionFacts(connection) + "\n\n" + facts }
        askAI(id: Self.virusTotalAIID(report.target.text), facts: facts, system: Self.reportPrompt)
    }
}
