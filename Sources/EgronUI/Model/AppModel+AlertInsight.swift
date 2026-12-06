import Foundation
import EgronCore

/// What the alert card says about a destination beyond its address. Everything is worked out on this Mac; only the
/// name lookup asks the system's DNS resolver, and only when the user turned host name lookups on or asks for one.
public struct AlertInsight {
    /// The reverse DNS name of an address that came without a host name. Its owner chooses it, so it is shown as a
    /// hint and never used for rules or for the suggestion.
    public var reverseName: String?
    public var owner: NetworkOwner?
    public var tracker: TrackerCatalog.Match?
    public var advice: ConnectionAdvisor.Advice
}

extension AppModel {
    public func alertInsight(for alert: PendingAlert) -> AlertInsight {
        let endpoint = alert.endpoint
        let tracker = trackerCatalog.match(host: endpoint.host)
        let signals = ConnectionAdvisor.Signals(
            threat: threatVerdicts[endpoint.ip]?.status,
            tracker: tracker.map { "\($0.tracker.name) (\($0.tracker.company))" },
            trackerIsNeeded: tracker?.tracker.isNeeded ?? false,
            looksGenerated: endpoint.host.flatMap(DGADetector.score(host:)) != nil,
            isSigned: alert.app.signing.isVerified,
            isSuspiciousPort: alert.direction == .outgoing && SecurityAlertEngine.suspiciousPorts[endpoint.port] != nil)
        let name = endpoint.host == nil ? resolvedHosts[endpoint.ip].flatMap { $0.isEmpty ? nil : $0 } : nil
        return AlertInsight(reverseName: name, owner: ownerDatabase.owner(ip: endpoint.ip), tracker: tracker,
                            advice: ConnectionAdvisor(rules: rules).advise(alert.request, signals: signals))
    }

    /// An address without a name, outside the local network, not asked about yet.
    public func canLookUpName(for alert: PendingAlert) -> Bool {
        guard alert.endpoint.host == nil, resolvedHosts[alert.endpoint.ip] == nil,
              let address = IPAddress(alert.endpoint.ip) else { return false }
        return !address.isLocalNetwork && alert.endpoint.onLocalSubnet != true
    }

    public func lookUpName(for alert: PendingAlert) async {
        guard canLookUpName(for: alert) else { return }
        let ip = alert.endpoint.ip
        let name = await reverseLookup(ip)
        resolvedHosts[ip] = name ?? ""
    }

    /// Run when an alert is shown: the lookups the user's settings already allow.
    public func prepareAlertInsight(for alert: PendingAlert) async {
        let ip = alert.endpoint.ip
        if settings.threatIntelProvider != .none, threatVerdicts[ip] == nil, threatIntelChecks[ip] == nil,
           alert.endpoint.onLocalSubnet != true, ThreatIntelFetcher.isShareable(ip) {
            refreshThreatVerdict(forIP: ip)
        }
        if settings.resolveHostNames { await lookUpName(for: alert) }
    }
}
