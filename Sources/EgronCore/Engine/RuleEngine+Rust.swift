import Foundation

extension RuleEngine {
    /// What the Rust engine decided, with the reasons the Swift engine would have written. `RuleEngineTests` and
    /// `RustEngineTests` hold the two to the same words.
    func rustVerdict(_ request: ConnectionRequest, now: Date, monitoring: Bool) -> Verdict {
        let country = rust?.usesGeo == true ? request.ip.flatMap { countryLookup?($0) } : nil
        guard let decision = rust?.decide(request, country: country, now: now, monitoring: monitoring) else {
            // The request could not be handed over. The filter decides what leaves the Mac, so this is not allowed.
            return Verdict(action: .deny, source: .lockdown, reason: "The connection could not be evaluated, so it was denied")
        }
        let verdict = verdict(for: decision, request, now: now)
        guard let would = decision.would else { return verdict }
        return Verdict(action: .allow, source: verdict.source,
                       reason: "Monitoring mode: “\(verdict.reason)” would have \(would.title.lowercased()); the connection was allowed")
    }

    private func verdict(for d: RustDecision, _ request: ConnectionRequest, now: Date) -> Verdict {
        let action = d.would ?? d.action
        let cfg = configuration
        func changed() -> String { hasChangedProgramRule(request, now: now) ? "The program changed since its rule was made. " : "" }
        switch d.source {
        case 0:
            let rule = cfg.rules[d.rule ?? 0]
            return Verdict(action: rule.action, source: .rule(rule.id), reason: rule.title(appGroups: cfg.appGroups))
        case 1:
            let name = blocklistNames[d.list] ?? "blocklist"
            let entry = d.entry ?? ""
            return Verdict(action: .deny, source: .blocklist(id: d.list, entry: entry), reason: "Blocked by blocklist “\(name)” (matches \(entry))")
        case 2:
            let reason = switch d.mode {
            case .alert: "No rule matched: Alert Mode asks you"
            case .silentAllow: "No rule matched: Silent Allow lets it through"
            case .silentDeny: "No rule matched: Silent Deny blocks it"
            }
            return Verdict(action: action, source: .modeDefault(d.mode), reason: changed() + reason)
        case 3:
            return Verdict(action: action, source: .incomingDefault,
                           reason: changed() + "No rule matched: incoming connections are \(action == .allow ? "allowed" : "denied") by default")
        case 4: return Verdict(action: .allow, source: .filterDisabled, reason: "Filter is off, connection not evaluated")
        case 5: return Verdict(action: .allow, source: .systemEssential, reason: "Network address setup by macOS, always allowed")
        case 6:
            return Verdict(action: .allow, source: .localNetworkIncoming, reason: "No rule matched: incoming connections from the local network are allowed")
        case 7:
            let until = cfg.pause?.until.map { "until " + $0.formatted(date: .omitted, time: .shortened) } ?? "until the Mac restarts"
            return Verdict(action: .allow, source: .paused, reason: "Protection is paused \(until), so every connection is allowed")
        default:
            if let index = d.rule {
                let rule = cfg.rules[index]
                return Verdict(action: .deny, source: .lockdown,
                               reason: "Lockdown is on: only Allow rules pass (“\(rule.title(appGroups: cfg.appGroups))” would have \(rule.action.title.lowercased()))")
            }
            if request.direction == .incoming {
                return Verdict(action: .deny, source: .lockdown, reason: "Lockdown is on: incoming connections need an explicit Allow rule")
            }
            if action == .allow {
                return Verdict(action: .allow, source: .lockdown, reason: "Lockdown is on: the local network stays reachable")
            }
            return Verdict(action: .deny, source: .lockdown, reason: changed() + "Lockdown is on: only connections with an Allow rule go through")
        }
    }
}
