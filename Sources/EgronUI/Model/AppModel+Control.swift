import Foundation
import EgronCore

/// Command line access and configuration profiles.
extension AppModel {
    /// Listens for `egronctl` while the user has command line access turned on.
    public func syncControlServer() {
        guard let path = controlSocketPath else { return }
        guard settings.commandLineEnabled else {
            controlServer?.stop()
            controlServer = nil
            return
        }
        guard controlServer == nil else { return }
        do {
            controlServer = try ControlServer(path: path) { [weak self] request, reply in
                Task { @MainActor in
                    reply(await self?.handleControl(request) ?? ControlResponse(ok: false, output: "Egron is quitting"))
                }
            }
        } catch {
            fail("Command line access did not start", error.localizedDescription)
        }
    }

    func handleControl(_ request: ControlRequest) async -> ControlResponse {
        switch request.command {
        case .status:
            return ControlResponse(ok: true, output: [
                "filter: \(status.text)", "mode: \(mode.title)", "lockdown: \(lockdown ? "on" : "off")",
                "rules: \(rules.count)", "findings: \(securityAlerts.count)",
            ].joined(separator: "\n"))
        case .rulesList:
            let lines = rules.map { rule in
                "\(rule.id.uuidString)\t\(rule.action.rawValue)\t\(rule.isEnabled ? "enabled" : "disabled")\t\(rule.condition.summaryForCommandLine)"
            }
            return ControlResponse(ok: true, output: lines.joined(separator: "\n"))
        case .rulesExport:
            guard let data = try? exportRulesJSON() else { return ControlResponse(ok: false, output: "The rules could not be encoded") }
            return ControlResponse(ok: true, output: String(decoding: data, as: UTF8.self))
        case .alertsList:
            return ControlResponse(ok: true, output: String(decoding: AlertExport.data(securityAlerts, as: .csv), as: UTF8.self))
        case .verifyAudit:
            switch auditLog?.verify() {
            case .intact(let entries): return ControlResponse(ok: true, output: "intact, \(entries) entries")
            case .broken(let entry): return ControlResponse(ok: false, output: "changed at entry \(entry)")
            case nil: return ControlResponse(ok: false, output: "There is no audit log")
            }
        case .block:
            // The socket is a trust boundary: check again what the command line tool checked.
            guard let target = request.target, ControlRequest.isBlockable(target),
                  let ttl = request.ttl, ttl > 0, ttl <= ControlRequest.maximumTTL else {
                return ControlResponse(ok: false, output: "block needs a host or address and a time of at most 30 days")
            }
            let until = clock().addingTimeInterval(TimeInterval(ttl))
            blockHost(target, lifetime: .until(until), unapproved: true)
            auditLog?.append("command line block", "\(target) for \(ttl) s")
            return ControlResponse(ok: true, output: "blocked \(target) until \(until.formatted(.iso8601))")
        }
    }

    /// What this Mac would put into a profile for another.
    public var managementPolicy: ManagementPolicy {
        ManagementPolicy(blocklistURLs: blocklists.compactMap { $0.remoteURL?.absoluteString }.filter { $0.hasPrefix("https://") },
                         defaultMode: mode, lockdownOnCritical: settings.autoLockdownOnCritical,
                         dnsBlockedSuffixes: settings.dnsBlockedSuffixes)
    }

    /// Applies what tightens and returns one line per thing done or left alone.
    @discardableResult
    public func applyPolicy(_ policy: ManagementPolicy) async -> [String] {
        guard permitsChange(by: .user, raisesProtection: true) else { return [] }
        var report: [String] = []
        if let wanted = policy.defaultMode {
            if ManagementPolicy.stricter(wanted, than: mode) {
                setMode(wanted)
                report.append("Set the mode to \(wanted.title)")
            } else if wanted != mode {
                report.append("Kept the stricter mode \(mode.title)")
            }
        }
        if policy.lockdownOnCritical, !settings.autoLockdownOnCritical {
            updateSettings { $0.autoLockdownOnCritical = true }
            report.append("Turned on lockdown for critical findings")
        }
        let names = policy.dnsBlockedSuffixes.filter { !settings.dnsBlockedSuffixes.contains($0) }
        if !names.isEmpty {
            updateSettings { $0.dnsBlockedSuffixes += names }
            report.append("Added \(names.count) blocked DNS names")
        }
        for text in policy.blocklistURLs {
            guard let url = URL(string: text), !blocklists.contains(where: { $0.remoteURL == url }) else { continue }
            do {
                try await subscribeToBlocklist(url: url)
                report.append("Subscribed to \(text)")
            } catch {
                report.append("Could not subscribe to \(text): \(error.localizedDescription)")
            }
        }
        auditLog?.append("profile applied", report.joined(separator: "; "))
        return report
    }
}

private extension RuleCondition {
    /// The condition as one line of JSON with stable key order.
    var summaryForCommandLine: String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return String(decoding: (try? encoder.encode(self)) ?? Data(), as: UTF8.self)
    }
}
