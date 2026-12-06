import Foundation
import EgronCore

/// What Tidy Up proposes for a finding.
enum TidyStep: Equatable {
    case delete, turnOff, review

    var title: String {
        switch self {
        case .delete: "Delete the rule"
        case .turnOff: "Turn the rule off"
        case .review: "Check the new version, then update the rule"
        }
    }
}

extension AppModel {
    public static let tidyUpWindowID = "tidy-up"
    /// How many recorded destinations are listed, and sent to a model the user asks.
    static let tidyDestinationLimit = 5

    func tidyStep(for kind: RuleSuggestionKind) -> TidyStep {
        switch kind {
        case .redundant, .appMissing: .delete
        case .unused: .turnOff
        case .programChanged: .review
        }
    }

    /// What the user's other rules, and local risk signals, say about the connections this rule decides.
    func tidyAdvice(for rule: Rule) -> ConnectionAdvisor.Advice {
        let host: String?
        switch rule.condition.server {
        case .host(let name), .domain(let name): host = name
        case .any, .cidr: host = nil
        }
        var ref: AppRef?
        if case .app(let found) = rule.condition.app { ref = found }
        guard ref != nil || host != nil else { return .none }

        var port: UInt16 = 0
        if case .single(let number) = rule.condition.port { port = number }
        let app = AppIdentity(name: ref?.name ?? "Any app", bundleID: ref?.bundleID, path: ref?.path ?? "",
                              signing: CodeSigning(kind: ref?.identifyBy == .signature ? .developerID : .unsigned))
        let tracker = trackerCatalog.match(host: host)
        let signals = ConnectionAdvisor.Signals(
            tracker: tracker.map { "\($0.tracker.name) (\($0.tracker.company))" },
            trackerIsNeeded: tracker?.tracker.isNeeded ?? false,
            looksGenerated: host.flatMap(DGADetector.score(host:)) != nil,
            isSigned: ref.map { $0.identifyBy == .signature } ?? true,
            isSuspiciousPort: SecurityAlertEngine.suspiciousPorts[port] != nil)
        let others = rules.filter { $0.id != rule.id && $0.condition != rule.condition }
        let request = ConnectionRequest(app: app, endpoint: Endpoint(host: host, ip: "", port: port, transport: .tcp),
                                        direction: .outgoing, interface: .wifi)
        return ConnectionAdvisor(rules: others).advise(request, signals: signals)
    }

    /// Recorded connections this rule decided, newest first.
    func connectionsDecided(by id: UUID) -> [Connection] {
        connections.filter { $0.verdict.source == .rule(id) }.sorted { $0.lastSeen > $1.lastSeen }
    }

    /// Whether the rule's application is installed, for the details Tidy Up shows.
    func isInstalled(_ ref: AppRef) -> Bool { appInstalled(ref) }

    /// The description of a rule sent to the model the user configured. No file paths.
    func ruleFacts(_ rule: Rule, finding: RuleSuggestion) -> String {
        var lines = ["Rule: \(ruleSentence(rule))", "Finding: \(finding.kind.tag)"]
        if case .app(let ref) = rule.condition.app {
            lines.append("App: \(ref.name)" + (ref.bundleID.map { " (\($0))" } ?? ""))
        }
        lines.append("Port: \(rule.condition.port.title), protocol: \(rule.condition.transport.title), direction: \(rule.condition.direction.title)")
        lines.append("Matched \(rule.matchCount) times" + (rule.lastMatchedAt.map { ", last on \(Formatting.shortDate($0))" } ?? ""))
        if let cover = self.rule(id: finding.coveredBy) { lines.append("Covered by: \(ruleSentence(cover))") }
        let hosts = Array(Set(connectionsDecided(by: rule.id).map(\.endpoint.displayHost))).sorted().prefix(Self.tidyDestinationLimit)
        if !hosts.isEmpty { lines.append("Recent destinations: \(hosts.joined(separator: ", "))") }
        return lines.joined(separator: "\n")
    }

    func tidyAIID(for rule: Rule) -> String { "rule:\(rule.id.uuidString)" }

    func askAIAbout(rule: Rule, finding: RuleSuggestion) {
        askAI(id: tidyAIID(for: rule), facts: ruleFacts(rule, finding: finding), system: """
            You are a security assistant inside Egron, a personal firewall. The user is tidying firewall rules. \
            In two or three short sentences say what the program and destination most likely are, whether the \
            rule still looks needed, and whether to delete it, turn it off or keep it. Plain language, no \
            preamble, no lists.
            """)
    }

    /// Selects the rule in the main window's Rules screen.
    func showInRules(_ id: UUID) {
        rulesScope = .all
        select(.rules)
        selectedRuleID = id
        windowOpener?()
    }
}
