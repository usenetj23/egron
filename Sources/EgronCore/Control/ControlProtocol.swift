import Foundation

/// What `egronctl` can ask the running app. Everything reads, except `block`, which only adds a deny rule that
/// expires.
public struct ControlRequest: Codable, Equatable, Sendable {
    public enum Command: String, Codable, Sendable { case status, rulesList, rulesExport, alertsList, verifyAudit, block }

    public var command: Command
    public var target: String?
    /// Seconds the block lasts.
    public var ttl: Int?

    public static let maximumTTL = 30 * 86_400
    public static let usage = """
    usage: egronctl status
           egronctl rules list | rules export
           egronctl alerts list
           egronctl block <host or address> --ttl <number>m|h|d
           egronctl verify-audit
    """

    public init(command: Command, target: String? = nil, ttl: Int? = nil) {
        self.command = command; self.target = target; self.ttl = ttl
    }

    public init?(arguments: [String]) {
        switch arguments.first {
        case "status" where arguments.count == 1: self.init(command: .status)
        case "verify-audit" where arguments.count == 1: self.init(command: .verifyAudit)
        case "rules" where arguments == ["rules", "list"]: self.init(command: .rulesList)
        case "rules" where arguments == ["rules", "export"]: self.init(command: .rulesExport)
        case "alerts" where arguments == ["alerts", "list"]: self.init(command: .alertsList)
        case "block" where arguments.count == 4 && arguments[2] == "--ttl":
            guard Self.isBlockable(arguments[1]), let ttl = Self.seconds(arguments[3]) else { return nil }
            self.init(command: .block, target: arguments[1], ttl: ttl)
        default: return nil
        }
    }

    public static func isBlockable(_ target: String) -> Bool {
        IPAddress(target) != nil || (DomainName.isValid(target) && target.contains("."))
    }

    private static func seconds(_ text: String) -> Int? {
        guard let unit = text.last.flatMap({ ["m": 60, "h": 3_600, "d": 86_400][$0] }),
              let count = Int(text.dropLast()), count > 0, count <= maximumTTL / unit else { return nil }
        return count * unit
    }
}

public struct ControlResponse: Codable, Equatable, Sendable {
    public var ok: Bool
    public var output: String

    public init(ok: Bool, output: String) { self.ok = ok; self.output = output }
}
