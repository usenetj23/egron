import Foundation

/// The rules that can take part in a decision, grouped by what a connection has to show for them to match, so a
/// decision looks at a handful of rules instead of every one. It only leaves out rules that cannot match; the
/// engine still checks every condition of each rule it hands back, so the result is the same as reading them all.
///
/// A rule sits in exactly one place: by its host, else by its domain, else by its address range (read once per
/// decision), else by the application it names, else in the remainder that every decision reads (any application,
/// a group, a path with no program).
struct RuleIndex: Sendable {
    /// Enabled rules in an active group, in the configuration's order.
    private let rules: [Rule]
    private var hosts: [String: [Int]] = [:]
    private var domains: [String: [Int]] = [:]
    private var ranges: [(range: CIDR, position: Int)] = []
    private var applications: [String: [Int]] = [:]
    private var remainder: [Int] = []

    init(rules all: [Rule], activeGroupIDs: Set<UUID>) {
        let kept = all.filter { $0.isEnabled && activeGroupIDs.contains($0.groupID) }
        rules = kept
        for (position, rule) in kept.enumerated() {
            switch rule.condition.server {
            case .host(let host): hosts[DomainName.normalize(host), default: []].append(position)
            case .domain(let domain): domains[DomainName.normalize(domain), default: []].append(position)
            case .cidr(let range): ranges.append((range, position))
            case .any, .group:
                if case .app(let ref) = rule.condition.app, let key = Self.key(of: ref) {
                    applications[key, default: []].append(position)
                } else {
                    remainder.append(position)
                }
            }
        }
    }

    private static func key(of ref: AppRef) -> String? {
        switch ref.identifyBy {
        case .signature: ref.bundleID.map { "b:" + $0 }
        case .path: ref.path.map { "p:" + $0 }
        }
    }

    /// The rules that might match this connection, in the configuration's order.
    func candidates(for request: ConnectionRequest) -> [Rule] {
        var positions = remainder
        if let host = request.host {
            let name = DomainName.normalize(host)
            positions += hosts[name] ?? []
            // `h == d || h.hasSuffix("." + d)`: the name itself and what follows each dot.
            var rest = Substring(name)
            while true {
                positions += domains[String(rest)] ?? []
                guard let dot = rest.firstIndex(of: ".") else { break }
                rest = rest[rest.index(after: dot)...]
            }
        }
        if !ranges.isEmpty, let address = request.ip.flatMap(IPAddress.init) {
            for entry in ranges where entry.range.contains(address) { positions.append(entry.position) }
        }
        if !applications.isEmpty {
            // A bundle matches by its own identifier, its helper's, or (for rules that hold a connection back) the
            // application it sits inside.
            var keys = Set<String>()
            let ids: [String?] = [request.app.bundleID, request.app.helperBundleID, request.app.containerBundleID]
            for id in ids {
                if let id { keys.insert("b:" + id) }
            }
            keys.insert("p:" + request.app.path)
            for key in keys { positions += applications[key] ?? [] }
        }
        positions.sort()
        return positions.map { rules[$0] }
    }
}
