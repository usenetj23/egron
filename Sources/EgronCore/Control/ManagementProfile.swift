import Foundation

/// The policy a configuration profile file can carry between Macs. Importing it only ever tightens: it adds
/// blocklists and blocked names, raises the operating mode and turns protections on.
public struct ManagementPolicy: Equatable, Sendable {
    public static let payloadType = "io.egron.app.policy"
    private static let maximumBytes = 1_048_576

    public var blocklistURLs: [String]
    public var defaultMode: OperatingMode?
    public var lockdownOnCritical: Bool
    public var dnsBlockedSuffixes: [String]

    public init(blocklistURLs: [String] = [], defaultMode: OperatingMode? = nil, lockdownOnCritical: Bool = false,
                dnsBlockedSuffixes: [String] = []) {
        self.blocklistURLs = blocklistURLs; self.defaultMode = defaultMode
        self.lockdownOnCritical = lockdownOnCritical; self.dnsBlockedSuffixes = dnsBlockedSuffixes
    }

    public static func stricter(_ mode: OperatingMode, than other: OperatingMode) -> Bool {
        func rank(_ mode: OperatingMode) -> Int { mode == .silentAllow ? 0 : mode == .alert ? 1 : 2 }
        return rank(mode) > rank(other)
    }

    public func profile() throws -> Data {
        var payload: [String: Any] = [
            "PayloadType": Self.payloadType, "PayloadVersion": 1, "PayloadIdentifier": "io.egron.app.policy.settings",
            "PayloadUUID": UUID().uuidString, "PayloadDisplayName": "Egron policy",
            "BlocklistURLs": blocklistURLs, "AutoLockdownOnCritical": lockdownOnCritical, "DNSBlockedSuffixes": dnsBlockedSuffixes,
        ]
        if let defaultMode { payload["DefaultMode"] = defaultMode.rawValue }
        let root: [String: Any] = [
            "PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "io.egron.app.policy",
            "PayloadUUID": UUID().uuidString, "PayloadDisplayName": "Egron policy", "PayloadContent": [payload],
        ]
        return try PropertyListSerialization.data(fromPropertyList: root, format: .xml, options: 0)
    }

    /// `ignored` names the keys and values the file held that Egron does not apply.
    public static func read(_ data: Data) throws -> (policy: ManagementPolicy, ignored: [String]) {
        guard data.count <= maximumBytes,
              let root = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              let payload = (root["PayloadContent"] as? [[String: Any]])?.first(where: { $0["PayloadType"] as? String == payloadType })
        else { throw CocoaError(.propertyListReadCorrupt) }
        var policy = ManagementPolicy()
        var ignored: [String] = []
        for (key, value) in payload where !key.hasPrefix("Payload") {
            switch (key, value) {
            case ("BlocklistURLs", let urls as [String]):
                policy.blocklistURLs = urls.filter { URL(string: $0)?.scheme?.lowercased() == "https" }
                ignored += urls.filter { !policy.blocklistURLs.contains($0) }
            case ("DefaultMode", let raw as String) where OperatingMode(rawValue: raw) != nil:
                policy.defaultMode = OperatingMode(rawValue: raw)
            case ("AutoLockdownOnCritical", let on as Bool):
                policy.lockdownOnCritical = on
            case ("DNSBlockedSuffixes", let names as [String]):
                policy.dnsBlockedSuffixes = names.filter { DomainName.isValid($0) && $0.contains(".") }
                ignored += names.filter { !policy.dnsBlockedSuffixes.contains($0) }
            default:
                ignored.append(key)
            }
        }
        return (policy, ignored)
    }
}
