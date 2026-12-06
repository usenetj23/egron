import Foundation

/// The wire contract between the app and the filter system extension.
///
/// Transport is XPC over the extension's Mach service. Payloads are JSON-encoded values carried as `Data`, so
/// nothing received is unarchived as an object graph. Each side only accepts a peer signed by the same team.
public enum FilterIPC {
    /// Info.plist key holding the app's bundle identifier, set from `EGRON_BUNDLE_PREFIX` in both targets.
    public static let bundleIdentifierInfoKey = "EgronAppBundleIdentifier"
    static let defaultAppBundleID = "io.egron.app"

    /// The app's bundle identifier. Builds that are not bundled (`swift run`, tests) use the default.
    public static let appBundleID: String =
        (Bundle.main.object(forInfoDictionaryKey: bundleIdentifierInfoKey) as? String).flatMap { $0.isEmpty ? nil : $0 }
            ?? defaultAppBundleID
    public static var extensionBundleID: String { appBundleID + ".filter" }

    /// How long the extension holds a connection for an answer before it denies it.
    public static let alertTimeout: TimeInterval = 120

    /// The extension's Mach service, read from `NetworkExtension.NEMachServiceName` in its Info.plist.
    ///
    /// The name ends in the build number. During an in-place upgrade launchd loads the new extension while the old
    /// one still owns its service, and a name shared by both builds is then never registered for the new one until
    /// the Mac restarts. It must stay prefixed with an app group of the extension.
    public static func machServiceName(extensionInfo info: [String: Any]?) -> String? {
        ((info?["NetworkExtension"] as? [String: Any])?["NEMachServiceName"] as? String).flatMap { $0.isEmpty ? nil : $0 }
    }

    /// Something the extension tells the app.
    public enum Event: Sendable, Codable {
        case opened(Connection)
        case traffic(id: String, bytesSent: UInt64, bytesReceived: UInt64, at: Date)
        case closed(id: String, at: Date)
        case sample(app: AppIdentity, bytesIn: UInt64, bytesOut: UInt64, at: Date)
        case alert(PendingAlert)
        /// The held connection of this alert was released.
        case alertClosed(id: UUID)
    }

    public static func encode<T: Encodable>(_ value: T) -> Data? { try? JSONEncoder().encode(value) }
    public static func decode<T: Decodable>(_ type: T.Type, from data: Data) -> T? { try? JSONDecoder().decode(type, from: data) }
}

/// Implemented by the extension, called by the app.
@objc public protocol FilterProviderXPC {
    /// Handshake. Replies with whether filtering is currently enabled.
    func register(reply: @escaping @Sendable (Bool) -> Void)
    /// Replaces the rule configuration (JSON `ConfigurationUpdate`: blocklist entries travel only when the extension
    /// does not have that version of a list yet). The extension persists it, so rules keep applying while the app
    /// is not running. Replies `false` when the update was malformed or refers to a list the extension does not
    /// have; the app then sends every list again.
    func apply(configuration: Data, reply: @escaping @Sendable (Bool) -> Void)
    func setEnabled(_ enabled: Bool, reply: @escaping @Sendable (Bool) -> Void)
    /// Replies with the build time (seconds since 1970) of the country database the filter holds, 0 for none.
    func countryDatabaseEpoch(reply: @escaping @Sendable (Double) -> Void)
    /// Hands the filter a new country database for location rules. Replies `false` when it is not a database.
    func updateCountryDatabase(_ data: Data, reply: @escaping @Sendable (Bool) -> Void)
    /// Hands the filter's DNS proxy its settings (JSON `DNSProxySettings`). Replies `false` when they are malformed.
    func updateDNSProxy(_ data: Data, reply: @escaping @Sendable (Bool) -> Void)
    /// Heartbeat. Replies with the SHA-256 of the last configuration update the filter applied, empty for none.
    func configurationDigest(reply: @escaping @Sendable (String) -> Void)
    /// Answers a held connection.
    /// - Parameters:
    ///   - alertID: `PendingAlert.id.uuidString`.
    ///   - origin: The raw value of `AlertDecision.Origin`.
    func resolve(alertID: String, allow: Bool, origin: String)
}

/// Implemented by the app, called by the extension.
@objc public protocol FilterAppXPC {
    /// Delivers a batch of JSON-encoded `[FilterIPC.Event]`.
    func deliver(events: Data)
}
