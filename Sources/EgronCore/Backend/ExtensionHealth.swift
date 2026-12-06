import CryptoKit
import Foundation

/// What the app knows about the running filter extension.
public struct ExtensionHealth: Equatable, Sendable {
    public enum State: Equatable, Sendable { case notConnected, inSync, drifted, silent }

    /// No answer for this long counts as silence (three missed heartbeats).
    public static let silentAfter: TimeInterval = 90

    public var lastSeen: Date?
    public var isInSync = true
    /// How often the rules were sent again because the extension held others.
    public var resyncs = 0

    public init() {}

    public func state(now: Date) -> State {
        guard let lastSeen else { return .notConnected }
        if now.timeIntervalSince(lastSeen) > Self.silentAfter { return .silent }
        return isInSync ? .inSync : .drifted
    }
}

/// Compares the configuration the app last sent with the one the extension reports it applied.
public struct ConfigurationWatch: Sendable {
    /// An update this recent may not have been applied yet.
    private static let settling: TimeInterval = 10

    public private(set) var health = ExtensionHealth()
    private var sentDigest: String?
    private var sentAt = Date.distantPast

    public init() {}

    public static func digest(of data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    public mutating func sent(_ data: Data, at now: Date) {
        sentDigest = Self.digest(of: data)
        sentAt = now
    }

    /// Records a heartbeat. Returns `true` when the configuration has to be sent again.
    public mutating func heard(digest: String, at now: Date) -> Bool {
        health.lastSeen = now
        guard let sentDigest, digest != sentDigest else {
            health.isInSync = true
            return false
        }
        guard now.timeIntervalSince(sentAt) >= Self.settling else { return false }
        health.isInSync = false
        health.resyncs += 1
        return true
    }

    public mutating func lost() {
        health.lastSeen = nil
        health.isInSync = true
    }
}
