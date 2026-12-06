import Foundation
import Security

/// A time-limited pause of filtering: every connection is allowed and still logged (`Verdict.Source.paused`).
///
/// It travels inside the configuration, so the filter extension ends it on time even when the app has quit.
public struct FilterPause: Sendable, Codable, Hashable {
    /// When filtering resumes; `nil` pauses until the Mac restarts.
    public var until: Date?
    /// When the Mac started, as of the pause. A pause until restart ends once this changes.
    public var bootTime: Date

    public init(until: Date?, bootTime: Date = SystemBoot.time()) {
        self.until = until; self.bootTime = bootTime
    }

    public func isActive(at now: Date) -> Bool { until.map { now < $0 } ?? true }

    /// False once the Mac has restarted since the pause began.
    /// The tolerance absorbs clock corrections, which move `kern.boottime` slightly; a restart moves it by the whole
    /// previous session.
    public func isSameBoot(_ current: Date = SystemBoot.time()) -> Bool { abs(current.timeIntervalSince(bootTime)) < 30 }

    /// Still in force: not expired and, until restart, not across a restart.
    public func isCurrent(at now: Date, boot: Date = SystemBoot.time()) -> Bool { isActive(at: now) && isSameBoot(boot) }
}

public enum LoginSession {
    /// The audit session of this login. It stays the same until the user logs out; nil when it can't be read.
    public static func id() -> Int? {
        var session = SecuritySessionId(0)
        var attributes = SessionAttributeBits()
        guard SessionGetInfo(callerSecuritySession, &session, &attributes) == errSecSuccess else { return nil }
        return Int(session)
    }
}

public enum SystemBoot {
    /// When the Mac started (`kern.boottime`), or an estimate from the uptime when that can't be read.
    public static func time() -> Date {
        var value = timeval()
        var size = MemoryLayout<timeval>.size
        if sysctlbyname("kern.boottime", &value, &size, nil, 0) == 0, value.tv_sec > 0 {
            return Date(timeIntervalSince1970: TimeInterval(value.tv_sec) + TimeInterval(value.tv_usec) / 1_000_000)
        }
        return Date(timeIntervalSinceNow: -ProcessInfo.processInfo.systemUptime)
    }
}
