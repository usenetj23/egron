import Foundation
import IOKit

/// Seconds since the last keyboard/mouse event, from the system HID registry.
/// This is the only honest presence signal available without Accessibility or
/// Screen-Time entitlements; it returns nil when the HID service is unreachable,
/// and callers must treat "unknown" as "do not guess" (see `PresenceGate`).
public enum SystemIdleTime {
    public static func seconds() -> TimeInterval? {
        let service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOHIDSystem"))
        guard service != 0 else { return nil }
        defer { IOObjectRelease(service) }
        guard let property = IORegistryEntryCreateCFProperty(service, "HIDIdleTime" as CFString,
                                                             kCFAllocatorDefault, 0)?.takeRetainedValue() as? UInt64 else { return nil }
        return TimeInterval(property) / 1_000_000_000
    }
}
