import Foundation
import EgronCore

/// Who asked for a change. The settings lock only stops changes the user makes from a control (`.user`); the app's
/// own bookkeeping (loading, housekeeping, auto-lockdown, ignore lists) always goes through (`.app`).
public enum ChangeOrigin: Sendable, Equatable {
    case app
    case user
}

/// The settings lock: with `settingsEditingProtected` on, user changes to settings and to the filter switches
/// (mode, filter, lockdown, pause) need authentication first, wherever the control lives (Settings, the menu bar,
/// the monitor). Changes that only raise protection (turning the filter or lockdown on) are always allowed.
extension AppModel {
    /// True while user changes are refused.
    public var isSettingsLocked: Bool { settings.settingsEditingProtected && !settingsUnlocked }

    /// Call after the user authenticated (Touch ID or password).
    public func unlockSettings() { settingsUnlocked = true }

    /// Locks again, for "Lock now" and whenever the Settings screen goes away.
    public func lockSettings() { settingsUnlocked = false }

    /// Whether a change from `origin` may proceed. Refused user changes report why through `lastError`.
    func permitsChange(by origin: ChangeOrigin, raisesProtection: Bool = false) -> Bool {
        guard origin == .user, isSettingsLocked, !raisesProtection else { return true }
        fail("Settings are locked", "Unlock Egron settings with Touch ID or your password to change this.")
        return false
    }
}
