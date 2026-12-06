import Foundation
import EgronCore

/// Schedules that switch profiles by the clock.
extension AppModel {
    @discardableResult
    public func addSchedule(name: String) -> Schedule {
        let schedule = Schedule(name: name, weekdays: [2, 3, 4, 5, 6], windows: [.init(start: 8 * 60, end: 20 * 60)])
        schedules.append(schedule)
        persistSchedules()
        return schedule
    }

    public func updateSchedule(_ schedule: Schedule) {
        guard let i = schedules.firstIndex(where: { $0.id == schedule.id }), schedules[i] != schedule else { return }
        schedules[i] = schedule
        persistSchedules()
        applySchedules(at: Date())
    }

    /// Profiles that used the schedule go back to switching only by network.
    public func deleteSchedule(_ id: UUID) {
        for var profile in profiles where profile.scheduleID == id {
            profile.scheduleID = nil
            updateProfile(profile)
        }
        schedules.removeAll { $0.id == id }
        persistSchedules()
    }

    public func profiles(usingSchedule id: UUID) -> [Profile] { profiles.filter { $0.scheduleID == id } }

    /// The first profile, in order, whose schedule is open.
    func scheduledProfile(at date: Date) -> Profile? {
        profiles.sorted { $0.sortOrder < $1.sortOrder }.first { profile in
            profile.scheduleID.flatMap { id in schedules.first { $0.id == id } }?.isActive(at: date) == true
        }
    }

    /// Switches on a profile when its window opens and back to the network's profile when the last one closes.
    /// Only those two moments change anything, so a profile chosen by hand in between stays.
    func applySchedules(at date: Date) {
        guard settings.switchProfilesAutomatically else { return }
        let due = scheduledProfile(at: date)
        guard due?.id != scheduledProfileID else { return }
        scheduledProfileID = due?.id
        let target = due ?? ProfileSwitcher.select(from: profiles, for: network)
        if let target, target.id != activeProfileID { switchProfile(target.id) }
    }

    func persistSchedules() {
        guard let data = try? JSONEncoder().encode(schedules) else { return }
        persist(.setting(StoreKey.schedules, String(decoding: data, as: UTF8.self)))
    }
}
