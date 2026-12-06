import Foundation
import Testing
@testable import EgronCore

struct ScheduleTests {
    private var calendar: Calendar {
        var c = Calendar(identifier: .gregorian)
        c.timeZone = TimeZone(identifier: "UTC")!
        return c
    }

    /// 2026-12-07 is a Monday.
    private func date(day: Int, _ hour: Int, _ minute: Int = 0) -> Date {
        calendar.date(from: DateComponents(year: 2026, month: 12, day: day, hour: hour, minute: minute))!
    }

    private let workHours = Schedule(name: "workhours", weekdays: [2, 3, 4, 5, 6], windows: [.init(start: 8 * 60, end: 20 * 60)])

    @Test func opensOnItsDaysBetweenItsTimes() {
        #expect(workHours.isActive(at: date(day: 7, 8), calendar: calendar))
        #expect(workHours.isActive(at: date(day: 7, 19, 59), calendar: calendar))
        #expect(!workHours.isActive(at: date(day: 7, 20), calendar: calendar), "the end is not included")
        #expect(!workHours.isActive(at: date(day: 7, 7, 59), calendar: calendar))
        #expect(!workHours.isActive(at: date(day: 12, 10), calendar: calendar), "Saturday")
    }

    @Test func aWindowPastMidnightBelongsToTheDayItStarted() {
        let night = Schedule(name: "night", weekdays: [6], windows: [.init(start: 22 * 60, end: 6 * 60)])
        #expect(night.isActive(at: date(day: 11, 23), calendar: calendar), "Friday evening")
        #expect(night.isActive(at: date(day: 12, 5), calendar: calendar), "Saturday morning, the same night")
        #expect(!night.isActive(at: date(day: 12, 23), calendar: calendar), "Saturday evening is not a Friday start")
        #expect(!night.isActive(at: date(day: 11, 5), calendar: calendar), "Friday morning follows a Thursday night")
    }

    @Test func noDaysMeansEveryDayAndNoWindowsMeansTheWholeDay() {
        #expect(Schedule(name: "all").isActive(at: date(day: 12, 3), calendar: calendar))
        #expect(Schedule(name: "weekend", weekdays: [1, 7]).isActive(at: date(day: 12, 3), calendar: calendar))
        #expect(!Schedule(name: "weekend", weekdays: [1, 7]).isActive(at: date(day: 7, 3), calendar: calendar))
    }

    @Test func anEmptyWindowOpensNothing() {
        let broken = Schedule(name: "broken", windows: [.init(start: 600, end: 600)])
        #expect(!broken.isActive(at: date(day: 7, 10), calendar: calendar))
    }

    @Test func aProfileSavedBeforeSchedulesStillDecodes() throws {
        let profile = Profile(name: "Home")
        var json = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(profile)) as? [String: Any])
        json.removeValue(forKey: "scheduleID")
        let back = try JSONDecoder().decode(Profile.self, from: JSONSerialization.data(withJSONObject: json))
        #expect(back.scheduleID == nil)
    }

    @Test func theSummaryNamesDaysAndTimes() {
        #expect(workHours.summary(calendar: calendar) == "Mon, Tue, Wed, Thu, Fri, 08:00 to 20:00")
        #expect(Schedule(name: "x").summary(calendar: calendar) == "Every day")
    }
}
