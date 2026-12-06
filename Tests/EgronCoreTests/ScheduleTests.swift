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

struct HostsFileTests {
    @Test func readsAddressesAndNamesAndIgnoresComments() {
        let report = HostsFile.analyze("""
        # a comment
        127.0.0.1   localhost
        ::1  localhost ip6-localhost  # trailing
        fe80::1%lo0 localhost

        """)
        #expect(report.problems.isEmpty)
        #expect(report.lines.map(\.address) == ["127.0.0.1", "::1", "fe80::1%lo0"])
        #expect(report.lines[1].names == ["localhost", "ip6-localhost"])
        #expect(report.isWritable)
    }

    @Test func namesTheLineOfEachProblem() {
        let report = HostsFile.analyze("127.0.0.1 ok.example\n127.0.0.1 http://launcher.example/\nnot-an-ip host\n127.0.0.2\n")
        #expect(report.problems.map(\.line) == [2, 3, 4])
        #expect(report.isWritable, "a bad line is a warning, the text can still be written")
    }

    @Test func warnsWhenPublicAndLocalAddressesAreMixed() {
        #expect(HostsFile.analyze("127.0.0.1 a.example\n203.0.113.9 b.example\n").mixedPublic == ["203.0.113.9"])
        #expect(HostsFile.analyze("203.0.113.9 b.example\n").mixedPublic.isEmpty)
        #expect(HostsFile.analyze("127.0.0.1 a.example\n10.0.0.5 b.example\n").mixedPublic.isEmpty)
    }

    @Test func refusesTextThatCannotBeWritten() {
        #expect(!HostsFile.analyze("127.0.0.1 a\u{0}b\n").isWritable)
        #expect(!HostsFile.analyze(String(repeating: "127.0.0.1 a.example\n", count: 60_000)).isWritable)
    }

    @Test func readsHostSwitchProfiles() throws {
        let json = Data(#"{"profiles":[{"id":"1","name":"WoT","content":"127.0.0.1 localhost\n","enabled":false,"profile_type":"local","remote_url":null,"last_synced":null},{"id":"2","name":" ","content":"x","enabled":true,"profile_type":"local","remote_url":null,"last_synced":null}],"guard_external_changes":true}"#.utf8)
        let profiles = try HostsFile.profiles(fromHostSwitch: json)
        #expect(profiles.map(\.name) == ["WoT"])
        #expect(profiles.allSatisfy { !$0.isEnabled }, "nothing is switched on by an import")
    }
}
