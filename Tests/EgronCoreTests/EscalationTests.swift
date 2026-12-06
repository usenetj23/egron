import Testing
import Foundation
@testable import EgronCore

@Suite("Offense escalation")
struct OffenseEscalationTests {
    let now = Date(timeIntervalSince1970: 1_800_000_000)

    func pattern(_ kind: ThreatPatternKind = .bruteForce, _ entity: String = "9.9.9.9",
                 at date: Date) -> ThreatPattern {
        ThreatPattern(kind: kind, entity: entity, detail: "test",
                      firstSeen: date, lastSeen: date, occurrences: 3)
    }

    @Test func tierCountsFreshOffenses() {
        var ledger = OffenseLedger()
        let earlier = now.addingTimeInterval(-600)
        ledger.record(pattern(.bruteForce, "9.9.9.9", at: earlier), floorProtected: false, at: earlier)
        ledger.record(pattern(.bruteForce, "9.9.9.9", at: now), floorProtected: false, at: now)
        #expect(ledger.tier(kind: "bruteForce", entity: "9.9.9.9", at: now) == 2)
    }

    @Test func sameIncidentRecordedAgainDoesNotEscalate() {
        var ledger = OffenseLedger()
        let incident = ThreatPattern(kind: .portScan, entity: "198.51.100.7", detail: "test",
                                     firstSeen: now.addingTimeInterval(-90), lastSeen: now.addingTimeInterval(-30),
                                     occurrences: 14)
        ledger.record(incident, floorProtected: false, at: incident.lastSeen)
        // A relaunch re-feeds the same flows to a fresh engine: same or partial evidence.
        ledger.record(incident, floorProtected: false, at: incident.lastSeen)
        var partial = incident
        partial.firstSeen = now.addingTimeInterval(-60)
        ledger.record(partial, floorProtected: false, at: partial.lastSeen)
        #expect(ledger.tier(kind: "portScan", entity: "198.51.100.7", at: now) == 1)
        // A later incident is a new offense.
        let next = ThreatPattern(kind: .portScan, entity: "198.51.100.7", detail: "test",
                                 firstSeen: now, lastSeen: now.addingTimeInterval(30), occurrences: 14)
        ledger.record(next, floorProtected: false, at: next.lastSeen)
        #expect(ledger.tier(kind: "portScan", entity: "198.51.100.7", at: now.addingTimeInterval(30)) == 2)
    }

    @Test func unknownEntityHasNoTier() {
        let ledger = OffenseLedger()
        #expect(ledger.tier(kind: "bruteForce", entity: "1.1.1.1", at: now) == 0)
    }

    @Test func agingStepsDownNonFloorOffenses() {
        var ledger = OffenseLedger()
        // Three entities recorded at different ages, all evaluated at `now`
        // (aging must come from lastSeen, not from evaluating in the past).
        let fresh = now.addingTimeInterval(-3_600)       // 1 h old
        let aged = now.addingTimeInterval(-4 * 86_400)   // 4 d old
        let stale = now.addingTimeInterval(-8 * 86_400)  // 8 d old
        for (entity, at) in [("fresh.example", fresh), ("aged.example", aged), ("stale.example", stale)] {
            // Three separate incidents a few minutes apart, the last one at `at`.
            for i in 0..<3 {
                let incident = at.addingTimeInterval(Double(i - 2) * 300)
                ledger.record(pattern(.portScan, entity, at: incident), floorProtected: false, at: incident)
            }
        }
        // Inside the first half of the lookback: full count.
        #expect(ledger.tier(kind: "portScan", entity: "fresh.example", at: now) == 3)
        // Past half the lookback but still fresh: steps down one tier.
        #expect(ledger.tier(kind: "portScan", entity: "aged.example", at: now) == 2)
        // Fully expired.
        #expect(ledger.tier(kind: "portScan", entity: "stale.example", at: now) == 0)
    }

    @Test func floorProtectedOffensesNeverStepDown() {
        var ledger = OffenseLedger()
        // Record in the past so the offense is genuinely aged when evaluated at `now`.
        let aged = now.addingTimeInterval(-4 * 86_400)
        ledger.record(pattern(.bruteForce, "3.3.3.3", at: aged), floorProtected: true, at: aged)
        // Aged past half the window: a non-floor offense would step to 0,
        // a floor one stays at 1.
        #expect(ledger.tier(kind: "bruteForce", entity: "3.3.3.3", at: now) == 1)
        // Once protected, always protected: a later non-floor record keeps it.
        ledger.record(pattern(.bruteForce, "3.3.3.3", at: now), floorProtected: false, at: now)
        #expect(ledger.tier(kind: "bruteForce", entity: "3.3.3.3", at: now) == 2)
    }

    @Test func ttlEscalatesBetweenTheTwoFloors() {
        let ledger = OffenseLedger()
        #expect(ledger.ttl(baseTtl: 900, tier: 0) == 0)
        #expect(ledger.ttl(baseTtl: 900, tier: 1) == 900)
        #expect(ledger.ttl(baseTtl: 900, tier: 2) == 1800)
        #expect(ledger.ttl(baseTtl: 900, tier: 3) == 3600)
        // Cap: escalation stops at maxTtlSeconds — a human decides beyond that.
        #expect(ledger.ttl(baseTtl: 900, tier: 40) == ledger.policy.maxTtlSeconds)
    }

    @Test func ttlNeverDropsBelowTheBase() {
        // A policy tuned with a sub-1 factor still cannot shorten the base block.
        let ledger = OffenseLedger(policy: EscalationPolicy(escalationFactor: 0.5))
        #expect(ledger.ttl(baseTtl: 900, tier: 3) == 900)
    }

    @Test func pruneDropsExpiredOffenses() {
        var ledger = OffenseLedger()
        let old = now.addingTimeInterval(-30 * 86_400)
        ledger.record(pattern(.portScan, "4.4.4.4", at: old), floorProtected: false, at: old)
        ledger.record(pattern(.portScan, "5.5.5.5", at: now), floorProtected: false, at: now)
        let dropped = ledger.prune(before: now.addingTimeInterval(-86_400))
        #expect(dropped == 1)
        #expect(ledger.offenses.count == 1)
    }

    @Test func ledgerRoundTripsAndDecodesTolerantly() throws {
        var ledger = OffenseLedger()
        ledger.record(pattern(.exfiltrationBurst, "6.6.6.6", at: now), floorProtected: true, at: now)
        let data = try JSONEncoder().encode(ledger)
        let decoded = try JSONDecoder().decode(OffenseLedger.self, from: data)
        #expect(decoded.offenses.count == 1)
        #expect(decoded.tier(kind: "exfiltrationBurst", entity: "6.6.6.6", at: now) == 1)

        // An empty payload decodes to an empty ledger instead of throwing.
        let empty = try JSONDecoder().decode(OffenseLedger.self, from: Data("{}".utf8))
        #expect(empty.offenses.isEmpty)
        #expect(empty.policy.lookback == OffenseLedger().policy.lookback)
    }
}