import Foundation
import Testing
@testable import EgronCore

private func killAlert(_ kind: SecurityAlertKind, app: String? = "badapp",
                       entity: String = "evil.example", at: Date,
                       message: String? = nil) -> SecurityAlert {
    SecurityAlert(kind: kind, severity: .warning,
                  message: message ?? "test \(kind.title) on \(entity)",
                  entity: entity, appNames: app.map { [$0] } ?? [], occurredAt: at)
}

private func isHHMM(_ s: some StringProtocol) -> Bool {
    let c = Array(s)
    return c.count == 5 && c[0].isNumber && c[1].isNumber && c[2] == ":" && c[3].isNumber && c[4].isNumber
}

@Suite("KillChain")
struct KillChainTests {
    let t = Date(timeIntervalSince1970: 1_800_000_000)
    func at(_ offset: TimeInterval) -> Date { t.addingTimeInterval(offset) }

    @Test("Three distinct families on one entity fire exactly one chain; cooldown suppresses the next within 3600 s")
    func firesOnceThenCoolsDown() throws {
        var c = KillChainCorrelator()
        #expect(c.observeChain(killAlert(.beacon, at: at(0)), now: at(0)) == nil)
        #expect(c.observeChain(killAlert(.dnsTunnel, at: at(420)), now: at(420)) == nil)
        let outcome = c.observeChain(killAlert(.uploadSpike, at: at(600)), now: at(600))
        let chain = try #require(outcome)
        #expect(chain.entityKey == "proc:badapp")
        #expect(chain.entity == "badapp")
        #expect(chain.families == ["c2", "dns", "exfil"])
        #expect(chain.steps.count == 3)

        // A second, entirely different triple inside the cooldown must NOT fire.
        #expect(c.observeChain(killAlert(.portScan, entity: "scanner.example", at: at(700)), now: at(700)) == nil)
        #expect(c.observeChain(killAlert(.cleartext, at: at(750)), now: at(750)) == nil)
        #expect(c.observeChain(killAlert(.repeatedBlock, at: at(800)), now: at(800)) == nil)

        // Past the cooldown, a fresh triple fires again.
        #expect(c.observeChain(killAlert(.portScan, at: at(4300)), now: at(4300)) == nil)
        #expect(c.observeChain(killAlert(.cleartext, at: at(4350)), now: at(4350)) == nil)
        #expect(c.observeChain(killAlert(.repeatedBlock, at: at(4400)), now: at(4400)) != nil)
        #expect(c.chainsFired == 1)
    }

    @Test("Three events of the SAME family never chain (grouping bounds false positives)")
    func sameFamilyNeverChains() {
        var c = KillChainCorrelator()
        // beacon + dga + threatHit are all family `c2`.
        #expect(c.observeChain(killAlert(.beacon, at: at(0)), now: at(0)) == nil)
        #expect(c.observeChain(killAlert(.dga, at: at(100)), now: at(100)) == nil)
        #expect(c.observeChain(killAlert(.threatHit, at: at(200)), now: at(200)) == nil)
        #expect(c.chainsFired == 0)
    }

    @Test("newHost and watchlistHit map to no family and never count")
    func noiseKindsNeverCount() {
        var c = KillChainCorrelator()
        let feed: [(SecurityAlertKind, TimeInterval)] = [(.newHost, 0), (.watchlistHit, 100), (.beacon, 200), (.dga, 300)]
        for (kind, off) in feed {
            #expect(c.observeChain(killAlert(kind, at: at(off)), now: at(off)) == nil)
        }
        // Only c2 survives the family filter → below threshold.
        #expect(c.chainsFired == 0)
    }

    @Test("Entity key prefers process over host: one app across hosts chains; many apps on one host do not")
    func processPreferredOverHost() throws {
        // Same app, three different remote hosts → one `proc:` chain.
        var c = KillChainCorrelator()
        #expect(c.observeChain(killAlert(.beacon, entity: "a.example", at: at(0)), now: at(0)) == nil)
        #expect(c.observeChain(killAlert(.dnsTunnel, entity: "b.example", at: at(100)), now: at(100)) == nil)
        let outcome = c.observeChain(killAlert(.uploadSpike, entity: "c.example", at: at(200)), now: at(200))
        let chain = try #require(outcome)
        #expect(chain.entityKey == "proc:badapp")
        #expect(chain.steps.count == 3)

        // Control: same host, three DIFFERENT apps → three separate proc
        // entities, one family each → no chain.
        var d = KillChainCorrelator()
        #expect(d.observeChain(killAlert(.beacon, app: "alpha", at: at(0)), now: at(0)) == nil)
        #expect(d.observeChain(killAlert(.dnsTunnel, app: "beta", at: at(100)), now: at(100)) == nil)
        #expect(d.observeChain(killAlert(.uploadSpike, app: "gamma", at: at(200)), now: at(200)) == nil)
        #expect(d.chainsFired == 0)
        #expect(d.trackedEntities == 3)

        // No appNames → host/IP entity: fire on the host key.
        var h = KillChainCorrelator()
        #expect(h.observeChain(killAlert(.beacon, app: nil, entity: "93.184.216.34", at: at(0)), now: at(0)) == nil)
        #expect(h.observeChain(killAlert(.dnsTunnel, app: nil, entity: "93.184.216.34", at: at(100)), now: at(100)) == nil)
        let ipOutcome = h.observeChain(killAlert(.uploadSpike, app: nil, entity: "93.184.216.34", at: at(200)), now: at(200))
        let ipChain = try #require(ipOutcome)
        #expect(ipChain.entityKey == "ip:93.184.216.34")
        #expect(h.observeChain(killAlert(.cleartext, app: nil, entity: "", at: at(300)), now: at(300)) == nil) // no entity → skipped
    }

    @Test("Events older than the sliding window are dropped before firing")
    func windowExpiry() {
        // Same triple, but the beacon aged out of the 15 min window → 2 families → no fire.
        var c = KillChainCorrelator()
        #expect(c.observeChain(killAlert(.beacon, at: at(0)), now: at(0)) == nil)
        #expect(c.observeChain(killAlert(.dnsTunnel, at: at(500)), now: at(500)) == nil)
        #expect(c.observeChain(killAlert(.uploadSpike, at: at(1300)), now: at(1300)) == nil)
        #expect(c.chainsFired == 0)

        // Inside the window (cutoff = 1300 − 900 = 400 → beacon at 0 kept at now=800), it fires.
        var d = KillChainCorrelator()
        #expect(d.observeChain(killAlert(.beacon, at: at(0)), now: at(0)) == nil)
        #expect(d.observeChain(killAlert(.dnsTunnel, at: at(500)), now: at(500)) == nil)
        #expect(d.observeChain(killAlert(.uploadSpike, at: at(800)), now: at(800)) != nil)
    }

    @Test("Message is a Wiretap-style summary plus a readable HH:mm family/kind timeline")
    func timelineIsReadable() throws {
        var c = KillChainCorrelator()
        #expect(c.observeChain(killAlert(.beacon, at: at(0)), now: at(0)) == nil)
        let long = String(repeating: "x", count: 200) // Wiretap stores [:120], UI shows 80 + ellipsis.
        #expect(c.observeChain(killAlert(.dnsTunnel, at: at(420), message: long), now: at(420)) == nil)
        let outcome = c.observeChain(killAlert(.uploadSpike, at: at(600)), now: at(600))
        let chain = try #require(outcome)
        let lines = chain.message.components(separatedBy: "\n")
        #expect(lines.count == 4)
        #expect(lines[0] == "Correlated attack chain on badapp: 3 independent signal families "
                           + "(c2, dns, exfil) inside 15 min (treat as an active incident)")
        for line in lines.dropFirst() {
            #expect(isHHMM(line.prefix(5)), "each step line starts with HH:mm: \(line)")
            #expect(line.contains(": "), "step line carries family/kind: message: \(line)")
        }
        #expect(lines[1].contains("c2/Beaconing"))
        #expect(lines[2].contains(String(repeating: "x", count: 80) + "…"))
        #expect(lines[3].contains("exfil/Upload Spike"))
        // Steps are chronological and carry their family + kind.
        #expect(chain.steps.map(\.family) == ["c2", "dns", "exfil"])
        #expect(chain.steps.map(\.kind) == [.beacon, .dnsTunnel, .uploadSpike])
    }

    @Test("observe() yields a SecurityAlert exactly when the taxonomy carries a killchain kind")
    func observeKindGating() {
        // Compile-safe runtime lookup: no dependency on the (concurrently
        // landing) `.killchain` enum case.
        let hasChainKind = SecurityAlertKind(rawValue: KillChainCorrelator.chainKindRawValue) != nil
        var c = KillChainCorrelator()
        #expect(c.observe(killAlert(.beacon, at: at(0)), now: at(0)) == nil)
        #expect(c.observe(killAlert(.dnsTunnel, at: at(420)), now: at(420)) == nil)
        let fired = c.observe(killAlert(.uploadSpike, at: at(600)), now: at(600))
        if hasChainKind {
            #expect(fired?.severity == .critical)
            #expect(fired?.kind.rawValue == "killchain")
            #expect(fired?.entity == "badapp")
        } else {
            #expect(fired == nil) // chain still fired internally: cooldown recorded
            #expect(c.chainsFired == 1)
        }
    }
}
