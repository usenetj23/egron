import Foundation
import Testing
@testable import EgronCore

// Hermetic, time-driven tests for the attack-pattern heuristics: every
// detector and policy call receives an explicit `now:`, so nothing depends on
// the wall clock and windows can be stepped forward exactly.
//
// NOTE: swift-testing's `#expect`/`#require` macros capture the receiver
// immutably, so every MUTATING detector/engine/set call is hoisted into a
// local `let` before it is asserted on. Non-mutating reads (properties,
// `isExpired`, `autoBlockCandidates`, `occurrenceCount`) are asserted inline.

private let mb: UInt64 = 1_024 * 1_024

private func makeConnection(host: String, ip: String, port: UInt16, sent: UInt64, received: UInt64,
                            direction: TrafficDirection, first: Date, last: Date) -> Connection {
    let appID = AppIdentity(name: "Chrome", path: "/Applications/Chrome.app",
                            signing: CodeSigning(kind: .unsigned))
    let endpoint = Endpoint(host: host, ip: ip, port: port, transport: .tcp)
    let verdict = Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test")
    return Connection(app: appID, endpoint: endpoint, direction: direction,
                      bytesSent: sent, bytesReceived: received,
                      firstSeen: first, lastSeen: last, verdict: verdict)
}

@Suite("AttackPatterns")
struct AttackPatternsTests {
    let t = Date(timeIntervalSince1970: 1_800_000_000)
    func at(_ offset: TimeInterval) -> Date { t.addingTimeInterval(offset) }

    // MARK: Port scan

    @Test("Port scan fires exactly at the distinct-port threshold, not before; repeats never inflate it")
    func portScanThreshold() throws {
        var scan = PortScanDetector() // defaults: 12 distinct ports / 60 s
        let ip = "198.51.100.7"
        for port in 1...11 {
            let r = scan.observe(ip: ip, remotePort: UInt16(port), now: at(0))
            #expect(r == nil)
        }
        let twelfth = scan.observe(ip: ip, remotePort: 12, now: at(0))
        let pattern = try #require(twelfth)
        #expect(pattern.kind == .portScan)
        #expect(pattern.entity == ip)
        #expect(pattern.occurrences == 12)
        #expect(pattern.firstSeen == at(0))
        #expect(pattern.lastSeen == at(0))
        #expect(pattern.id == "portScan|\(ip)")
        #expect(pattern.detail.contains("12 distinct"))

        // Re-hitting an already-seen port keeps the distinct count at 12.
        let repeatHit = scan.observe(ip: ip, remotePort: 1, now: at(5))
        let again = try #require(repeatHit)
        #expect(again.occurrences == 12)
        #expect(again.lastSeen == at(5))
    }

    @Test("Port scan window prunes: a burst older than the window no longer counts")
    func portScanWindowPrunes() throws {
        var scan = PortScanDetector(window: 60, minDistinctPorts: 12)
        let ip = "198.51.100.8"
        for port in 1...12 { _ = scan.observe(ip: ip, remotePort: UInt16(port), now: at(0)) }
        let thirteenth = scan.observe(ip: ip, remotePort: 13, now: at(0))
        #expect(thirteenth != nil) // 13 distinct

        // 61 s later the whole first burst is outside the window: one port alone must not fire.
        let stale = scan.observe(ip: ip, remotePort: 14, now: at(61))
        #expect(stale == nil)

        // Re-filling the fresh window to 12 distinct ports fires again, with firstSeen at the new burst.
        for port in 2...11 { _ = scan.observe(ip: ip, remotePort: UInt16(port), now: at(61)) }
        let refire = scan.observe(ip: ip, remotePort: 12, now: at(61))
        let refired = try #require(refire)
        #expect(refired.occurrences == 12) // ports 14, 2...12
        #expect(refired.firstSeen == at(61))
    }

    // MARK: Connection burst

    @Test("Burst counts events up to the threshold, then resets once the window passes")
    func burstResetsAfterWindow() throws {
        var burst = ConnectionBurstDetector(window: 60, minConnections: 5)
        let ip = "203.0.113.20"
        for i in 0..<4 {
            let r = burst.observe(ip: ip, now: at(Double(i)))
            #expect(r == nil)
        }
        let fifth = burst.observe(ip: ip, now: at(4))
        let hit = try #require(fifth)
        #expect(hit.kind == .connectionBurst)
        #expect(hit.occurrences == 5)

        // Past the window the history is gone: a single fresh event must not fire.
        let stale = burst.observe(ip: ip, now: at(100))
        #expect(stale == nil)
    }

    // MARK: Brute force

    @Test("Brute force counts only configured service ports; others are ignored and never recorded")
    func bruteForcePortList() throws {
        var bf = BruteForceDetector() // defaults: 20 attempts on 22/23/3389/5432/3306/1433
        let ip = "192.0.2.44"
        for i in 0..<19 {
            let r = bf.observe(ip: ip, remotePort: 22, now: at(Double(i)))
            #expect(r == nil)
        }
        let twentieth = bf.observe(ip: ip, remotePort: 22, now: at(19))
        let hit = try #require(twentieth)
        #expect(hit.kind == .bruteForce)
        #expect(hit.occurrences == 20)
        #expect(hit.detail.contains("port 22"))

        // 50 attempts at an unrelated port change nothing (they are not recorded).
        for i in 0..<50 {
            let r = bf.observe(ip: ip, remotePort: 443, now: at(20 + Double(i)))
            #expect(r == nil)
        }
        // Counters are per (ip, port): a fresh service port starts at 1, so nil.
        let freshPort = bf.observe(ip: ip, remotePort: 3_306, now: at(100))
        #expect(freshPort == nil)
    }

    @Test("Brute force honours a custom port list")
    func bruteForceCustomPorts() throws {
        var custom = BruteForceDetector(ports: [8080], minAttempts: 3)
        let ip = "192.0.2.45"
        // 22 is a default port but not in the custom set: ignored.
        for i in 0..<10 {
            let r = custom.observe(ip: ip, remotePort: 22, now: at(Double(i)))
            #expect(r == nil)
        }
        let first = custom.observe(ip: ip, remotePort: 8080, now: at(20))
        #expect(first == nil)
        let second = custom.observe(ip: ip, remotePort: 8080, now: at(21))
        #expect(second == nil)
        let third = custom.observe(ip: ip, remotePort: 8080, now: at(22))
        let hit = try #require(third)
        #expect(hit.occurrences == 3)
    }

    // MARK: Exfiltration

    @Test("Exfiltration sums outbound bytes only; inbound and zero-byte events never count")
    func exfiltrationBytesMath() throws {
        var exfil = ExfiltrationDetector() // defaults: 200 MB / 60 s
        let ip = "198.51.100.200"
        let below = exfil.observe(ip: ip, bytes: 150 * mb, direction: .outgoing, now: at(0))
        #expect(below == nil)
        // Inbound traffic never counts toward the outbound total.
        let inbound = exfil.observe(ip: ip, bytes: 1_000 * mb, direction: .incoming, now: at(1))
        #expect(inbound == nil)
        // Zero-byte events are not recorded at all.
        let zero = exfil.observe(ip: ip, bytes: 0, direction: .outgoing, now: at(2))
        #expect(zero == nil)

        let over = exfil.observe(ip: ip, bytes: 60 * mb, direction: .outgoing, now: at(3))
        let hit = try #require(over)
        #expect(hit.kind == .exfiltrationBurst)
        #expect(hit.occurrences == 2) // 150 + 60 = 210 MB >= 200
        #expect(hit.detail.contains("210 MB"))

        // Window reset: past the window (last event was at(3), so now > at(63))
        // the old transfers are gone.
        let staleBig = exfil.observe(ip: ip, bytes: 199 * mb, direction: .outgoing, now: at(64))
        #expect(staleBig == nil)
        let topUp = exfil.observe(ip: ip, bytes: 1 * mb, direction: .outgoing, now: at(65))
        let again = try #require(topUp)
        #expect(again.occurrences == 2) // 199 + 1 = 200 MB, exactly at the threshold
    }

    // MARK: AutoBlockSet

    @Test("AutoBlockRule expiry: the expiresAt instant itself counts as expired")
    func ruleExpiryBoundary() {
        let rule = AutoBlockRule(entity: "1.2.3.4", reason: "test", patternKind: .portScan,
                                 createdAt: at(0), expiresAt: at(900))
        #expect(!rule.isExpired(at: at(899)))
        #expect(rule.isExpired(at: at(900)))
        #expect(rule.isExpired(at: at(901)))
    }

    @Test("AutoBlockSet dedupes an active entity+kind by sliding its expiry and bumping the count")
    func autoBlockDedupe() throws {
        var set = AutoBlockSet()
        let policy = AutoBlockPolicy(ttlSeconds: 900)
        let ip = "203.0.113.99"
        let first = AutoBlockRule(entity: ip, reason: "first", patternKind: .portScan,
                                  createdAt: at(0), expiresAt: at(900))
        let addedFirst = set.add(first, now: at(0), policy: policy)
        #expect(addedFirst)
        #expect(set.rules.count == 1)

        // Same entity+kind while active: no duplicate, expiry slides, count bumps.
        let twin = AutoBlockRule(entity: ip, reason: "second", patternKind: .portScan,
                                 createdAt: at(100), expiresAt: at(1_000))
        let addedTwin = set.add(twin, now: at(100), policy: policy)
        #expect(!addedTwin)
        #expect(set.rules.count == 1)
        #expect(set.rules[0].id == first.id)
        #expect(set.rules[0].expiresAt == at(1_000))
        #expect(set.occurrenceCount(of: set.rules[0]) == 2)

        // A different kind on the same entity is a separate rule.
        let other = AutoBlockRule(entity: ip, reason: "brute", patternKind: .bruteForce,
                                  createdAt: at(100), expiresAt: at(1_000))
        let addedOther = set.add(other, now: at(100), policy: policy)
        #expect(addedOther)
        #expect(set.rules.count == 2)

        // Once the port-scan rule has expired, the same entity+kind inserts fresh.
        let later = AutoBlockRule(entity: ip, reason: "again", patternKind: .portScan,
                                  createdAt: at(2_000), expiresAt: at(2_900))
        let addedLater = set.add(later, now: at(2_000), policy: policy)
        #expect(addedLater)
        #expect(set.rules.count == 3)
    }

    @Test("AutoBlockSet cap drops the oldest EXPIRED rule first, even when an active rule is older")
    func autoBlockCapDropsExpiredFirst() throws {
        var set = AutoBlockSet()
        let policy = AutoBlockPolicy(ttlSeconds: 900, maxRules: 3)
        // soonExpired is the NEWEST by createdAt but already expired when the
        // fourth rule lands — cap enforcement must prefer it over older actives.
        let soonExpired = AutoBlockRule(entity: "e1", reason: "x", patternKind: .portScan,
                                        createdAt: at(50), expiresAt: at(100))
        let a = AutoBlockRule(entity: "e2", reason: "x", patternKind: .portScan,
                              createdAt: at(10), expiresAt: at(1_000))
        let b = AutoBlockRule(entity: "e3", reason: "x", patternKind: .portScan,
                              createdAt: at(20), expiresAt: at(1_000))
        let addedSoon = set.add(soonExpired, now: at(0), policy: policy)
        #expect(addedSoon)
        let addedA = set.add(a, now: at(0), policy: policy)
        #expect(addedA)
        let addedB = set.add(b, now: at(0), policy: policy)
        #expect(addedB)

        let d = AutoBlockRule(entity: "e4", reason: "x", patternKind: .connectionBurst,
                              createdAt: at(200), expiresAt: at(1_100))
        let addedD = set.add(d, now: at(200), policy: policy)
        #expect(addedD)
        #expect(set.rules.count == 3)
        #expect(!set.rules.contains { $0.id == soonExpired.id })
        #expect(set.rules.contains { $0.id == a.id })
        #expect(set.rules.contains { $0.id == b.id })
        #expect(set.rules.contains { $0.id == d.id })
    }

    @Test("AutoBlockSet cap drops the oldest ACTIVE rule when nothing has expired")
    func autoBlockCapDropsOldestActive() throws {
        var set = AutoBlockSet()
        let policy = AutoBlockPolicy(ttlSeconds: 900, maxRules: 2)
        let r1 = AutoBlockRule(entity: "e1", reason: "x", patternKind: .portScan,
                               createdAt: at(0), expiresAt: at(900))
        let r2 = AutoBlockRule(entity: "e2", reason: "x", patternKind: .portScan,
                               createdAt: at(10), expiresAt: at(910))
        let r3 = AutoBlockRule(entity: "e3", reason: "x", patternKind: .portScan,
                               createdAt: at(20), expiresAt: at(920))
        _ = set.add(r1, now: at(0), policy: policy)
        _ = set.add(r2, now: at(10), policy: policy)
        _ = set.add(r3, now: at(20), policy: policy)
        #expect(set.rules.count == 2)
        #expect(!set.rules.contains { $0.id == r1.id }) // oldest active dropped
        #expect(set.rules.contains { $0.id == r2.id })
        #expect(set.rules.contains { $0.id == r3.id })
    }

    @Test("AutoBlockSet.prune removes expired rules and their occurrence metadata")
    func autoBlockPrune() throws {
        var set = AutoBlockSet()
        let policy = AutoBlockPolicy(ttlSeconds: 900)
        let gone = AutoBlockRule(entity: "e1", reason: "x", patternKind: .portScan,
                                 createdAt: at(0), expiresAt: at(100))
        let kept = AutoBlockRule(entity: "e2", reason: "x", patternKind: .bruteForce,
                                 createdAt: at(0), expiresAt: at(1_000))
        _ = set.add(gone, now: at(0), policy: policy)
        _ = set.add(kept, now: at(0), policy: policy)
        set.prune(now: at(200))
        #expect(set.rules.map(\.id) == [kept.id])
        #expect(set.occurrenceCounts[gone.id] == nil)
    }

    // MARK: Engine

    @Test("Engine confirms a pattern only at minOccurrences, then refreshes without re-emitting")
    func engineConfirmationGating() throws {
        var engine = PatternEngine(policy: AutoBlockPolicy(minOccurrences: 3),
                                   minDistinctPorts: 2)
        let ip = "203.0.113.9"
        let first = engine.observe(PatternFeed(ip: ip, remotePort: 80, bytes: 0,
                                               direction: .outgoing, timestamp: at(0)))
        #expect(first.isEmpty)
        // Detector fires (2 distinct ports) but occurrences 2 < minOccurrences 3.
        let second = engine.observe(PatternFeed(ip: ip, remotePort: 443, bytes: 0,
                                                direction: .outgoing, timestamp: at(1)))
        #expect(second.isEmpty)
        let third = engine.observe(PatternFeed(ip: ip, remotePort: 8_080, bytes: 0,
                                               direction: .outgoing, timestamp: at(2)))
        #expect(third.count == 1)
        #expect(third.first?.occurrences == 3)
        #expect(engine.confirmedPatterns.count == 1)

        // Fourth distinct port: detector re-fires, engine refreshes in place, stays silent.
        let fourth = engine.observe(PatternFeed(ip: ip, remotePort: 9_093, bytes: 0,
                                                direction: .outgoing, timestamp: at(3)))
        #expect(fourth.isEmpty)
        #expect(engine.confirmedPatterns.count == 1)
        #expect(engine.confirmedPatterns.first?.occurrences == 4)
    }

    @Test("Engine only feeds enabled kinds")
    func engineRespectsEnabledKinds() throws {
        var engine = PatternEngine(policy: AutoBlockPolicy(minOccurrences: 1),
                                   minAttempts: 2, enabledKinds: [.bruteForce])
        let ip = "203.0.113.10"
        // Port-scan-shaped events: kind disabled, detector never fed, nothing fires.
        let first = engine.observe(PatternFeed(ip: ip, remotePort: 80, bytes: 0,
                                               direction: .outgoing, timestamp: at(0)))
        #expect(first.isEmpty)
        let second = engine.observe(PatternFeed(ip: ip, remotePort: 443, bytes: 0,
                                                direction: .outgoing, timestamp: at(1)))
        #expect(second.isEmpty)
        // Brute force is enabled: two attempts on 22 confirm.
        let third = engine.observe(PatternFeed(ip: ip, remotePort: 22, bytes: 0,
                                               direction: .outgoing, timestamp: at(2)))
        #expect(third.isEmpty)
        let fourth = engine.observe(PatternFeed(ip: ip, remotePort: 22, bytes: 0,
                                                direction: .outgoing, timestamp: at(3)))
        #expect(fourth.count == 1)
        #expect(fourth.first?.kind == .bruteForce)
    }

    @Test("autoBlockCandidates maps confirmed patterns to TTL rules, and policy.enabled gates them")
    func engineAutoBlockCandidates() throws {
        let ip = "203.0.113.11"
        var engine = PatternEngine(policy: AutoBlockPolicy(ttlSeconds: 900, minOccurrences: 1),
                                   minDistinctPorts: 2)
        _ = engine.observe(PatternFeed(ip: ip, remotePort: 80, bytes: 0, direction: .outgoing, timestamp: at(0)))
        _ = engine.observe(PatternFeed(ip: ip, remotePort: 443, bytes: 0, direction: .outgoing, timestamp: at(1)))
        #expect(engine.confirmedPatterns.count == 1)

        let candidates = engine.autoBlockCandidates(now: at(5))
        #expect(candidates.count == 1)
        #expect(candidates[0].entity == ip)
        #expect(candidates[0].patternKind == .portScan)
        #expect(candidates[0].createdAt == at(5))
        #expect(candidates[0].expiresAt == at(905))
        #expect(candidates[0].reason.contains("Port scan"))

        // A disabled policy proposes nothing, even with a confirmed pattern.
        var off = PatternEngine(policy: AutoBlockPolicy(enabled: false, minOccurrences: 1),
                                minDistinctPorts: 2)
        _ = off.observe(PatternFeed(ip: ip, remotePort: 80, bytes: 0, direction: .outgoing, timestamp: at(0)))
        _ = off.observe(PatternFeed(ip: ip, remotePort: 443, bytes: 0, direction: .outgoing, timestamp: at(1)))
        #expect(off.confirmedPatterns.count == 1)
        #expect(off.autoBlockCandidates(now: at(5)).isEmpty)
    }

    @Test("PatternEngine.reset clears confirmed patterns and every detector window")
    func engineReset() throws {
        var engine = PatternEngine(policy: AutoBlockPolicy(minOccurrences: 1),
                                   minDistinctPorts: 2)
        let ip = "203.0.113.12"
        _ = engine.observe(PatternFeed(ip: ip, remotePort: 80, bytes: 0, direction: .outgoing, timestamp: at(0)))
        let confirm = engine.observe(PatternFeed(ip: ip, remotePort: 443, bytes: 0, direction: .outgoing, timestamp: at(1)))
        #expect(confirm.count == 1)
        engine.reset()
        #expect(engine.confirmedPatterns.isEmpty)
        // Windows are gone too: one fresh port must not re-fire the threshold.
        let fresh = engine.observe(PatternFeed(ip: ip, remotePort: 8_080, bytes: 0, direction: .outgoing, timestamp: at(2)))
        #expect(fresh.isEmpty)
    }

    @Test("Detector reset clears its window")
    func detectorReset() throws {
        var scan = PortScanDetector(window: 60, minDistinctPorts: 2)
        let ip = "198.51.100.30"
        _ = scan.observe(ip: ip, remotePort: 80, now: at(0))
        let fired = scan.observe(ip: ip, remotePort: 443, now: at(1))
        #expect(fired != nil)
        scan.reset()
        let afterReset = scan.observe(ip: ip, remotePort: 8_080, now: at(2))
        #expect(afterReset == nil)
    }

    // MARK: Feed mapping & taxonomy

    @Test("PatternFeed maps a Connection's ip, port, sent bytes, direction and lastSeen")
    func patternFeedMapsConnection() throws {
        let conn = makeConnection(host: "example.com", ip: "93.184.216.34", port: 443,
                                  sent: 1_000, received: 5_000, direction: .outgoing,
                                  first: at(-100), last: at(0))
        let feed = PatternFeed(conn)
        #expect(feed.ip == "93.184.216.34")
        #expect(feed.remotePort == 443)
        #expect(feed.localPort == nil)
        #expect(feed.bytes == 1_000) // sent only: received bytes are not outbound
        #expect(feed.direction == .outgoing)
        #expect(feed.timestamp == at(0)) // lastSeen, not firstSeen
    }

    @Test("Flood kinds are documented as NOT flow-detectable; the rest are")
    func floodKindsNeedRawPackets() {
        #expect(ThreatPatternKind.portScan.isDetectableFromFlows)
        #expect(ThreatPatternKind.connectionBurst.isDetectableFromFlows)
        #expect(ThreatPatternKind.bruteForce.isDetectableFromFlows)
        #expect(ThreatPatternKind.exfiltrationBurst.isDetectableFromFlows)
        #expect(!ThreatPatternKind.synFlood.isDetectableFromFlows)  // needs SYN/ACK packet ratios
        #expect(!ThreatPatternKind.icmpFlood.isDetectableFromFlows) // needs ICMP echo rates
    }
}