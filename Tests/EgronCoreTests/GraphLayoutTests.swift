import Testing
import CoreGraphics
@testable import EgronCore

/// The complaints these tests pin down: "circles on top of each other" and
/// "the graph jitters and never spreads" — both were placement bugs, not
/// rendering ones.
@Test("TrafficGraphLayout settles with no overlapping nodes")
func graphLayoutNoOverlaps() {
    let layout = TrafficGraphLayout(size: CGSize(width: 800, height: 600))
    let items = (1...40).map { GraphItem(id: "host\($0)", lane: .remote, weight: UInt64($0) * 100_000) }
    layout.setItems(items)
    for _ in 0..<400 { layout.step() }
    let placed = layout.placements()
    #expect(placed.count == 40)   // no center node in this set
    // The old fixed ring put all 40 at 240 px circumference — guaranteed pile-up.
    var overlaps = 0
    for i in 0..<placed.count {
        for j in (i + 1)..<placed.count {
            let d = hypot(placed[i].position.x - placed[j].position.x, placed[i].position.y - placed[j].position.y)
            if d < placed[i].radius + placed[j].radius - 1 { overlaps += 1 }
        }
    }
    #expect(overlaps == 0)
}

@Test("settled layout separates every pair it can fit")
func graphLayoutSeparation() {
    let layout = TrafficGraphLayout(size: CGSize(width: 900, height: 700))
    var items = [GraphItem(id: "me", lane: .center)]
    items += (1...30).map { GraphItem(id: "h\($0)", lane: .remote, weight: 500_000) }
    layout.setItems(items)
    for _ in 0..<500 { layout.step() }
    let placed = layout.placements()
    var overlaps = 0
    for i in 0..<placed.count {
        for j in (i + 1)..<placed.count {
            let a = placed[i], b = placed[j]
            let d = hypot(a.position.x - b.position.x, a.position.y - b.position.y)
            // 1 px slack: clamping to the canvas edge can pin a pair that no
            // longer fits the cap; that is the honest limit, not an overlap bug.
            if d < a.radius + b.radius - 1 { overlaps += 1 }
        }
    }
    #expect(overlaps == 0, "found \(overlaps) overlapping pairs")
}

@Test("weight churn keeps positions and does not reheat the simulation")
func graphLayoutStableUnderWeightChange() {
    let layout = TrafficGraphLayout(size: CGSize(width: 800, height: 600))
    let items = (1...12).map { GraphItem(id: "h\($0)", lane: .remote, weight: 100_000) }
    layout.setItems(items)
    for _ in 0..<100 { layout.step() }
    let before = layout.placements()
    let alphaBefore = layout.alpha
    // Same ids, different weights: nothing may jump.
    layout.setItems(items.map { GraphItem(id: $0.id, lane: $0.lane, weight: $0.weight * 7) })
    let after = layout.placements()
    #expect(before.map(\.position) == after.map(\.position))
    #expect(layout.alpha == alphaBefore)
}

@Test("new nodes seed on the ring without moving the settled ones")
func graphLayoutIncrementalSeeding() {
    let layout = TrafficGraphLayout(size: CGSize(width: 800, height: 600))
    let items = (1...10).map { GraphItem(id: "h\($0)", lane: .remote, weight: 100_000) }
    layout.setItems(items)
    for _ in 0..<100 { layout.step() }
    let settledPositions = Dictionary(uniqueKeysWithValues: layout.placements().map { ($0.item.id, $0.position) })
    layout.setItems(items + [GraphItem(id: "newcomer", lane: .remote, weight: 90_000)])
    let immediately = Dictionary(uniqueKeysWithValues: layout.placements().map { ($0.item.id, $0.position) })
    for (id, position) in settledPositions {
        #expect(immediately[id] == position, "\(id) moved when the set changed")
    }
    #expect(immediately["newcomer"] != nil)
    #expect(layout.alpha >= 0.5)   // reheated, but never to the full 1.0
}
