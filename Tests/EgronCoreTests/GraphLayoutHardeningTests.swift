import CoreGraphics
import Foundation
import Testing
@testable import EgronCore

@Suite("Graph layout hardening") struct GraphLayoutHardeningTests {
    private static let size = CGSize(width: 800, height: 600)

    private func distance(_ placements: [GraphPlacement], _ a: String, _ b: String) throws -> CGFloat {
        let pa = try #require(placements.first { $0.item.id == a })
        let pb = try #require(placements.first { $0.item.id == b })
        return hypot(pa.position.x - pb.position.x, pa.position.y - pb.position.y)
    }

    /// A newcomer heavier than an existing node used to take that node's ring slot, be seeded on its exact
    /// position and, with no direction to separate along, stay stacked on it.
    @Test func heavierNewcomerDoesNotStackOnAnExistingNode() throws {
        let layout = TrafficGraphLayout(size: Self.size)
        let center = GraphItem(id: "This Mac", lane: .center)
        let small = GraphItem(id: "a.example", lane: .remote, weight: 10)
        layout.setItems([center, small])
        layout.settle()
        let big = GraphItem(id: "b.example", lane: .remote, weight: 10_000_000)
        layout.setItems([center, big, small])
        let placed = layout.settle()
        let radii = placed.filter { $0.item.lane == .remote }.map(\.radius).reduce(0, +)
        #expect(try distance(placed, "a.example", "b.example") >= radii)
    }

    /// After removals the surviving slots are renumbered densely, so two survivors never share one angle.
    @Test func survivorsSpreadAroundTheRingAfterRemovals() throws {
        let layout = TrafficGraphLayout(size: Self.size)
        let center = GraphItem(id: "This Mac", lane: .center)
        let hosts = (0..<4).map { GraphItem(id: "h\($0)", lane: .remote, weight: UInt64(100 - $0)) }
        layout.setItems([center] + hosts)
        layout.settle()
        layout.setItems([center, hosts[0], hosts[2]])
        let placed = layout.settle()
        // Opposite sides of a ring of radius 240.
        #expect(try distance(placed, "h0", "h2") > 400)
    }

    /// Two nodes placed on the very same point still separate.
    /// Two center-lane items share one anchor and are seeded on the exact same point.
    @Test func coincidentNodesSeparate() throws {
        let layout = TrafficGraphLayout(size: Self.size)
        layout.setItems([GraphItem(id: "a", lane: .center), GraphItem(id: "b", lane: .center)])
        let placed = layout.settle()
        let minimum = placed.map(\.radius).reduce(0, +)
        #expect(try distance(placed, "a", "b") >= minimum)
    }

    @Test func settleIsDeterministic() {
        let items = [GraphItem(id: "This Mac", lane: .center)]
            + (0..<30).map { GraphItem(id: "r\($0)", lane: .remote, weight: UInt64($0 * 1_000)) }
            + (0..<8).map { GraphItem(id: "l\($0)", lane: .lan, weight: UInt64($0 * 500)) }
        func run() -> [GraphPlacement] {
            let layout = TrafficGraphLayout(size: Self.size)
            layout.setItems(items)
            return layout.settle()
        }
        #expect(run() == run())
    }

    /// The LAN ring grows with the number of devices; the drawn "Local network" ring reads this value.
    @Test func lanRingRadiusFollowsTheDeviceCount() {
        let layout = TrafficGraphLayout(size: Self.size)
        layout.setItems([GraphItem(id: "This Mac", lane: .center), GraphItem(id: "l0", lane: .lan)])
        let few = layout.ringRadius(for: .lan)
        #expect(few == 600 * 0.17)
        layout.setItems([GraphItem(id: "This Mac", lane: .center)] + (0..<40).map { GraphItem(id: "l\($0)", lane: .lan) })
        let many = layout.ringRadius(for: .lan)
        #expect(many > few)
        let placed = layout.settle().filter { $0.item.lane == .lan }
        let center = CGPoint(x: 400, y: 300)
        // Anchored on that ring: no LAN node ends up far outside it.
        for p in placed {
            #expect(hypot(p.position.x - center.x, p.position.y - center.y) <= many + p.radius + 14)
        }
        #expect(layout.ringRadius(for: .center) == 0)
    }
}
