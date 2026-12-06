import Testing
import CoreGraphics
@testable import EgronCore

@Suite("Traffic graph viewport")
struct GraphViewportTests {
    private let center = CGPoint(x: 400, y: 300)

    @Test("Screen and layout coordinates round-trip at any zoom and pan")
    func roundTrip() {
        let viewport = GraphViewport(zoom: 2.5, pan: CGSize(width: -40, height: 25))
        let layoutPoint = CGPoint(x: 123, y: 456)
        let back = viewport.layoutPoint(for: viewport.screenPoint(for: layoutPoint, center: center), center: center)
        #expect(abs(back.x - layoutPoint.x) < 0.0001)
        #expect(abs(back.y - layoutPoint.y) < 0.0001)
    }

    @Test("Zooming keeps the point under the cursor in place")
    func zoomAboutAnchor() {
        let start = GraphViewport(zoom: 1.3, pan: CGSize(width: 15, height: -10))
        let cursor = CGPoint(x: 610, y: 140)
        let underCursor = start.layoutPoint(for: cursor, center: center)
        let zoomed = start.zoomed(by: 1.8, about: cursor, center: center)
        let after = zoomed.screenPoint(for: underCursor, center: center)
        #expect(abs(after.x - cursor.x) < 0.0001)
        #expect(abs(after.y - cursor.y) < 0.0001)
        #expect(abs(zoomed.zoom - 1.3 * 1.8) < 0.0001)
    }

    @Test("Zoom is clamped and a clamped step does not drift the pan")
    func clamped() {
        let maxed = GraphViewport(zoom: GraphViewport.zoomRange.upperBound)
        let again = maxed.zoomed(by: 3, about: CGPoint(x: 10, y: 10), center: center)
        #expect(again == maxed)
        let tiny = GraphViewport().zoomed(by: 0.0001, about: center, center: center)
        #expect(tiny.zoom == GraphViewport.zoomRange.lowerBound)
    }

    @Test("Panning returns a new viewport and leaves the original unchanged")
    func panning() {
        let original = GraphViewport()
        let moved = original.panned(by: CGSize(width: 12, height: -7))
        #expect(original == GraphViewport())
        #expect(moved.pan == CGSize(width: 12, height: -7))
        #expect(moved.screenPoint(for: center, center: center) == CGPoint(x: 412, y: 293))
    }
}

@Suite("Traffic graph settling")
struct GraphSettleTests {
    @Test("settle converges in one call and leaves nothing for later ticks to move")
    func settleConverges() {
        let layout = TrafficGraphLayout(size: CGSize(width: 900, height: 700))
        var items = [GraphItem(id: "me", lane: .center)]
        items += (1...60).map { GraphItem(id: "h\($0)", lane: .remote, weight: UInt64($0) * 50_000) }
        items += (1...8).map { GraphItem(id: "lan\($0)", lane: .lan, weight: 1_000) }
        layout.setItems(items)
        let settled = layout.settle()
        #expect(settled.count == items.count)
        #expect(layout.alpha <= TrafficGraphLayout.settledAlpha)
        let next = layout.step()
        let drift = zip(settled, next).map { hypot($0.position.x - $1.position.x, $0.position.y - $1.position.y) }.max() ?? 0
        #expect(drift < 1, "settled layout still moved \(drift) px")
    }

    @Test("settle is bounded even when called on an already settled layout")
    func settleIsBounded() {
        let layout = TrafficGraphLayout(size: CGSize(width: 800, height: 600))
        layout.setItems((1...5).map { GraphItem(id: "h\($0)", lane: .remote, weight: 1_000) })
        let first = layout.settle()
        let second = layout.settle()
        #expect(first.map(\.position) == second.map(\.position))
    }
}
