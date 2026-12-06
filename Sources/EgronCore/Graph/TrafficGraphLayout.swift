import Foundation
import CoreGraphics

/// A node the graph must place: this Mac, a LAN device or a remote host.
public struct GraphItem: Sendable, Equatable, Hashable {
    public enum Lane: Sendable, Equatable, Hashable { case center, lan, remote }

    public var id: String
    public var lane: Lane
    /// Traffic volume in bytes; drives the node radius and the ring order.
    public var weight: UInt64

    public init(id: String, lane: Lane, weight: UInt64 = 0) {
        self.id = id; self.lane = lane; self.weight = weight
    }
}

public struct GraphPlacement: Sendable, Equatable {
    public var item: GraphItem
    public var position: CGPoint
    public var radius: CGFloat
    public init(item: GraphItem, position: CGPoint, radius: CGFloat) {
        self.item = item; self.position = position; self.radius = radius
    }
}

/// A small deterministic force layout: this Mac at the center, LAN devices on
/// an inner ring, remote hosts on an outer ring, biggest traffic first. The
/// rings are anchors, not cages — pairwise repulsion spreads crowded nodes so
/// every label stays readable. Pure maths: no view, no timer, testable.
///
/// Placement stability matters more than physics purity: hosts churn in and out
/// of the top-60 set constantly, and a layout that reseats every node on each
/// change never settles — the picture jitters and nodes pile up. Surviving ids
/// keep both their slot on the ring and their position; only newcomers seed.
public final class TrafficGraphLayout {
    public private(set) var alpha = 1.0
    private var size: CGSize
    private var items: [GraphItem] = []
    private var position: [String: CGPoint] = [:]
    /// Ring slot per id (index within its lane's biggest-first order). Slots are
    /// renumbered only when the id set changes, so weights moving around cannot
    /// make nodes swap places every tick.
    private var slot: [String: Int] = [:]
    private let alphaDecay = 0.94

    public init(size: CGSize) { self.size = size }

    public func setItems(_ newItems: [GraphItem]) {
        let changed = Set(newItems.map(\.id)) != Set(items.map(\.id))
        items = newItems
        if changed { assignSlots(); seed() }
    }

    public func resize(_ newSize: CGSize) {
        guard newSize != size else { return }
        size = newSize
        seed()
    }

    /// One physics tick. Returns placements in draw order (biggest first).
    @discardableResult
    public func step() -> [GraphPlacement] {
        advance()
        return placements()
    }

    /// One tick without building placements: `settle()` runs many of these back to back.
    private func advance() {
        guard !items.isEmpty else { return }
        alpha = max(alpha * alphaDecay, 0.02)
        let anchors = anchorsByKey()
        // Flat arrays instead of dictionary lookups: the collision pass is O(n^2) and runs many times per settle.
        let placed = items.compactMap { item -> (item: GraphItem, point: CGPoint)? in
            guard let p = position[item.id], let anchor = anchors[item.id] else { return nil }
            return (item, clamp(CGPoint(x: p.x + (anchor.x - p.x) * 0.10, y: p.y + (anchor.y - p.y) * 0.10)))
        }
        var points = placed.map(\.point)
        let radii = placed.map { radius(for: $0.item) }
        // Collision as a positional correction, not an alpha-scaled force: with a
        // spring that fades, overlapping nodes freeze at their overlap once the
        // layout settles — exactly the "circles on top of each other" complaint.
        // Two correction passes per tick clear almost all of it, and they run
        // regardless of alpha.
        for _ in 0..<2 {
            for i in points.indices {
                var p = points[i]
                for j in points.indices where j != i {
                    let q = points[j]
                    let dx = p.x - q.x, dy = p.y - q.y
                    let minGap = radii[i] + radii[j] + 14
                    let squared = dx * dx + dy * dy
                    guard squared < minGap * minGap else { continue }
                    // Two nodes on the exact same point have no direction to separate along; pick a
                    // deterministic one (golden-angle steps by index) so they still split apart.
                    let coincident = squared < Self.coincidentSquared
                    let angle = Self.goldenAngle * Double(i + 1)
                    let ux = coincident ? CGFloat(cos(angle)) * Self.minDistance : dx
                    let uy = coincident ? CGFloat(sin(angle)) * Self.minDistance : dy
                    let distance = coincident ? Self.minDistance : max(squared.squareRoot(), Self.minDistance)
                    // Split the overlap between the two nodes.
                    let push = (minGap - distance) / distance * 0.5
                    let shared = CGPoint(x: ux * push, y: uy * push)
                    points[j] = clamp(CGPoint(x: q.x - shared.x, y: q.y - shared.y))
                    p = CGPoint(x: p.x + shared.x, y: p.y + shared.y)
                }
                points[i] = clamp(p)
            }
        }
        var next = position
        for (entry, point) in zip(placed, points) { next[entry.item.id] = point }
        position = next
    }

    private static let minDistance: CGFloat = 0.01
    private static let coincidentSquared: CGFloat = 1e-12
    private static let goldenAngle = 2.399_963_229_728_653

    /// The alpha below which the layout counts as settled.
    public static let settledAlpha = 0.03
    /// Upper bound on the ticks one `settle()` runs, so a call always returns quickly.
    public static let maxSettleSteps = 300

    /// Runs the physics until it settles and returns the final placements.
    ///
    /// The graph view calls this only when the node set or the canvas size changes, then draws the result; zooming,
    /// panning and weight changes never run the physics. Positional corrections (anchor pull, collisions) run on
    /// every tick regardless of alpha, so a few extra ticks after alpha bottoms out let crowded rings finish spreading.
    @discardableResult
    public func settle() -> [GraphPlacement] {
        var steps = 0
        while alpha > Self.settledAlpha, steps < Self.maxSettleSteps {
            advance()
            steps += 1
        }
        for _ in 0..<Self.finishingSteps { advance() }
        return placements()
    }

    private static let finishingSteps = 20

    public func placements() -> [GraphPlacement] {
        items.compactMap { item in
            position[item.id].map { GraphPlacement(item: item, position: $0, radius: radius(for: item)) }
        }
        .sorted { lhs, rhs in
            lhs.item.lane == rhs.item.lane ? lhs.item.weight > rhs.item.weight : lhs.item.lane.sortRank < rhs.item.lane.sortRank
        }
    }

    // MARK: - Seeding and anchors

    private func assignSlots() {
        // Survivors keep their order on the ring but are renumbered densely, so removals never leave two
        // nodes on one angle; newcomers take the slots after them, biggest first.
        var newSlot: [String: Int] = [:]
        for lane in [GraphItem.Lane.center, .lan, .remote] {
            let laneItems = items.filter { $0.lane == lane }
            let survivors = laneItems
                .filter { slot[$0.id] != nil }
                .sorted { (slot[$0.id] ?? 0, $0.id) < (slot[$1.id] ?? 0, $1.id) }
            let newcomers = laneItems
                .filter { slot[$0.id] == nil }
                .sorted { $0.weight != $1.weight ? $0.weight > $1.weight : $0.id < $1.id }
            for (index, item) in (survivors + newcomers).enumerated() { newSlot[item.id] = index }
        }
        slot = newSlot
    }

    private func seed() {
        let anchors = anchorsByKey()
        for item in items where position[item.id] == nil {
            position[item.id] = anchors[item.id]
        }
        position = position.filter { item in items.contains { $0.id == item.key } }
        // Reheat, but never fully: settled nodes should nudge, not jump.
        alpha = max(alpha * 0.5, 0.5)
    }

    private func anchorsByKey() -> [String: CGPoint] {
        let center = CGPoint(x: size.width / 2, y: size.height / 2)
        var out: [String: CGPoint] = [:]
        // Ring slots come from `slot`, not from re-sorting by weight: the anchor
        // of a node is stable until the node set changes.
        let lan = items.filter { $0.lane == .lan }
        let remote = items.filter { $0.lane == .remote }
        let lanRadius = fitRadius(items: lan, base: min(size.width, size.height) * Self.lanBase)
        let remoteRadius = fitRadius(items: remote, base: min(size.width, size.height) * Self.remoteBase)
        for item in lan {
            out[item.id] = ringPoint(center, radius: lanRadius, index: slot[item.id] ?? 0, count: max(lan.count, 1))
        }
        for item in remote {
            out[item.id] = ringPoint(center, radius: remoteRadius, index: slot[item.id] ?? 0, count: max(remote.count, 1))
        }
        for item in items where item.lane == .center { out[item.id] = center }
        return out
    }

    private static let lanBase: CGFloat = 0.17
    private static let remoteBase: CGFloat = 0.40

    /// Radius of a lane's ring around the canvas center, in layout coordinates: the ring its nodes are anchored to.
    /// Zero for the center lane.
    public func ringRadius(for lane: GraphItem.Lane) -> CGFloat {
        let base: CGFloat
        switch lane {
        case .center: return 0
        case .lan: base = Self.lanBase
        case .remote: base = Self.remoteBase
        }
        return fitRadius(items: items.filter { $0.lane == lane }, base: min(size.width, size.height) * base)
    }

    /// The ring grows until its circumference can actually hold the nodes
    /// (diameter + gap each), capped by the canvas. A fixed ring with 60 nodes
    /// is one big overlap; this is what makes crowded graphs readable.
    private func fitRadius(items ring: [GraphItem], base: CGFloat) -> CGFloat {
        let need = ring.reduce(CGFloat(0)) { $0 + radius(for: $1) * 2 + 14 } / (2 * .pi)
        let cap = min(size.width, size.height) / 2 - 34
        return min(max(base, need), max(cap, base))
    }

    private func ringPoint(_ center: CGPoint, radius: CGFloat, index: Int, count: Int) -> CGPoint {
        let angle = -Double.pi / 2 + 2 * Double.pi * Double(index) / Double(count)
        return CGPoint(x: center.x + radius * CGFloat(cos(angle)), y: center.y + radius * CGFloat(sin(angle)))
    }

    public func radius(for item: GraphItem) -> CGFloat {
        if item.lane == .center { return 22 }
        // Square-root scale keeps a gigabyte host ~10x a kilobyte one, not 1000x.
        let scale = min(sqrt(Double(item.weight)) / 400, 14)
        return CGFloat(8 + scale)
    }

    private func clamp(_ p: CGPoint) -> CGPoint {
        let margin: CGFloat = 34
        return CGPoint(x: min(max(p.x, margin), size.width - margin),
                       y: min(max(p.y, margin), size.height - margin))
    }
}

private extension GraphItem.Lane {
    var sortRank: Int { switch self { case .center: 0; case .lan: 1; case .remote: 2 } }
}
