import SwiftUI
import AppKit
import EgronCore

/// Routes scroll-wheel events over this view to a zoom callback with the pointer location (in the view's
/// coordinates), leaving the rest of the window (its ScrollView) scrolling normally.
struct ScrollWheelZoomModifier: ViewModifier {
    let onZoom: (_ factor: CGFloat, _ location: CGPoint) -> Void
    @State private var tracker = PointerTracker()

    /// Plain reference state the event monitor reads. Not observed: pointer movement must not re-render the view.
    final class PointerTracker {
        var location: CGPoint?
        var monitor: Any?
        var onZoom: ((CGFloat, CGPoint) -> Void)?
    }

    func body(content: Content) -> some View {
        tracker.onZoom = onZoom
        return content
            .onContinuousHover(coordinateSpace: .local) { phase in
                if case .active(let location) = phase { tracker.location = location } else { tracker.location = nil }
            }
            .onAppear(perform: install)
            .onDisappear {
                if let monitor = tracker.monitor { NSEvent.removeMonitor(monitor) }
                tracker.monitor = nil
            }
    }

    private func install() {
        guard tracker.monitor == nil else { return }
        let tracker = tracker
        tracker.monitor = NSEvent.addLocalMonitorForEvents(matching: [.scrollWheel]) { event in
            guard let location = tracker.location, event.window != nil else { return event }
            let delta = event.hasPreciseScrollingDeltas ? event.scrollingDeltaY : event.scrollingDeltaY * 18
            tracker.onZoom?(exp(delta * 0.006), location)
            return nil
        }
    }
}

extension View {
    func scrollWheelZoom(_ onZoom: @escaping (_ factor: CGFloat, _ location: CGPoint) -> Void) -> some View {
        modifier(ScrollWheelZoomModifier(onZoom: onZoom))
    }
}

/// Per-host aggregation state while building graph nodes.
private struct Bucket {
    var bytes: UInt64 = 0, allowed = 0, denied = 0
    var apps: Set<String> = [], ips: Set<String> = []
    var isLAN = false
    var location: String?
    /// Reverse-DNS name for an address the kernel gave no host name; display only.
    var resolvedName: String?
    var port: UInt16?
    var transport: TransportProtocol = .tcp
    var first = Date.distantFuture, last = Date.distantPast
}

/// Per-host nodes for the Traffic graph: this Mac, LAN devices in gray on an
/// inner ring, remote hosts on an outer ring sized by traffic.
struct TrafficGraphNode: Identifiable, Equatable {
    let id: String
    let label: String
    let isLAN: Bool
    let bytes: UInt64
    let allowed: Int
    let denied: Int
    let apps: [String]
    let ips: [String]
    let location: String?
    let firstSeen: Date
    let lastSeen: Date
    /// Wiretap-style classification ("tracking", "cdn", "dns", …) for the
    /// ring colour, the legend and the graph filters.
    let category: String
    let categoryLabel: String
    let categoryHex: String

    /// Nodes are keyed by what the connection itself says (`displayHost`: the kernel-known host name, else the
    /// address). A reverse-DNS name is only a label: it is chosen by whoever controls the reverse zone, so it must
    /// never decide what Block, Monitor or the AI explanation act on.
    static func make(from connections: [Connection], resolved: [String: String] = [:]) -> [TrafficGraphNode] {
        var buckets: [String: Bucket] = [:]
        for c in connections {
            let host = c.endpoint.displayHost
            guard !host.isEmpty else { continue }
            let lan = c.endpoint.geo?.isLocal == true || c.endpoint.onLocalSubnet == true || IPAddress(c.endpoint.ip)?.isLocalNetwork == true
            var b = buckets[host] ?? Bucket()
            b.bytes += c.bytesSent + c.bytesReceived
            if c.isDenied { b.denied += c.connectionCount } else { b.allowed += c.connectionCount }
            b.apps.insert(c.app.name)
            if !c.endpoint.ip.isEmpty { b.ips.insert(c.endpoint.ip) }
            b.isLAN = lan
            if b.location == nil, let geo = c.endpoint.geo, !geo.isLocal { b.location = geo.shortName }
            if b.port == nil { b.port = c.endpoint.port; b.transport = c.endpoint.transport }
            if c.endpoint.host == nil, b.resolvedName == nil, let name = resolved[c.endpoint.ip], !name.isEmpty {
                b.resolvedName = name
            }
            b.first = min(b.first, c.firstSeen); b.last = max(b.last, c.lastSeen)
            buckets[host] = b
        }
        var lan = buckets.filter { $0.value.isLAN }.map { node(for: $0, isLAN: true) }
        var remote = buckets.filter { !$0.value.isLAN }.map { node(for: $0, isLAN: false) }
        lan.sort { $0.bytes != $1.bytes ? $0.bytes > $1.bytes : $0.id < $1.id }
        remote.sort { $0.bytes != $1.bytes ? $0.bytes > $1.bytes : $0.id < $1.id }
        // The busiest 60 remote hosts are drawn; the rest stay in the lists.
        return remote.prefix(60).map { $0 } + lan
    }

    private static func node(for entry: (key: String, value: Bucket), isLAN: Bool) -> TrafficGraphNode {
        let keyIsIP = entry.value.ips.contains(entry.key)
        let label = keyIsIP ? (entry.value.resolvedName ?? entry.key) : entry.key
        let classification = TrafficClassifier.classify(host: label == entry.key && keyIsIP ? nil : label,
                                                        ip: entry.value.ips.first ?? entry.key,
                                                        port: entry.value.port ?? 0,
                                                        transport: entry.value.transport)
        return TrafficGraphNode(id: entry.key, label: label, isLAN: isLAN, bytes: entry.value.bytes,
                                allowed: entry.value.allowed, denied: entry.value.denied,
                                apps: entry.value.apps.sorted(), ips: entry.value.ips.sorted(),
                                location: entry.value.location, firstSeen: entry.value.first, lastSeen: entry.value.last,
                                category: classification.category.rawValue,
                                categoryLabel: classification.label,
                                categoryHex: classification.hexColor)
    }
}

private extension TrafficGraphNode {
    /// Cool slate for LAN nodes, matching the map's quiet palette.
    static let lanGray = Color(red: 0x64 / 255, green: 0x74 / 255, blue: 0x8B / 255)
}

extension TrafficGraphCard {
    static let lanGray = Color(red: 0x64 / 255, green: 0x74 / 255, blue: 0x8B / 255)
    static let lanNSGray = NSColor(calibratedRed: 0x64 / 255, green: 0x74 / 255, blue: 0x8B / 255, alpha: 1)
}

/// Holds the layout and the label bitmaps across redraws.
///
/// Following Wiretap's graph: the physics runs to completion only when the node set or the canvas size changes,
/// and every other redraw (zoom, pan, selection, traffic weights) reuses the settled positions. Deliberately NOT
/// @Observable: the canvas calls it during render, and writing an observed object from a render pass trips an
/// AttributeGraph precondition and aborts the process on window resize.
final class TrafficGraphDriver {
    private var layout: TrafficGraphLayout?
    private var layoutSize: CGSize = .zero
    private var lastItems: [GraphItem] = []
    private var lastSignature: [String] = []
    private var cached: [GraphPlacement] = []

    func placements(for items: [GraphItem], size: CGSize) -> [GraphPlacement] {
        if layout == nil || size != layoutSize {
            layout = TrafficGraphLayout(size: size)
            layoutSize = size
            lastSignature = []
            lastItems = []
        }
        guard let layout else { return [] }
        if items == lastItems { return cached }
        lastItems = items
        layout.setItems(items)
        // Weight changes resize nodes but must not move them; only membership runs the physics.
        let signature = items.map { "\($0.id):\($0.lane)" }
        if signature != lastSignature {
            lastSignature = signature
            cached = layout.settle()
        } else {
            cached = layout.placements()
        }
        return cached
    }

    /// Radius of the ring the LAN nodes are anchored to, in layout coordinates. It grows with the number of
    /// devices, so the dashed "Local network" ring must follow it rather than assume the base size.
    var lanRingRadius: CGFloat { layout?.ringRadius(for: .lan) ?? 0 }

    // Labels are the dominant cost in the canvas: resolving SwiftUI Text for every node on every redraw costs more
    // than all the geometry together. Each label is rendered once into a bitmap and reused; the canvas only draws
    // it, at a constant on-screen size so it stays crisp at any zoom.
    private var labelImages: [String: Image] = [:]

    /// `dark` selects the appearance the label colour resolves under. It is part of the cache key: a bitmap keeps
    /// the colour it was drawn with, so a label cached in light mode must not be reused in dark mode.
    func labelImage(_ text: String, lan: Bool, dark: Bool) -> Image {
        let key = text + (lan ? "\u{0}lan" : "") + (dark ? "\u{0}dark" : "\u{0}light")
        if let cached = labelImages[key] { return cached }
        let attrs: [NSAttributedString.Key: Any] = [
            .font: NSFont.systemFont(ofSize: 11, weight: .regular),
            .foregroundColor: lan ? TrafficGraphCard.lanNSGray : NSColor.labelColor,
        ]
        let attributed = NSAttributedString(string: text, attributes: attrs)
        let textSize = attributed.size()
        let scale = 2.0   // Retina backing so the canvas text stays crisp
        let nsImage = NSImage(size: NSSize(width: ceil(textSize.width), height: ceil(textSize.height)))
        if let rep = NSBitmapImageRep(bitmapDataPlanes: nil,
                                      pixelsWide: max(1, Int(ceil(textSize.width * scale))),
                                      pixelsHigh: max(1, Int(ceil(textSize.height * scale))),
                                      bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                      colorSpaceName: .calibratedRGB, bytesPerRow: 0, bitsPerPixel: 0) {
            rep.size = NSSize(width: textSize.width, height: textSize.height)
            let appearance = NSAppearance(named: dark ? .darkAqua : .aqua) ?? NSAppearance.currentDrawing()
            appearance.performAsCurrentDrawingAppearance {
                NSGraphicsContext.saveGraphicsState()
                NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
                attributed.draw(at: .zero)
                NSGraphicsContext.restoreGraphicsState()
            }
            nsImage.addRepresentation(rep)
        }
        // Host sets churn over a long session; drop the cache rather than grow it forever.
        if labelImages.count > 400 { labelImages.removeAll() }
        let image = Image(nsImage: nsImage)
        labelImages[key] = image
        return image
    }
}

struct TrafficGraphCard: View {
    let nodes: [TrafficGraphNode]
    @Environment(AppModel.self) private var model
    @Binding var selectedID: String?

    @State private var filter: GraphFilter = .all
    @State private var query = ""
    @State private var showLegend = false

    enum GraphFilter: String, CaseIterable, Identifiable {
        case all, https, tracking, cdn, dns, alerts
        var id: String { rawValue }
        var label: String {
            switch self {
            case .all: "All"; case .https: "HTTPS"; case .tracking: "Tracking"
            case .cdn: "CDN"; case .dns: "DNS"; case .alerts: "Alerts"
            }
        }
    }

    /// The nodes the canvas draws after the search box and the filter pills.
    private var visibleNodes: [TrafficGraphNode] {
        nodes.filter { node in
            if !query.isEmpty {
                let q = query.lowercased()
                let hit = node.id.lowercased().contains(q) || node.label.lowercased().contains(q)
                    || node.ips.contains { $0.lowercased().contains(q) }
                    || node.apps.contains { $0.lowercased().contains(q) }
                if !hit { return false }
            }
            switch filter {
            case .all: return true
            case .https: return node.category == "safe" && (node.categoryLabel == "HTTPS" || node.categoryLabel == "QUIC/HTTP3")
            case .tracking: return node.category == "tracking"
            case .cdn: return node.category == "cdn"
            case .dns: return node.category == "dns"
            case .alerts: return node.denied > node.allowed || badVerdict(node) != nil
            }
        }
    }

    private func badVerdict(_ node: TrafficGraphNode) -> ThreatIntelVerdict? {
        node.ips.lazy.compactMap { model.threatVerdict(forIP: $0) }.first { $0.isBad }
    }

    private var items: [GraphItem] {
        var out = [GraphItem(id: Self.localID, lane: .center, weight: visibleNodes.reduce(0) { $0 + $1.bytes })]
        out += visibleNodes.map { GraphItem(id: $0.id, lane: $0.isLAN ? .lan : .remote, weight: $0.bytes) }
        return out
    }

    static let localID = "This Mac"

    var body: some View {
        SectionCard("Traffic Graph", accessory: { toolbar }) {
            VStack(alignment: .leading, spacing: Theme.Spacing.m) {
                graph
                if let id = selectedID, let node = visibleNodes.first(where: { $0.id == id }) {
                    Divider()
                    TrafficGraphNodeCard(node: node)
                }
            }
        }
    }

    private var toolbar: some View {
        HStack(spacing: Theme.Spacing.s) {
            PillSegmented(selection: $filter, options: GraphFilter.allCases.map { ($0, $0.label) },
                          accessibilityLabel: "Graph filter")
            TextField("Search host, IP, app…", text: $query)
                .textFieldStyle(.plain)
                .frame(width: 170)
                .padding(.horizontal, 8).padding(.vertical, 5)
                .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 6))
            Button { showLegend.toggle() } label: {
                Image(systemName: "info.circle")
            }
            .buttonStyle(.borderless)
            .help("Legend: node colours, ring meanings")
            .popover(isPresented: $showLegend, arrowEdge: .bottom) {
                legendContent
                    .padding(Theme.Spacing.m)
                    .frame(width: 340)
            }
        }
    }

    private var legendContent: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.s) {
            Text("Node colour").font(.caption.weight(.semibold))
            legendRow(Theme.allowed, "Allowed", "no blocks against this host")
            legendRow(Theme.denied, "Blocked", "more blocked than allowed flows")
            legendRow(Self.lanGray, "LAN device", "gray, on the dashed local-network ring")
            legendRow(Self.hexColor("#f59e0b"), "Tracking", "known ad/analytics domain")
            legendRow(Self.hexColor("#6366f1"), "CDN", "edge infrastructure, not a real endpoint")
            legendRow(Self.hexColor("#38bdf8"), "DNS", "resolver traffic (port 53/853)")
            legendRow(Self.hexColor("#fb923c"), "Admin", "SSH and other admin ports")
            legendRow(Self.hexColor("#94a3b8"), "Unknown", "no label yet")
            Divider()
            Text("Size, links, marks").font(.caption.weight(.semibold))
            legendSample(HStack(spacing: 4) {
                Circle().fill(Self.hexColor("#94a3b8")).frame(width: 6, height: 6)
                Circle().fill(Self.hexColor("#94a3b8")).frame(width: 15, height: 15)
            }, "Node size", "more traffic means a bigger node")
            legendSample(HStack(spacing: 6) {
                Capsule().fill(Self.lanGray).frame(width: 26, height: 1)
                Capsule().fill(Self.lanGray).frame(width: 26, height: 4)
            }, "Link thickness", "the line to This Mac grows with volume")
            legendSample(HStack(spacing: 4) {
                Circle().fill(Theme.allowed.opacity(0.85)).frame(width: 14, height: 14)
                Circle().fill(Theme.attention).frame(width: 6, height: 6).offset(x: -3)
            }, "Reputation dot", "opt-in threat-intel verdict on this host")
            Text("Only the 60 busiest remote hosts are drawn; drag to pan, scroll to zoom.")
                .font(.caption2).foregroundStyle(.secondary)
        }
    }

    private func legendRow(_ color: Color, _ name: String, _ note: String) -> some View {
        legendSample(Circle().fill(color).frame(width: 10, height: 10), name, note)
    }

    private func legendSample(_ sample: some View, _ name: String, _ note: String) -> some View {
        HStack(alignment: .top, spacing: Theme.Spacing.s) {
            sample.frame(width: 34, alignment: .center).padding(.top, 2)
            VStack(alignment: .leading, spacing: 0) {
                Text(name).font(.caption)
                Text(note).font(.caption2).foregroundStyle(.secondary)
            }
        }
    }

    static func hexColor(_ hex: String) -> Color {
        var digits = hex
        if digits.hasPrefix("#") { digits.removeFirst() }
        guard digits.count == 6, let value = UInt64(digits, radix: 16) else { return Color.secondary }
        let r = Double((value >> 16) & 0xFF) / 255.0
        let g = Double((value >> 8) & 0xFF) / 255.0
        let b = Double(value & 0xFF) / 255.0
        return Color(.sRGB, red: r, green: g, blue: b, opacity: 1)
    }

    private var graph: some View {
        // Per-node drawing data is computed once per data change here. Zoom and pan live in the canvas view below,
        // so they redraw only the canvas and never re-run colour parsing or threat-verdict lookups.
        var infoByID: [String: GraphDrawInfo] = [:]
        for node in visibleNodes { infoByID[node.id] = drawInfo(for: node) }
        return TrafficGraphCanvas(items: items, infoByID: infoByID, selectedID: $selectedID)
            .frame(minHeight: 360, idealHeight: 440)
    }

    private func drawInfo(for node: TrafficGraphNode) -> GraphDrawInfo {
        // Wiretap ring colours: tracking amber, CDN indigo, DNS sky, admin
        // orange; plain allowed stays green, unlabeled hosts slate.
        let fill: Color
        if node.denied > node.allowed { fill = Theme.denied.opacity(0.85) }
        else if node.denied > 0 { fill = Theme.denied.opacity(0.45) }
        else if ["tracking", "cdn", "dns", "admin"].contains(node.category) {
            fill = Self.hexColor(node.categoryHex).opacity(0.85)
        } else if node.category == "unknown" {
            fill = Self.hexColor(node.categoryHex).opacity(0.7)
        } else {
            fill = Theme.allowed.opacity(0.8)
        }
        let verdict = verdict(for: node)
        // Links light up only while the connection is actually exchanging data
        // (Wiretap's behavior): an idle host keeps a barely visible thread so the
        // map does not jump, and a live one gets a colored, weighted edge.
        let active = Date().timeIntervalSince(node.lastSeen) <= 10
        let edgeColor: Color
        let edgeWidth: CGFloat
        if !active {
            edgeColor = Self.lanGray.opacity(0.12)
            edgeWidth = 0.75
        } else {
            edgeColor = node.denied > node.allowed ? Theme.denied.opacity(0.55)
                : node.denied > 0 ? Theme.attention.opacity(0.45)
                : Theme.allowed.opacity(0.5)
            edgeWidth = min(1.5 + CGFloat(node.bytes) / 2_000_000, 3.5)
        }
        return GraphDrawInfo(
            label: node.label,
            fill: fill,
            edgeColor: edgeColor,
            edgeWidth: edgeWidth,
            markColor: verdict?.isBad == true
                ? (verdict?.status == .malicious ? Theme.denied : Theme.attention) : nil
        )
    }

    private func verdict(for node: TrafficGraphNode) -> ThreatIntelVerdict? {
        node.ips.lazy.compactMap { model.threatVerdict(forIP: $0) }.first { $0.isBad }
            ?? node.ips.lazy.compactMap { model.threatVerdict(forIP: $0) }.first
    }
}

/// Everything the canvas needs per node, computed once per data change.
struct GraphDrawInfo: Equatable {
    var label: String
    var fill: Color
    var edgeColor: Color
    var edgeWidth: CGFloat
    var markColor: Color?     // reputation dot (bad threat-intel verdict)
}

/// Draws the settled graph under the current zoom and pan.
///
/// Zoom and pan are a `GraphViewport` value in this view's state: each wheel, pinch or drag event produces a new
/// viewport and redraws the canvas at once, without a timer and without touching the layout. Geometry is drawn in
/// screen space (positions and radii scaled, line widths not), and labels keep their size, so nothing blurs.
struct TrafficGraphCanvas: View {
    let items: [GraphItem]
    let infoByID: [String: GraphDrawInfo]
    @Binding var selectedID: String?

    @State private var driver = TrafficGraphDriver()
    @State private var viewport = GraphViewport()
    @State private var lastDrag: CGSize = .zero
    @State private var lastMagnify: CGFloat = 1
    @Environment(\.colorScheme) private var colorScheme

    /// Below this zoom only nodes at least this big (on screen) keep their label, so a zoomed-out graph stays legible.
    private static let labelZoomThreshold: CGFloat = 0.75
    private static let minLabeledRadius: CGFloat = 12

    var body: some View {
        GeometryReader { geo in
            let center = CGPoint(x: geo.size.width / 2, y: geo.size.height / 2)
            let viewport = viewport
            let dark = colorScheme == .dark
            Canvas { gc, size in
                draw(in: &gc, size: size, viewport: viewport, dark: dark)
            }
            .contentShape(Rectangle())
            .gesture(SpatialTapGesture().onEnded { value in
                selectedID = hit(at: value.location, size: geo.size)
            })
            .gesture(DragGesture(minimumDistance: 4).onChanged { value in
                let delta = CGSize(width: value.translation.width - lastDrag.width,
                                   height: value.translation.height - lastDrag.height)
                self.viewport = self.viewport.panned(by: delta)
                lastDrag = value.translation
            }.onEnded { _ in lastDrag = .zero })
            .gesture(MagnifyGesture().onChanged { value in
                self.viewport = self.viewport.zoomed(by: value.magnification / lastMagnify,
                                                     about: value.startLocation, center: center)
                lastMagnify = value.magnification
            }.onEnded { _ in lastMagnify = 1 })
            .scrollWheelZoom { factor, location in
                self.viewport = self.viewport.zoomed(by: factor, about: location, center: center)
            }
            .overlay(alignment: .bottomTrailing) { zoomControls(center: center) }
        }
    }

    private func zoomControls(center: CGPoint) -> some View {
        HStack(spacing: 4) {
            Button { viewport = viewport.zoomed(by: 1.25, about: center, center: center) } label: {
                Image(systemName: "plus.magnifyingglass")
            }
            .help("Zoom in")
            Button { viewport = viewport.zoomed(by: 0.8, about: center, center: center) } label: {
                Image(systemName: "minus.magnifyingglass")
            }
            .help("Zoom out")
            Button { viewport = GraphViewport() } label: { Image(systemName: "arrow.counterclockwise") }
                .help("Reset zoom and position")
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
        .padding(Theme.Spacing.m)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8))
        .padding(Theme.Spacing.s)
    }

    private func hit(at point: CGPoint, size: CGSize) -> String? {
        let center = CGPoint(x: size.width / 2, y: size.height / 2)
        return Self.hitTest(point, placements: driver.placements(for: items, size: size), viewport: viewport, center: center)
    }

    /// Tap tolerance around a node, in screen points.
    static let hitTolerance: CGFloat = 8

    /// The node a tap at `point` (screen coordinates) selects: among the nodes within their radius plus
    /// `tolerance` screen points, the one whose edge is nearest, so a tap inside a node always picks that node
    /// even when a bigger neighbour's tolerance ring reaches over it (zoomed out, the rings overlap the gaps).
    static func hitTest(_ point: CGPoint, placements: [GraphPlacement], viewport: GraphViewport, center: CGPoint,
                        tolerance: CGFloat = hitTolerance) -> String? {
        let layoutPoint = viewport.layoutPoint(for: point, center: center)
        let slack = tolerance / viewport.zoom
        var best: (id: String, gap: CGFloat)?
        for placement in placements {
            let distance = hypot(placement.position.x - layoutPoint.x, placement.position.y - layoutPoint.y)
            let gap = distance - placement.radius
            guard gap <= slack else { continue }
            if best.map({ gap < $0.gap }) ?? true { best = (placement.item.id, gap) }
        }
        return best?.id
    }

    private func draw(in gc: inout GraphicsContext, size: CGSize, viewport: GraphViewport, dark: Bool) {
        let placements = driver.placements(for: items, size: size)
        let center = CGPoint(x: size.width / 2, y: size.height / 2)
        let hub = viewport.screenPoint(for: center, center: center)
        let zoom = viewport.zoom

        // The LAN perimeter: a dashed gray ring labelled like the map's cards.
        let inner = (driver.lanRingRadius + 26) * zoom
        gc.stroke(Circle().path(in: CGRect(x: hub.x - inner, y: hub.y - inner, width: inner * 2, height: inner * 2)),
                  with: .color(TrafficGraphCard.lanGray.opacity(0.5)),
                  style: StrokeStyle(lineWidth: 1, dash: [5, 4]))
        gc.draw(driver.labelImage("Local network", lan: true, dark: dark), at: CGPoint(x: hub.x, y: hub.y - inner - 8))

        // Links first, so every node is drawn over every line.
        for placement in placements where placement.item.lane != .center {
            guard let info = infoByID[placement.item.id] else { continue }
            var line = Path()
            line.move(to: hub)
            line.addLine(to: viewport.screenPoint(for: placement.position, center: center))
            gc.stroke(line, with: .color(info.edgeColor), lineWidth: info.edgeWidth)
        }

        for placement in placements {
            let info = infoByID[placement.item.id]
            let p = viewport.screenPoint(for: placement.position, center: center)
            let r = placement.radius * zoom
            let fill: Color = switch placement.item.lane {
            case .center: Theme.accent
            case .lan: TrafficGraphCard.lanGray.opacity(0.75)
            case .remote: info?.fill ?? TrafficGraphCard.lanGray
            }
            gc.fill(Circle().path(in: CGRect(x: p.x - r, y: p.y - r, width: r * 2, height: r * 2)), with: .color(fill))
            if selectedID == placement.item.id {
                gc.stroke(Circle().path(in: CGRect(x: p.x - r - 3, y: p.y - r - 3, width: r * 2 + 6, height: r * 2 + 6)),
                          with: .color(Theme.accent), lineWidth: 1.5)
            }
            // Reputation dot from the opt-in threat-intel checks.
            if let mark = info?.markColor {
                gc.fill(Circle().path(in: CGRect(x: p.x + r - 4, y: p.y - r - 2, width: 7, height: 7)), with: .color(mark))
            }
        }

        // Labels last, so no node covers another node's label.
        for placement in placements {
            let r = placement.radius * zoom
            let showsLabel = placement.item.lane == .center || zoom >= Self.labelZoomThreshold
                || r >= Self.minLabeledRadius || selectedID == placement.item.id
            guard showsLabel else { continue }
            let p = viewport.screenPoint(for: placement.position, center: center)
            let id = placement.item.id
            let text = infoByID[id]?.label ?? id
            let label = id == TrafficGraphCard.localID ? "This Mac" : (text.count > 26 ? String(text.prefix(24)) + "…" : text)
            gc.draw(driver.labelImage(label, lan: placement.item.lane == .lan, dark: dark), at: CGPoint(x: p.x, y: p.y + r + 9))
        }
    }
}

/// The details of the node under the cursor: who talks to whom, how much, and
/// the two opt-in intelligence buttons.
struct TrafficGraphNodeCard: View {
    let node: TrafficGraphNode
    @Environment(AppModel.self) private var model

    private var verdict: ThreatIntelVerdict? {
        node.ips.lazy.compactMap { model.threatVerdict(forIP: $0) }.first { $0.isBad }
            ?? node.ips.lazy.compactMap { model.threatVerdict(forIP: $0) }.first
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.s) {
            HStack(spacing: Theme.Spacing.s) {
                Text(node.label).font(.callout.weight(.semibold)).textSelection(.enabled)
                if node.isLAN { TagLabel("LAN", tone: .info) }
                if let verdict {
                    TagLabel("\(verdict.provider.title): \(verdict.status.rawValue)",
                             tone: verdict.status == .malicious ? .danger : verdict.status == .suspicious ? .warning : .success)
                }
                Spacer()
            }
            Text("\(Formatting.count(node.allowed)) allowed, \(Formatting.count(node.denied)) blocked, \(Formatting.bytes(node.bytes))")
                .font(.caption).foregroundStyle(.secondary).tabularNumbers()
            HStack(spacing: Theme.Spacing.m) {
                if let location = node.location {
                    Label(location, systemImage: "globe").font(.caption).foregroundStyle(.secondary)
                }
                if !node.ips.isEmpty {
                    Text(node.ips.prefix(3).joined(separator: ", "))
                        .font(.egMonoSmall).foregroundStyle(.secondary).textSelection(.enabled)
                }
            }
            Text("First seen \(Formatting.relativeTime(from: node.firstSeen)), last \(Formatting.relativeTime(from: node.lastSeen))")
                .font(.caption).foregroundStyle(.secondary)
            if !node.apps.isEmpty {
                Text(node.apps.prefix(6).joined(separator: ", ")).font(.caption).foregroundStyle(.secondary).lineLimit(2)
            }
            if !node.isLAN {
                HStack(spacing: Theme.Spacing.s) {
                    Button("Block", systemImage: "minus.circle") { model.blockGraphHost(node.id, ips: node.ips) }
                        .controlSize(.small)
                        .tint(Theme.denied)
                        .help("Deny every app from reaching \(node.id)")
                    Button("Monitor", systemImage: "magnifyingglass") { model.navigate(to: .networkMonitor, search: node.id) }
                        .controlSize(.small)
                        .help("Open these connections in the Network Monitor")
                }
            }
            if model.settings.threatIntelProvider != .none, !node.isLAN {
                Button("Check reputation") { node.ips.forEach { model.refreshThreatVerdict(forIP: $0) } }
                    .controlSize(.small)
            }
            if model.aiConfigured, let host = model.connectionForGraphHost(node.id) {
                explainRow(id: node.id, connection: host)
            }
        }
    }

    @ViewBuilder private func explainRow(id: String, connection: Connection) -> some View {
        if model.aiBusy(for: id) {
            HStack(spacing: Theme.Spacing.s) { ProgressView().controlSize(.small); Text("Asking the model…").font(.caption).foregroundStyle(.secondary) }
        } else if let text = model.aiExplanation(for: id) {
            VStack(alignment: .leading, spacing: 2) {
                Text(text).font(.callout).fixedSize(horizontal: false, vertical: true)
                Button("Ask again") { model.clearAIExplanation(for: id); model.askAIAbout(connection: connection, id: id) }.controlSize(.small)
            }
        } else {
            Button("Explain this connection with AI") { model.askAIAbout(connection: connection, id: id) }.controlSize(.small)
        }
    }
}
