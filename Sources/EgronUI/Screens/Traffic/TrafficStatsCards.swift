import SwiftUI
import Charts
import EgronCore

/// The applications that received the most and the ones that sent the most.
struct TopTransferCards: View {
    let apps: [AppTraffic]
    let onOpen: (AppTraffic) -> Void

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .top, spacing: Theme.Spacing.l) { download.frame(minWidth: 300); upload.frame(minWidth: 300) }
            VStack(spacing: Theme.Spacing.l) { download; upload }
        }
    }

    private var download: some View { card("Top Download", color: Theme.incoming) { $0.bytesIn } }
    private var upload: some View { card("Top Upload", color: Theme.outgoing) { $0.bytesOut } }

    private func card(_ title: String, color: Color, _ value: @escaping (AppTraffic) -> UInt64) -> some View {
        let top = apps.filter { value($0) > 0 }.sorted { (value($1), $0.app.name) < (value($0), $1.app.name) }.prefix(7)
        return SectionCard(title) {
            EmptyView()
        } content: {
            if top.isEmpty {
                PanelEmpty("No traffic in this range")
            } else {
                let peak = Double(max(top.map(value).max() ?? 1, 1))
                VStack(spacing: Theme.Spacing.s) {
                    ForEach(Array(top)) { item in
                        Button { onOpen(item) } label: {
                            HStack(spacing: Theme.Spacing.s) {
                                AppIconTile(app: item.app, size: 20)
                                Text(item.app.name).lineLimit(1).truncationMode(.middle).frame(width: 140, alignment: .leading)
                                ProgressView(value: Double(value(item)), total: peak).tint(color)
                                Text(Formatting.bytes(value(item))).foregroundStyle(.secondary).tabularNumbers()
                                    .frame(width: 74, alignment: .trailing)
                            }
                            .font(.callout)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
    }
}

/// Connections over time, split by verdict.
struct VerdictChartCard: View {
    let samples: [TrafficSample]

    private struct Point: Identifiable {
        var time: Date
        var verdict: String
        var count: Int
        var id: String { "\(time.timeIntervalSince1970) \(verdict)" }
    }

    private var points: [Point] {
        samples.flatMap { s in
            [Point(time: s.bucketStart, verdict: "Allowed", count: max(0, s.connections - s.denied)),
             Point(time: s.bucketStart, verdict: "Blocked", count: s.denied)]
        }
    }

    var body: some View {
        SectionCard("Allowed and Blocked Connections") {
            EmptyView()
        } content: {
            Chart(points) { point in
                AreaMark(x: .value("Time", point.time), y: .value("Connections", point.count))
                    .foregroundStyle(by: .value("Verdict", point.verdict))
            }
            .chartForegroundStyleScale(["Allowed": Color.green, "Blocked": Color.red])
            .frame(height: 180)
        }
    }
}

/// What each browser loaded from, by registrable domain.
struct BrowserSitesCard: View {
    let browsers: [BrowserSites]
    let onOpen: (String) -> Void
    @State private var chosen: String?

    private var browser: BrowserSites? { browsers.first { $0.id == chosen } ?? browsers.first }

    var body: some View {
        SectionCard("Sites by Browser") {
            if browsers.count > 1 {
                Picker("Browser", selection: Binding(get: { browser?.id ?? "" }, set: { chosen = $0 })) {
                    ForEach(browsers) { Text($0.app.name).tag($0.id) }
                }
                .labelsHidden()
                .fixedSize()
            } else if let browser {
                Text(browser.app.name).font(.caption).foregroundStyle(.secondary)
            }
        } content: {
            if let browser {
                let peak = Double(max(browser.sites.first?.connections ?? 1, 1))
                VStack(spacing: Theme.Spacing.s) {
                    ForEach(browser.sites.prefix(15)) { site in
                        Button { onOpen(site.domain) } label: {
                            HStack(spacing: Theme.Spacing.s) {
                                Text(site.domain).lineLimit(1).truncationMode(.middle).frame(width: 220, alignment: .leading)
                                    .help(site.domain)
                                ProgressView(value: Double(site.connections), total: peak)
                                Text("\(Formatting.count(site.connections)) \(site.connections == 1 ? "connection" : "connections")")
                                    .foregroundStyle(.secondary).tabularNumbers().frame(width: 130, alignment: .trailing)
                                Text(Formatting.bytes(site.bytes)).foregroundStyle(.secondary).tabularNumbers()
                                    .frame(width: 74, alignment: .trailing)
                            }
                            .font(.callout)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                    if browser.unnamedConnections > 0 {
                        LabeledContent("Addresses without a known name",
                                       value: Formatting.count(browser.unnamedConnections))
                            .font(.callout).foregroundStyle(.secondary)
                    }
                }
            } else {
                PanelEmpty("No browser connections in this range")
            }
        }
    }
}

/// Traffic per service port, from the recorded connections in the range.
struct PortTrafficCard: View {
    let connections: [Connection]
    let onOpen: (String) -> Void

    private struct Entry: Identifiable {
        var port: UInt16
        var transport: String
        var connections: Int
        var bytes: UInt64
        var id: String { "\(port)/\(transport)" }
    }

    private var entries: [Entry] {
        var byPort: [String: Entry] = [:]
        for c in connections {
            let transport = c.endpoint.transport.title
            let key = "\(c.servicePort)/\(transport)"
            var entry = byPort[key] ?? Entry(port: c.servicePort, transport: transport, connections: 0, bytes: 0)
            entry.connections += c.connectionCount
            entry.bytes += c.bytesSent + c.bytesReceived
            byPort[key] = entry
        }
        return byPort.values.sorted { ($0.bytes, $1.port) > ($1.bytes, $0.port) }
    }

    var body: some View {
        SectionCard("Traffic by Port") {
            EmptyView()
        } content: {
            let top = Array(entries.prefix(12))
            if top.isEmpty {
                PanelEmpty("No traffic in this range")
            } else {
                let peak = Double(max(top.first?.bytes ?? 1, 1))
                VStack(spacing: Theme.Spacing.s) {
                    ForEach(top) { entry in
                        Button { onOpen(String(entry.port)) } label: {
                            HStack(spacing: Theme.Spacing.s) {
                                Text(PortServices.display(entry.port, transport: entry.transport))
                                    .lineLimit(1).frame(width: 200, alignment: .leading)
                                ProgressView(value: Double(entry.bytes), total: peak).tint(Theme.accent)
                                Text("\(Formatting.count(entry.connections)) \(entry.connections == 1 ? "connection" : "connections")")
                                    .foregroundStyle(.secondary).tabularNumbers().frame(width: 130, alignment: .trailing)
                                Text(Formatting.bytes(entry.bytes)).foregroundStyle(.secondary).tabularNumbers()
                                    .frame(width: 74, alignment: .trailing)
                            }
                            .font(.callout)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
    }
}
