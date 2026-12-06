import SwiftUI
import EgronCore

struct TopApplicationsCard: View {
    let apps: [AppTraffic]
    let canFilter: Bool
    let onOpen: (AppTraffic) -> Void
    let onFilter: (AppTraffic) -> Void

    var body: some View {
        SectionCard("Top Applications") {
            Text("by data").font(.caption).foregroundStyle(.secondary)
        } content: {
            if apps.isEmpty {
                PanelEmpty("No application traffic in this range")
            } else {
                let peak = Double(max(apps.map(\.total).max() ?? 1, 1))
                VStack(spacing: Theme.Spacing.xs) {
                    ForEach(apps) { a in
                        Button { onOpen(a) } label: { AppTrafficRow(traffic: a, peak: peak) }
                            .buttonStyle(.plain)
                            .contextMenu {
                                Button("Show in Network Monitor", systemImage: "waveform.path.ecg") { onOpen(a) }
                                if canFilter { Button("Show Only This App", systemImage: "line.3.horizontal.decrease.circle") { onFilter(a) } }
                            }
                            .accessibilityHint("Shows this application in the Network Monitor")
                    }
                }
            }
        }
    }
}

private struct AppTrafficRow: View {
    let traffic: AppTraffic
    let peak: Double

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: Theme.Spacing.s) {
                AppIconTile(app: traffic.app, size: 22)
                Text(traffic.app.name).font(.callout.weight(.medium)).lineLimit(1).truncationMode(.middle)
                Spacer(minLength: Theme.Spacing.s)
                Text(Formatting.bytes(traffic.total)).font(.callout).foregroundStyle(.secondary).tabularNumbers()
            }
            GeometryReader { geo in
                let width = geo.size.width * (Double(traffic.total) / peak)
                let inShare = traffic.total == 0 ? 0 : Double(traffic.bytesIn) / Double(traffic.total)
                ZStack(alignment: .leading) {
                    Capsule().fill(.quaternary)
                    HStack(spacing: 0) {
                        Rectangle().fill(Theme.incoming).frame(width: max(0, width * inShare))
                        Rectangle().fill(Theme.outgoing).frame(width: max(0, width * (1 - inShare)))
                    }
                    .clipShape(Capsule())
                }
            }
            .frame(height: 5)
            .padding(.leading, 30)
            HStack(spacing: Theme.Spacing.m) {
                Label(Formatting.bytes(traffic.bytesIn), systemImage: "arrow.down").foregroundStyle(Theme.incoming)
                Label(Formatting.bytes(traffic.bytesOut), systemImage: "arrow.up").foregroundStyle(Theme.outgoing)
            }
            .font(.caption).labelStyle(.titleAndIcon).tabularNumbers().padding(.leading, 30)
        }
        .padding(.vertical, 5)
        .contentShape(Rectangle())
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(traffic.app.name), \(Formatting.bytes(traffic.total)) total, \(Formatting.bytes(traffic.bytesIn)) received, \(Formatting.bytes(traffic.bytesOut)) sent")
    }
}

struct TopDestinationsCard: View {
    let destinations: [DestinationStat]
    let onOpen: (DestinationStat) -> Void

    var body: some View {
        SectionCard("Top Destinations") {
            Text("by connections").font(.caption).foregroundStyle(.secondary)
        } content: {
            if destinations.isEmpty {
                PanelEmpty("No destinations in this range")
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(destinations.enumerated()), id: \.element.id) { index, d in
                        if index > 0 { Divider() }
                        Button { onOpen(d) } label: {
                            HStack(spacing: Theme.Spacing.s) {
                                RuleBadge(d.denied ? .denied : .allowed, size: 14)
                                Text(d.host).font(.callout).lineLimit(1).truncationMode(.middle)
                                Spacer(minLength: Theme.Spacing.s)
                                if d.countryCode != "??" { CountryTag(d.countryCode) }
                                Text(Formatting.count(d.connections)).font(.callout).foregroundStyle(.secondary).tabularNumbers()
                                    .frame(minWidth: 44, alignment: .trailing)
                            }
                            .padding(.vertical, 7)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityElement(children: .ignore)
                        .accessibilityLabel("\(d.host), \(Formatting.count(d.connections)) connections, \(d.denied ? "some denied" : "allowed")" + (d.countryCode == "??" ? "" : ", country \(d.countryCode)"))
                        .accessibilityHint("Shows this destination in the Network Monitor")
                    }
                }
            }
        }
    }
}

struct CountriesCard: View {
    let countries: [CountryStat]
    let onOpen: (CountryStat) -> Void
    private let limit = 8

    var body: some View {
        SectionCard("Where You Connect") {
            Text(countries.count == 1 ? "1 country" : "\(countries.count) countries").font(.caption).foregroundStyle(.secondary).tabularNumbers()
        } content: {
            if countries.isEmpty {
                PanelEmpty("No connections to other countries in this range")
            } else {
                let peak = Double(max(countries.map(\.connections).max() ?? 1, 1))
                VStack(spacing: Theme.Spacing.xs) {
                    ForEach(countries.prefix(limit)) { c in
                        Button { onOpen(c) } label: {
                            VStack(alignment: .leading, spacing: 4) {
                                HStack(spacing: Theme.Spacing.s) {
                                    CountryTag(c.countryCode)
                                    Text(c.country).font(.callout).lineLimit(1)
                                    Spacer(minLength: Theme.Spacing.s)
                                    if c.denied > 0 {
                                        Text("\(Formatting.count(c.denied)) denied").font(.caption).foregroundStyle(Theme.denied).tabularNumbers()
                                    }
                                    Text(Formatting.count(c.connections)).font(.callout).foregroundStyle(.secondary).tabularNumbers()
                                        .frame(minWidth: 44, alignment: .trailing)
                                }
                                ProgressView(value: Double(c.connections), total: peak).progressViewStyle(.linear).tint(Theme.accent)
                                    .accessibilityHidden(true)
                            }
                            .padding(.vertical, 4)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityElement(children: .ignore)
                        .accessibilityLabel("\(c.country), \(Formatting.count(c.connections)) connections" + (c.denied > 0 ? ", \(Formatting.count(c.denied)) denied" : "") + ", \(Formatting.bytes(c.bytes))")
                        .accessibilityHint("Shows this country in the Network Monitor")
                    }
                    if countries.count > limit {
                        Text("and \(countries.count - limit) more").font(.caption).foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
            }
        }
    }
}

struct PanelEmpty: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View {
        Text(text).font(.callout).foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, minHeight: 80, alignment: .center)
    }
}
