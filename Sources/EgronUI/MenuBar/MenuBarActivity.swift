import AppKit
import Charts
import SwiftUI
import EgronCore

/// The rows of the activity list. They are chosen when the panel opens and keep their place until it closes: the
/// numbers change, apps with new traffic only fill free rows, and nothing jumps or disappears under the pointer.
enum HeldApps {
    static func updated(_ held: [AppTraffic], with latest: [AppTraffic], limit: Int) -> [AppTraffic] {
        let byID = Dictionary(latest.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let kept = held.map { byID[$0.id] ?? AppTraffic(app: $0.app, bytesIn: 0, bytesOut: 0) }
        let taken = Set(kept.map(\.id))
        return kept + latest.filter { !taken.contains($0.id) }.prefix(max(0, limit - kept.count))
    }
}

/// The last 5 minutes: upload above the axis and download below it, then the apps that moved the most data.
struct MenuBarActivityCard: View {
    @Environment(AppModel.self) private var model
    @State private var rows: [AppTraffic] = []

    var body: some View {
        let samples = model.trafficSeries(for: .m5)
        let latest = model.allApplicationTraffic(range: .m5, appID: nil)
        VStack(spacing: 0) {
            MenuBarChart(samples: samples)
                .frame(height: MenuBarMetrics.chart)
            HStack {
                Text("5 minutes ago")
                Spacer()
                Text("now")
            }
            .font(.caption2).foregroundStyle(.secondary)
            .frame(height: MenuBarMetrics.chartAxis)
            .padding(.bottom, MenuBarMetrics.spacing)
            appList
        }
        .padding(MenuBarMetrics.cardInset)
        .frame(height: MenuBarMetrics.activity)
        .background(.fill.quaternary, in: RoundedRectangle(cornerRadius: Theme.Radius.panel, style: .continuous))
        .onChange(of: latest, initial: true) { rows = HeldApps.updated(rows, with: latest, limit: MenuBarMetrics.rowCount) }
        // The panel's window becomes key each time it is opened.
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didBecomeKeyNotification)) { _ in
            rows = HeldApps.updated([], with: latest, limit: MenuBarMetrics.rowCount)
        }
    }

    private var appList: some View {
        let peak = max(1, rows.map(\.total).max() ?? 0)
        return VStack(spacing: 0) {
            ForEach(0..<MenuBarMetrics.rowCount, id: \.self) { index in
                Group {
                    if index < rows.count { MenuBarAppRow(traffic: rows[index], peak: peak) } else { Color.clear }
                }
                .frame(height: MenuBarMetrics.activeRow)
            }
        }
        .overlay {
            if rows.isEmpty { Text("No activity in the last 5 minutes").font(.caption).foregroundStyle(.secondary) }
        }
    }
}

private struct MenuBarAppRow: View {
    let traffic: AppTraffic
    let peak: UInt64

    private let barWidth: CGFloat = 76

    var body: some View {
        HStack(spacing: 10) {
            AppIconTile(app: traffic.app, size: 20)
            Text(traffic.app.name).font(.callout).lineLimit(1)
            Spacer(minLength: 6)
            VStack(alignment: .trailing, spacing: 2) {
                Text(Formatting.bytes(traffic.total)).font(.caption).tabularNumbers().lineLimit(1)
                HStack(spacing: 0) {
                    Theme.outgoing.frame(width: share(traffic.bytesOut))
                    Theme.incoming.frame(width: share(traffic.bytesIn))
                }
                .frame(width: barWidth, height: 4, alignment: .leading)
                .background(.fill.tertiary)
                .clipShape(Capsule())
                .accessibilityHidden(true)
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(traffic.app.name), \(Formatting.bytes(traffic.bytesOut)) up, \(Formatting.bytes(traffic.bytesIn)) down")
    }

    private func share(_ bytes: UInt64) -> CGFloat { barWidth * CGFloat(bytes) / CGFloat(peak) }
}

private struct MenuBarChart: View {
    let samples: [TrafficSample]

    var body: some View {
        let peakOut = samples.map(\.bytesOut).max() ?? 0
        let peakIn = samples.map(\.bytesIn).max() ?? 0
        // One scale for both directions, so their heights compare.
        let peak = Double(max(1, peakOut, peakIn))
        Chart(samples) { sample in
            BarMark(x: .value("Time", sample.bucketStart), y: .value("Upload", Double(sample.bytesOut)), width: .fixed(5))
                .foregroundStyle(Theme.outgoing)
            BarMark(x: .value("Time", sample.bucketStart), y: .value("Download", -Double(sample.bytesIn)), width: .fixed(5))
                .foregroundStyle(Theme.incoming)
        }
        .chartYScale(domain: -peak...peak)
        .chartXAxis(.hidden)
        .chartYAxis(.hidden)
        .overlay(alignment: .topLeading) { peakLabel(peakOut, color: Theme.outgoing) }
        .overlay(alignment: .bottomLeading) { peakLabel(peakIn, color: Theme.incoming) }
        .accessibilityLabel("Traffic in the last 5 minutes, peak \(Formatting.bytes(peakOut)) up and \(Formatting.bytes(peakIn)) down in 10 seconds")
    }

    private func peakLabel(_ bytes: UInt64, color: Color) -> some View {
        Text(Formatting.bytes(bytes))
            .font(.caption2.weight(.semibold)).tabularNumbers()
            .padding(.horizontal, 5).padding(.vertical, 1)
            .background(color.opacity(0.25), in: RoundedRectangle(cornerRadius: 4, style: .continuous))
    }
}
