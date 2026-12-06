import SwiftUI
import Charts
import EgronCore

/// What is in one capture: its conversations, what to do about them, the packet rules and its facts.
struct CaptureDetailView: View {
    @Environment(AppModel.self) private var model
    let record: CaptureRecord?
    var initialPane = Pane.sessions

    enum Pane: String, CaseIterable {
        case sessions = "Sessions", advice = "Advice", rules = "Rules", info = "Info"
    }

    private enum Content {
        case loading
        case ready(CaptureAnalysis)
        case failed(String)
    }

    @State private var pane: Pane?
    @State private var content = Content.loading

    private var shownPane: Pane { pane ?? initialPane }

    /// How often a running capture is read again.
    private static let liveRefresh = Duration.seconds(2)

    var body: some View {
        if let record {
            VStack(spacing: 0) {
                Picker("View", selection: Binding(get: { shownPane }, set: { pane = $0 })) {
                    ForEach(Pane.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .fixedSize()
                .padding(8)
                .help("Sessions, advice, packet rules or facts about the file")
                body(of: record)
            }
            .task(id: "\(record.id) \(record.state.rawValue) \(model.captures.rulesRevision)") { await load(record) }
        } else {
            ContentUnavailableView("No Capture Selected", systemImage: "sidebar.leading")
        }
    }

    @ViewBuilder private func body(of record: CaptureRecord) -> some View {
        switch (shownPane, content) {
        case (.info, _): overview(record)
        case (_, .loading): placeholder { ProgressView() }
        case (_, .failed(let why)): placeholder { Text(why) }
        case (.sessions, .ready(let analysis)): CaptureSessionsView(analysis: analysis).id(record.id)
        case (.advice, .ready(let analysis)): CaptureAdviceView(record: record, analysis: analysis)
        case (.rules, .ready(let analysis)): CaptureRulesView(analysis: analysis)
        }
    }

    private func placeholder(@ViewBuilder _ content: () -> some View) -> some View {
        content().frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func overview(_ record: CaptureRecord) -> some View {
        HStack(alignment: .top, spacing: 0) {
            Form {
                LabeledContent("File") { Text(record.path).textSelection(.enabled).lineLimit(3) }
                LabeledContent("Kind", value: kind(record))
                if !record.interface.isEmpty { LabeledContent("Interface", value: CapturesView.interfaceTitle(record.interface)) }
                if !record.filter.isEmpty { LabeledContent("Filter") { Text(record.filter).textSelection(.enabled) } }
                if let spec = record.spec {
                    LabeledContent("Limits", value: "\(spec.seconds) s, \(spec.maxPackets == 0 ? "any number of" : Formatting.count(spec.maxPackets)) packets")
                }
                if case .ready(let analysis) = content {
                    LabeledContent("Packets", value: Formatting.count(analysis.summary.packetCount))
                    if let first = analysis.summary.firstSeen, let last = analysis.summary.lastSeen {
                        LabeledContent("Traffic span", value: "\(Int(last.timeIntervalSince(first).rounded())) s")
                    }
                    if analysis.summary.truncated { LabeledContent("Read", value: "Not to the end of the file") }
                    LabeledContent("Signals", value: Formatting.count(analysis.report.signals.count))
                }
                if let dropped = record.dropped { LabeledContent("Dropped by the system", value: Formatting.count(dropped)) }
                if let failure = record.failure { LabeledContent("Problem") { Text(failure).foregroundStyle(.red) } }
            }
            .formStyle(.grouped)
            .frame(maxWidth: 460)
            if case .ready(let analysis) = content, !analysis.summary.flows.isEmpty {
                chart(analysis).padding()
            } else {
                Spacer()
            }
        }
    }

    private func kind(_ record: CaptureRecord) -> String {
        switch record.source {
        case .live: "Live capture with packet contents"
        case .metadata: "Flow metadata, no packet contents"
        case .imported: "Added file"
        }
    }

    /// Bytes per destination, both directions of a conversation together.
    private func chart(_ analysis: CaptureAnalysis) -> some View {
        var totals: [String: Int] = [:]
        for flow in analysis.summary.flows {
            let pair = [flow.src, flow.dst].sorted()
            totals["\(pair[0]) ↔ \(pair[1])", default: 0] += flow.bytes
        }
        let top = totals.sorted { ($1.value, $0.key) < ($0.value, $1.key) }.prefix(8)
        return Chart(Array(top), id: \.key) { item in
            BarMark(x: .value("Bytes", item.value), y: .value("Between", item.key))
                .annotation(position: .trailing) {
                    Text(Formatting.bytes(UInt64(max(0, item.value)))).font(.caption).foregroundStyle(.secondary)
                }
        }
        .chartXAxis(.hidden)
        .chartYScale(domain: top.map(\.key))
        .frame(height: CGFloat(top.count) * 44 + 8)
        .frame(maxHeight: .infinity, alignment: .top)
    }

    /// Reads the file; while the capture runs it is read again every few seconds, so the sessions grow as it goes.
    private func load(_ record: CaptureRecord) async {
        content = .loading
        let center = model.captures
        repeat {
            let read = await Self.read(record.url, rules: center.hasRules ? center.rulesURL : nil, builtIn: center.builtInRules)
            guard !Task.isCancelled else { return }
            content = read
            guard record.state == .running else { return }
            try? await Task.sleep(for: Self.liveRefresh)
        } while !Task.isCancelled
    }

    @concurrent private static func read(_ url: URL, rules: URL?, builtIn: Set<Int>) async -> Content {
        do {
            return .ready(try CaptureAnalysis.load(url, rulesAt: rules, builtIn: builtIn))
        } catch {
            return .failed(error.message)
        }
    }
}
