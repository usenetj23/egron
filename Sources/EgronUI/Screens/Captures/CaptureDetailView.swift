import SwiftUI
import Charts
import EgronCore

/// What is in one capture: its facts, the conversations, the payload signals and the readable text.
struct CaptureDetailView: View {
    @Environment(AppModel.self) private var model
    let record: CaptureRecord?
    var initialPane = Pane.overview

    enum Pane: String, CaseIterable {
        case overview = "Overview", flows = "Conversations", signals = "Signals", text = "Text"
    }

    private enum Content {
        case loading
        case ready(CaptureAnalysis)
        case failed(String)
    }

    @State private var pane: Pane?
    @State private var content = Content.loading

    private var shownPane: Pane { pane ?? initialPane }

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
                body(of: record)
            }
            .task(id: "\(record.id) \(record.state.rawValue)") { await load(record) }
        } else {
            ContentUnavailableView("No Capture Selected", systemImage: "sidebar.bottom")
        }
    }

    @ViewBuilder private func body(of record: CaptureRecord) -> some View {
        switch (shownPane, content) {
        case (.overview, _): overview(record)
        case (_, .loading): placeholder { ProgressView() }
        case (_, .failed(let why)): placeholder { Text(why) }
        case (.flows, .ready(let analysis)): flows(analysis)
        case (.signals, .ready(let analysis)): signals(record, analysis)
        case (.text, .ready(let analysis)): strings(analysis)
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

    private struct Flow: Identifiable {
        let id: Int
        let stat: PcapReader.FlowStat
    }

    private func flows(_ analysis: CaptureAnalysis) -> some View {
        Table(analysis.summary.flows.enumerated().map { Flow(id: $0.offset, stat: $0.element) }) {
            TableColumn("From") { Text("\($0.stat.src):\(String($0.stat.srcPort))").textSelection(.enabled) }
            TableColumn("To") { Text("\($0.stat.dst):\(String($0.stat.dstPort))").textSelection(.enabled) }
            TableColumn("Protocol") { Text($0.stat.transport) }.width(70)
            TableColumn("Packets") { Text(Formatting.count($0.stat.packets)).monospacedDigit() }.width(70)
            TableColumn("Bytes") { Text(Formatting.bytes(UInt64(max(0, $0.stat.bytes)))).monospacedDigit() }.width(90)
        }
    }

    private func signals(_ record: CaptureRecord, _ analysis: CaptureAnalysis) -> some View {
        let id = "pcap:\(record.path)"
        return List {
            Section("Signals") {
                if analysis.signalLines.isEmpty { Text("None found in this capture.").foregroundStyle(.secondary) }
                ForEach(Array(analysis.signalLines.enumerated()), id: \.offset) { Text($0.element).textSelection(.enabled) }
            }
            Section("AI explanation") {
                if let text = model.aiExplanation(for: id) {
                    Text(text).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                }
                if model.aiBusy(for: id) {
                    ProgressView().controlSize(.small)
                } else if model.aiConfigured {
                    Button(model.aiExplanation(for: id) == nil ? "Explain" : "Explain Again") {
                        model.askAIAboutPCAP(file: record.path, digest: analysis.digest)
                    }
                } else {
                    LabeledContent("No model set up") { Button("Open Settings") { model.openSettingsWindow() } }
                }
            }
        }
    }

    private func strings(_ analysis: CaptureAnalysis) -> some View {
        ScrollView {
            Text(analysis.summary.asciiStrings.isEmpty ? "No readable text in the packets."
                 : analysis.summary.asciiStrings.joined(separator: "\n"))
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
        }
    }

    private func load(_ record: CaptureRecord) async {
        content = .loading
        guard record.state != .running else {
            content = .failed("Capturing. The contents appear when it ends.")
            return
        }
        content = await Self.read(record.url)
    }

    @concurrent private static func read(_ url: URL) async -> Content {
        do {
            return .ready(try CaptureAnalysis.load(url))
        } catch {
            return .failed(error.message)
        }
    }
}
