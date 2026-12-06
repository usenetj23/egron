import SwiftUI
import Charts
import EgronCore

/// The conversations in a capture: filters, traffic over time, the table and the packet inspector.
struct CaptureSessionsView: View {
    @Environment(AppModel.self) private var model
    let analysis: CaptureAnalysis

    enum Filter: String, CaseIterable {
        case all = "All", dns = "DNS", tcp = "TCP", udp = "UDP", tls = "TLS", http = "HTTP", quic = "QUIC", errors = "Errors"

        func admits(_ session: CaptureSession) -> Bool {
            switch self {
            case .all: true
            case .errors: session.failed
            case .tcp: session.transport == "TCP"
            case .udp: session.transport == "UDP"
            case .dns, .tls, .http, .quic: session.kind.rawValue == rawValue
            }
        }
    }

    @State private var filter = Filter.all
    @State private var search = ""
    @State private var selection: CaptureSession.ID?
    @State private var packetNumber: Int?
    @State private var order = [KeyPathComparator(\CaptureSession.started)]
    @State private var note: String?

    private var shown: [CaptureSession] {
        let needle = search.trimmingCharacters(in: .whitespaces)
        return analysis.conversations.sessions.filter { session in
            filter.admits(session) && (needle.isEmpty
                || [session.client, session.server, session.host ?? "", session.summary]
                    .contains { $0.localizedCaseInsensitiveContains(needle) })
        }
        .sorted(using: order)
    }

    var body: some View {
        let sessions = shown
        let apps = model.recordedApps()
        let selected = selection.flatMap { id in analysis.conversations.sessions.first { $0.id == id } }
        VStack(spacing: 0) {
            HStack {
                Picker("Protocol", selection: $filter) {
                    ForEach(Filter.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .fixedSize()
                .help("Show one kind of conversation")
                Spacer()
                TextField("Search", text: $search, prompt: Text("Address, name or text"))
                    .textFieldStyle(.roundedBorder)
                    .labelsHidden()
                    .frame(maxWidth: 220)
            }
            .padding(.horizontal, 8)
            .padding(.bottom, 6)
            traffic
            VSplitView {
                table(sessions, apps: apps)
                    .frame(minHeight: 120, maxHeight: .infinity)
                if let selected {
                    CapturePacketInspector(analysis: analysis, session: selected, packetNumber: $packetNumber,
                                           app: apps["\(selected.serverIP)|\(selected.serverPort)"]) { note = $0 }
                        .frame(minHeight: 160, idealHeight: 240, maxHeight: .infinity)
                }
            }
            HStack {
                Text("\(Formatting.count(sessions.count)) of \(Formatting.count(analysis.conversations.sessions.count)) conversations")
                if analysis.conversations.truncated { Text("(only the start of the file was read)") }
                Spacer()
                if let note { Text(note) }
            }
            .font(.caption)
            .foregroundStyle(.secondary)
            .padding(6)
        }
        .onChange(of: selection) { packetNumber = nil }
    }

    @ViewBuilder private var traffic: some View {
        if analysis.conversations.timeline.count > 1 {
            Chart(analysis.conversations.timeline) { bucket in
                AreaMark(x: .value("Time", bucket.start), y: .value("Bytes", bucket.bytes))
                    .interpolationMethod(.monotone)
                    .opacity(0.35)
                LineMark(x: .value("Time", bucket.start), y: .value("Bytes", bucket.bytes))
                    .interpolationMethod(.monotone)
            }
            .chartYAxis {
                AxisMarks(values: .automatic(desiredCount: 3)) { value in
                    AxisGridLine()
                    AxisValueLabel { Text(Formatting.bytes(UInt64(max(0, value.as(Int.self) ?? 0)))) }
                }
            }
            .frame(height: 70)
            .padding(.horizontal, 8)
            .accessibilityLabel("Traffic over time")
        }
    }

    private func table(_ sessions: [CaptureSession], apps: [String: AppIdentity]) -> some View {
        Table(sessions, selection: $selection, sortOrder: $order) {
            TableColumn("Time", value: \.started) { session in
                Text(session.first.map { $0.formatted(date: .omitted, time: .standard) } ?? "").monospacedDigit()
            }
            .width(70)
            TableColumn("Source", value: \.client) { Text($0.client).monospacedDigit().help($0.client) }.width(min: 90, ideal: 140)
            TableColumn("Destination", value: \.server) { Text($0.server).monospacedDigit().help($0.server) }.width(min: 90, ideal: 140)
            TableColumn("Host", value: \.name) { Text($0.host ?? "").help($0.host ?? "") }.width(min: 90, ideal: 170)
            TableColumn("App") { Text(apps["\($0.serverIP)|\($0.serverPort)"]?.name ?? "") }.width(min: 60, ideal: 100)
            TableColumn("Protocol", value: \.kind.rawValue) { Text($0.kind.rawValue) }.width(55)
            TableColumn("Packets", value: \.packetCount) { Text(Formatting.count($0.packetCount)).monospacedDigit() }.width(55)
            TableColumn("Bytes", value: \.bytes) { Text(Formatting.bytes(UInt64($0.bytes))).monospacedDigit() }.width(65)
            TableColumn("Summary", value: \.summary) { session in
                Text(session.summary)
                    .foregroundStyle(session.failed ? Color.red : Color.primary)
                    .help(session.summary)
            }
            .width(min: 120, ideal: 240)
        }
        .contextMenu(forSelectionType: CaptureSession.ID.self) { ids in
            if let id = ids.first, let session = analysis.conversations.sessions.first(where: { $0.id == id }) {
                CaptureDestinationMenu(host: session.kind == .dns ? nil : session.host, address: session.serverIP,
                                       port: session.serverPort == 0 ? nil : session.serverPort,
                                       app: apps["\(session.serverIP)|\(session.serverPort)"]) { note = $0 }
            }
        }
        .overlay {
            if sessions.isEmpty { ContentUnavailableView("No Conversations", systemImage: "arrow.left.arrow.right") }
        }
    }
}

/// The packets of one conversation, the chosen one opened layer by layer beside its bytes.
struct CapturePacketInspector: View {
    let analysis: CaptureAnalysis
    let session: CaptureSession
    @Binding var packetNumber: Int?
    let app: AppIdentity?
    let added: (String) -> Void

    private var packet: CaptureSession.Packet? {
        session.packets.first { $0.number == packetNumber } ?? session.packets.first
    }

    var body: some View {
        let bytes = packet.map(analysis.frame) ?? []
        VStack(spacing: 0) {
            HStack {
                Text(session.name).font(.headline).textSelection(.enabled)
                if let app { Text(app.name).foregroundStyle(.secondary) }
                Spacer()
                Menu("Add Rule") {
                    CaptureDestinationMenu(host: session.kind == .dns ? nil : session.host, address: session.serverIP,
                                           port: session.serverPort == 0 ? nil : session.serverPort, app: app, added: added)
                }
                .fixedSize()
                .help("Block or allow this destination, or capture only its traffic")
            }
            .padding(6)
            HSplitView {
                List(session.packets, selection: Binding(get: { packet?.number }, set: { packetNumber = $0 })) { item in
                    HStack {
                        Image(systemName: item.fromClient ? "arrow.up" : "arrow.down")
                            .help(item.fromClient ? "Sent" : "Received")
                        Text("\(String(item.number))").monospacedDigit()
                        Spacer()
                        Text("\(String(item.length)) B").foregroundStyle(.secondary).monospacedDigit()
                    }
                    .tag(item.number)
                }
                .frame(minWidth: 130, idealWidth: 150, maxWidth: 220)
                List(PacketDecoder.layers(of: bytes, linkType: packet?.linkType ?? 0)) { layer in
                    Section(layer.name) {
                        // Ids carry the layer: equal offsets in two sections would share one row.
                        ForEach(layer.fields.indices.map { "\(layer.name) \($0)" }, id: \.self) { id in
                            if let index = Int(id.split(separator: " ").last ?? ""), layer.fields.indices.contains(index) {
                                LabeledContent(layer.fields[index].label) { Text(layer.fields[index].value).textSelection(.enabled) }
                            }
                        }
                    }
                }
                .frame(minWidth: 220, maxWidth: .infinity)
                ScrollView([.vertical, .horizontal]) {
                    Text(PacketDecoder.hex(bytes).joined(separator: "\n"))
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .fixedSize()
                        .padding(8)
                }
                .frame(minWidth: 200, idealWidth: 460, maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            }
        }
    }
}
