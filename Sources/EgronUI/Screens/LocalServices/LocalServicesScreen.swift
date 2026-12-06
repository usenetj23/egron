import SwiftUI
import AppKit
import EgronCore

/// What listens on this Mac and who connects to it, the MCP servers AI tools are set up with, and which apps talk to
/// AI providers.
struct LocalServicesScreen: View {
    @Environment(AppModel.self) private var model

    enum Pane: String, CaseIterable { case listening = "Listening", sockets = "Sockets", mcp = "MCP Servers", ai = "AI Connections" }
    enum Transport: String, CaseIterable { case all = "All", tcp = "TCP", udp = "UDP" }

    private static let refresh = Duration.seconds(3)

    @State private var pane: Pane
    @State private var serviceID: LocalService.ID?
    @State private var serverID: MCPServer.ID?
    @State private var showInspector = true
    @State private var note: String?
    @State private var transport = Transport.all
    @State private var hideListening = false
    @State private var hideLoopback = false
    @State private var socketID: LocalSocket.ID?
    @State private var order = [KeyPathComparator(\LocalSocket.process)]

    init(pane: Pane = .listening) {
        _pane = State(initialValue: pane)
    }

    private var needle: String { model.searchText.trimmingCharacters(in: .whitespaces) }

    private func found(_ texts: [String]) -> Bool {
        needle.isEmpty || texts.contains { $0.localizedCaseInsensitiveContains(needle) }
    }

    private var services: [LocalService] {
        model.localServices.filter { found([$0.name, $0.process, String($0.port), $0.command, $0.kind.rawValue]) }
    }

    private var servers: [MCPServer] {
        model.mcpServers.filter { found([$0.name, $0.client, $0.launch]) }
    }

    var body: some View {
        Group {
            switch pane {
            case .listening: listening
            case .sockets: sockets
            case .mcp: mcp
            case .ai: ai
            }
        }
        .navigationTitle(Route.localServices.title)
        .navigationSubtitle(subtitle)
        .toolbar {
            ToolbarItem {
                Picker("View", selection: $pane) {
                    ForEach(Pane.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .help("Listening programs, every socket, MCP servers or connections to AI providers")
            }
            ToolbarItem {
                Button("Refresh", systemImage: "arrow.clockwise") {
                    Task {
                        await model.reloadMCPServers()
                        await model.refreshLocalServices()
                    }
                }
                .help("Read the ports and settings files again")
            }
            ToolbarItem {
                Button("Inspector", systemImage: "sidebar.trailing") { showInspector.toggle() }
                    .help("Show or hide details of the selection")
            }
        }
        .inspector(isPresented: $showInspector) {
            inspector.inspectorColumnWidth(min: 280, ideal: 340, max: 520)
        }
        // Ports are read only while this screen is open.
        .task {
            await model.reloadMCPServers()
            while !Task.isCancelled {
                await model.refreshLocalServices()
                try? await Task.sleep(for: Self.refresh)
            }
        }
    }

    private var subtitle: String {
        switch pane {
        case .listening: "\(model.localServices.count) listening ports of your programs"
        case .sockets: "\(model.localSockets.count) sockets of your programs"
        case .mcp: "\(model.mcpServers.count) configured, \(model.runningMCP.count) seen running"
        case .ai: "Last 24 hours"
        }
    }

    private var listening: some View {
        Table(services, selection: $serviceID) {
            TableColumn("Service") { Text($0.name).help($0.command) }.width(min: 120, ideal: 180)
            TableColumn("Kind") { Text($0.kind == .other ? "" : $0.kind.rawValue) }.width(min: 80, ideal: 110)
            TableColumn("Port") { Text(String($0.port)).monospacedDigit() }.width(55)
            TableColumn("Reachable") { service in
                Text(service.reachableFromNetwork ? "From the network" : "This Mac only")
                    .foregroundStyle(service.reachableFromNetwork ? Theme.attention : Color.secondary)
            }
            .width(min: 90, ideal: 120)
            TableColumn("Connected now") { service in
                let names = Set(service.clients.map(\.label)).sorted().joined(separator: ", ")
                Text(names).lineLimit(1).help(names)
            }
            .width(min: 120, ideal: 220)
            TableColumn("PID") { Text(String($0.pid)).monospacedDigit() }.width(55)
        }
        .overlay {
            if services.isEmpty { ContentUnavailableView("Nothing Listening", systemImage: "server.rack") }
        }
    }

    private var shownSockets: [LocalSocket] {
        model.localSockets.filter { socket in
            (transport == .all || socket.transport == transport.rawValue)
                && !(hideListening && (socket.isListening || socket.remoteAddress == nil))
                && !(hideLoopback && socket.isLoopback)
                && found([socket.process, String(socket.pid), socket.localAddress, String(socket.localPort),
                          socket.remoteAddress ?? "", socket.remotePort.map(String.init) ?? ""])
        }
        .sorted(using: order)
    }

    private var sockets: some View {
        let rows = shownSockets
        let names = model.knownHostNames()
        return VStack(spacing: 0) {
            HStack {
                Picker("Protocol", selection: $transport) {
                    ForEach(Transport.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .fixedSize()
                .help("Show TCP, UDP or both")
                Toggle("Hide listening", isOn: $hideListening).help("Leave out sockets that only wait")
                Toggle("Hide loopback", isOn: $hideLoopback).help("Leave out connections that stay on this Mac")
                Spacer()
                Text("\(Formatting.count(rows.count)) sockets").foregroundStyle(.secondary)
            }
            .padding(8)
            Table(rows, selection: $socketID, sortOrder: $order) {
                TableColumn("Name", value: \.process) { Text($0.process).help($0.process) }.width(min: 100, ideal: 160)
                TableColumn("PID", value: \.pid) { Text(String($0.pid)).monospacedDigit() }.width(55)
                TableColumn("Protocol", value: \.transport) { Text($0.isIPv6 ? "\($0.transport)6" : $0.transport) }.width(55)
                TableColumn("Local address", value: \.localAddress) { Text($0.localAddress).help($0.localAddress) }.width(min: 90, ideal: 130)
                TableColumn("Local port", value: \.localPort) { Text($0.localPort == 0 ? "" : String($0.localPort)).monospacedDigit() }.width(65)
                TableColumn("Remote address") { Text($0.remoteAddress ?? "").help($0.remoteAddress ?? "") }.width(min: 90, ideal: 130)
                TableColumn("Remote port") { Text($0.remotePort.map(String.init) ?? "").monospacedDigit() }.width(70)
                TableColumn("Remote host") { socket in
                    let name = socket.remoteAddress.flatMap { names[$0] } ?? ""
                    Text(name).help(name)
                }
                .width(min: 90, ideal: 170)
                TableColumn("Remote service") { Text($0.remotePort.flatMap(PortServices.name(for:)) ?? "") }.width(min: 60, ideal: 90)
                TableColumn("State", value: \.state) { Text($0.stateTitle) }.width(min: 60, ideal: 90)
            }
            .contextMenu(forSelectionType: LocalSocket.ID.self) { ids in
                if let socket = rows.first(where: { ids.contains($0.id) }), let address = socket.remoteAddress {
                    CaptureDestinationMenu(host: names[address], address: address, port: socket.remotePort)
                }
            }
        }
    }

    private var mcp: some View {
        Table(servers, selection: $serverID) {
            TableColumn("Server") { Text($0.name) }.width(min: 100, ideal: 150)
            TableColumn("Used by") { Text($0.client) }.width(min: 80, ideal: 110)
            TableColumn("Type") { Text($0.isRemote ? ($0.isLocalURL ? "Local address" : "Remote") : "Program") }.width(90)
            TableColumn("State") { server in
                Text(server.disabled ? "Disabled" : model.runningMCP.contains(server.id) ? "Running" : "")
                    .foregroundStyle(server.disabled ? Color.secondary : Theme.allowed)
            }
            .width(60)
            TableColumn("Starts or connects to") { Text($0.launch).lineLimit(1).truncationMode(.middle).help($0.launch) }
                .width(min: 160, ideal: 320)
        }
        .overlay {
            if servers.isEmpty { ContentUnavailableView("No MCP Servers Found", systemImage: "puzzlepiece.extension") }
        }
    }

    private struct AIRow: Identifiable {
        let process: String, provider: String
        let sent: UInt64, received: UInt64
        let count: Int
        var id: String { "\(process)|\(provider)" }
    }

    private var ai: some View {
        let since = Date().addingTimeInterval(-86_400)
        let rows = AIWatch.perProcessMatrix(connections: model.connections.filter { $0.lastSeen >= since })
            .map { AIRow(process: $0.process, provider: $0.provider, sent: $0.bytesOut, received: $0.bytesIn, count: $0.contacts) }
            .filter { found([$0.process, $0.provider]) }
        return Table(rows) {
            TableColumn("App") { Text($0.process) }
            TableColumn("AI provider") { Text($0.provider) }
            TableColumn("Connections") { Text(Formatting.count($0.count)).monospacedDigit() }.width(90)
            TableColumn("Sent") { Text(Formatting.bytes($0.sent)).monospacedDigit() }.width(90)
            TableColumn("Received") { Text(Formatting.bytes($0.received)).monospacedDigit() }.width(90)
        }
        .overlay {
            if rows.isEmpty { ContentUnavailableView("No AI Connections Recorded", systemImage: "sparkles") }
        }
    }

    @ViewBuilder private var inspector: some View {
        if pane == .listening, let service = model.localServices.first(where: { $0.id == serviceID }) {
            serviceDetail(service)
        } else if pane == .mcp, let server = model.mcpServers.first(where: { $0.id == serverID }) {
            serverDetail(server)
        } else {
            ContentUnavailableView("Nothing Selected", systemImage: "sidebar.trailing")
        }
    }

    private func serviceDetail(_ service: LocalService) -> some View {
        Form {
            Section(service.name) {
                LabeledContent("Port", value: String(service.port))
                LabeledContent("Bound to", value: service.addresses.map { $0 == "*" ? "Every interface" : $0 }.joined(separator: ", "))
                LabeledContent("Program", value: "\(service.process), PID \(service.pid)")
                Text(service.command).font(.egMonoSmall).textSelection(.enabled)
            }
            Section("Connected now") {
                if service.clients.isEmpty { Text("Nobody.").foregroundStyle(.secondary) }
                ForEach(service.clients) { client in
                    HStack {
                        Text(client.process.map { "\($0), this Mac" } ?? "\(client.address) port \(String(client.port))")
                            .textSelection(.enabled)
                        Spacer()
                        if client.fromNetwork {
                            Button("Block") {
                                if model.blockIncoming(to: service, from: client.address) { note = "Rule added for \(client.address)" }
                            }
                            .help("Deny connections from \(client.address) to \(service.process)")
                        }
                    }
                }
            }
            if let seen = model.seenClients[service.id], !seen.isEmpty {
                Section("Seen since launch") {
                    ForEach(seen.sorted { ($1.value, $0.key) < ($0.value, $1.key) }.prefix(20), id: \.key) { item in
                        LabeledContent(item.key) { Text(item.value, format: .dateTime.hour().minute().second()) }
                    }
                }
            }
            Section("Models") {
                switch model.modelAnswers[service.id] {
                case .models(let names):
                    if names.isEmpty { Text("The server lists no models.").foregroundStyle(.secondary) }
                    ForEach(names, id: \.self) { Text($0).textSelection(.enabled) }
                case .needsKey: Text("The server asks for a key.").foregroundStyle(.secondary)
                case .notAModelServer: Text("It does not answer like a model server.").foregroundStyle(.secondary)
                case nil: EmptyView()
                }
                Button("Ask for Models") { Task { await model.askForModels(service) } }
                    .help("Send one request to http://127.0.0.1:\(String(service.port))/v1/models on this Mac")
            }
            Section("Actions") {
                Button("Block All Incoming to \(service.process)") {
                    if model.blockIncoming(to: service) { note = "Rule added for \(service.process)" }
                }
                .help("Deny every incoming connection to this program")
                if let path = AppIdentityResolver.executablePath(pid: service.pid) {
                    Button("Reveal Program in Finder") {
                        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
                    }
                    .help(path)
                }
                if let note { Text(note).foregroundStyle(.secondary) }
            }
        }
        .formStyle(.grouped)
    }

    private func serverDetail(_ server: MCPServer) -> some View {
        Form {
            Section(server.name) {
                LabeledContent("Used by", value: server.client)
                if let project = server.project { LabeledContent("Project") { Text(project).textSelection(.enabled) } }
                Text(server.launch).font(.egMonoSmall).textSelection(.enabled)
                if !server.environmentKeys.isEmpty {
                    LabeledContent("Environment", value: server.environmentKeys.joined(separator: ", "))
                }
            }
            Section("Actions") {
                Button("Reveal Settings File") {
                    NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: server.file)])
                }
                .help(server.file)
                if let host = server.host, !server.isLocalURL {
                    Button("Block \(host)") {
                        model.blockHost(host)
                        note = "Rule added for \(host)"
                    }
                    .help("Deny every app's connections to this remote server")
                }
                if let note { Text(note).foregroundStyle(.secondary) }
            }
        }
        .formStyle(.grouped)
    }
}
