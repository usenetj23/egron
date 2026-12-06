import SwiftUI
import AppKit
import UniformTypeIdentifiers
import EgronCore

/// The Packet Captures window: every capture and exported flow file on top, what is in the chosen one below.
public struct CapturesView: View {
    @Environment(AppModel.self) private var model
    @State private var newCapture: CaptureSpec?
    @State private var pendingDelete: Set<UUID> = []
    @State private var addingFile = false
    @State private var startError: String?

    public init() {}

    private var center: CaptureCenter { model.captures }
    private var chosen: [CaptureRecord] { center.records.filter { center.selection.contains($0.id) } }
    private var single: CaptureRecord? { chosen.count == 1 ? chosen[0] : nil }

    public var body: some View {
        @Bindable var center = model.captures
        VSplitView {
            table(selection: $center.selection)
                .frame(minHeight: 160, idealHeight: 260)
            CaptureDetailView(record: single)
                .frame(maxWidth: .infinity, minHeight: 220, maxHeight: .infinity)
        }
        .navigationTitle("Packet Captures")
        .navigationSubtitle(subtitle)
        .toolbar { toolbar }
        .sheet(item: $newCapture) { spec in
            NewCaptureSheet(spec: spec) { start($0) }
        }
        .fileImporter(isPresented: $addingFile, allowedContentTypes: [.data], allowsMultipleSelection: true) { result in
            guard let urls = try? result.get() else { return }
            let ids = urls.map { center.addFile($0, source: .imported) }
            center.selection = Set(ids)
        }
        .confirmationDialog(pendingDelete.count == 1 ? "Move this capture to the Trash?" : "Move \(pendingDelete.count) captures to the Trash?",
                            isPresented: Binding(get: { !pendingDelete.isEmpty }, set: { if !$0 { pendingDelete = [] } }),
                            titleVisibility: .visible) {
            Button("Move to Trash", role: .destructive) {
                center.remove(pendingDelete)
                pendingDelete = []
            }
            Button("Cancel", role: .cancel) {}
        }
        .alert("Could not start the capture", isPresented: Binding(get: { startError != nil }, set: { if !$0 { startError = nil } })) {
            Button("OK") {}
        } message: { Text(startError ?? "") }
        .onChange(of: center.draft, initial: true) { _, draft in
            guard let draft else { return }
            newCapture = draft
            center.draft = nil
        }
        .onAppear {
            if center.selection.isEmpty, let first = center.records.first { center.selection = [first.id] }
        }
    }

    private var subtitle: String {
        let count = center.records.count
        let bytes = center.records.reduce(UInt64(0)) { $0 + (Self.size($1) ?? 0) }
        return "\(count) \(count == 1 ? "file" : "files"), \(Formatting.bytes(bytes))"
    }

    static func size(_ record: CaptureRecord) -> UInt64? {
        let attributes = try? FileManager.default.attributesOfItem(atPath: record.path)
        return (attributes?[.size] as? NSNumber)?.uint64Value
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItemGroup {
            Button("New Capture…", systemImage: "plus") { newCapture = CaptureSpec() }
                .disabled(center.activeID != nil)
                .keyboardShortcut("n", modifiers: .command)
            Button("Stop", systemImage: "stop.fill") { center.stop() }
                .disabled(center.activeID == nil)
            Button("Repeat…", systemImage: "arrow.clockwise") { newCapture = single?.spec }
                .disabled(single?.spec == nil || center.activeID != nil)
        }
        ToolbarItemGroup {
            Button("Open in Analyzer", systemImage: "arrow.up.forward.app") {
                for record in chosen { NSWorkspace.shared.open(record.url) }
            }
            .disabled(chosen.isEmpty)
            Button("Reveal in Finder", systemImage: "folder") { reveal(chosen) }
            Button("Copy Filter", systemImage: "doc.on.doc") { copy(single?.filter ?? "") }
                .disabled(single?.filter.isEmpty != false)
            Button("Add File…", systemImage: "doc.badge.plus") { addingFile = true }
            Button("Delete…", systemImage: "trash") { pendingDelete = center.selection }
                .disabled(chosen.allSatisfy { $0.id == center.activeID })
        }
    }

    private func table(selection: Binding<Set<UUID>>) -> some View {
        Table(center.records, selection: selection) {
            TableColumn("Name") { record in
                Label(record.name, systemImage: symbol(record)).lineLimit(1).help(record.path)
            }
            .width(min: 200, ideal: 300)
            TableColumn("Interface") { Text(Self.interfaceTitle($0.interface)) }.width(70)
            TableColumn("Filter") { record in
                Text(record.filter.isEmpty ? (record.source == .live ? "Everything" : "") : record.filter)
                    .lineLimit(1).help(record.filter)
            }
            .width(min: 120, ideal: 220)
            TableColumn("Started") { Text($0.startedAt, format: .dateTime.year().month().day().hour().minute()) }.width(130)
            TableColumn("Duration") { record in
                if record.id == center.activeID {
                    TimelineView(.periodic(from: record.startedAt, by: 1)) { context in
                        let elapsed = Int(context.date.timeIntervalSince(record.startedAt))
                        ProgressView(value: Double(min(elapsed, record.spec?.seconds ?? 1)), total: Double(record.spec?.seconds ?? 1))
                    }
                } else if let ended = record.endedAt {
                    Text("\(Int(ended.timeIntervalSince(record.startedAt).rounded())) s").monospacedDigit()
                }
            }
            .width(80)
            TableColumn("Packets") { Text($0.packets.map(Formatting.count) ?? "").monospacedDigit() }.width(70)
            TableColumn("Size") { record in
                if record.state == .failed {
                    Text("Failed").foregroundStyle(.red)
                } else {
                    Text(Self.size(record).map { Formatting.bytes($0) } ?? "File missing").monospacedDigit()
                }
            }
            .width(80)
        }
        .contextMenu(forSelectionType: UUID.self) { ids in
            let records = center.records.filter { ids.contains($0.id) }
            if !records.isEmpty {
                Button("Open in Analyzer") { for r in records { NSWorkspace.shared.open(r.url) } }
                Button("Reveal in Finder") { reveal(records) }
                if records.count == 1, !records[0].filter.isEmpty { Button("Copy Filter") { copy(records[0].filter) } }
                Divider()
                Button("Delete…", role: .destructive) { pendingDelete = ids }
            }
        } primaryAction: { ids in
            for r in center.records where ids.contains(r.id) { NSWorkspace.shared.open(r.url) }
        }
        .overlay {
            if center.records.isEmpty { ContentUnavailableView("No Captures", systemImage: "waveform.badge.magnifyingglass") }
        }
        .onDeleteCommand { pendingDelete = center.selection }
    }

    private func symbol(_ record: CaptureRecord) -> String {
        if record.state == .running { return "record.circle" }
        if record.state == .failed { return "exclamationmark.triangle" }
        return switch record.source {
        case .live: "waveform"
        case .metadata: "doc.text"
        case .imported: "doc"
        }
    }

    static func interfaceTitle(_ name: String) -> String { name == CaptureSpec.anyInterface ? "All" : name }

    private func start(_ spec: CaptureSpec) {
        do {
            try center.start(spec)
        } catch let error as CaptureSpec.Invalid {
            startError = error.message
        } catch let error as CaptureCenter.Failure {
            startError = error.message
        } catch {
            startError = error.localizedDescription
        }
    }

    private func reveal(_ records: [CaptureRecord]) {
        let urls = records.map(\.url)
        NSWorkspace.shared.activateFileViewerSelecting(urls.isEmpty ? [center.directory] : urls)
    }

    private func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}

extension CaptureSpec: Identifiable {
    public var id: Int { hashValue }
}
