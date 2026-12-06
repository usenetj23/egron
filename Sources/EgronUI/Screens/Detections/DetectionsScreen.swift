import SwiftUI
import EgronCore

/// Every kind of finding Egron can raise, with what to do about each.
struct DetectionsScreen: View {
    @Environment(AppModel.self) private var model
    @State private var selection: SecurityAlertKind?
    @State private var showInspector = true

    private struct Row: Identifiable {
        let kind: SecurityAlertKind
        let found: Int
        var id: SecurityAlertKind { kind }
    }

    private var rows: [Row] {
        let counts = Dictionary(grouping: model.securityAlerts, by: \.kind).mapValues(\.count)
        let needle = model.searchText.trimmingCharacters(in: .whitespaces)
        return SecurityAlertKind.allCases
            .filter { needle.isEmpty || $0.title.localizedCaseInsensitiveContains(needle) }
            .map { Row(kind: $0, found: counts[$0] ?? 0) }
            .sorted { ($1.found, $0.kind.title) < ($0.found, $1.kind.title) }
    }

    var body: some View {
        let rows = rows
        Table(rows, selection: $selection) {
            TableColumn("Detection") { Text($0.kind.title) }.width(min: 140, ideal: 200)
            TableColumn("On") { row in
                Toggle("On", isOn: Binding(get: { model.isDetectionEnabled(row.kind) },
                                           set: { model.setDetectionEnabled(row.kind, $0) }))
                    .labelsHidden()
            }
            .width(40)
            TableColumn("Priority") { row in
                Picker("Priority", selection: policy(row.kind, \.priority)) {
                    Text("Automatic").tag(AlertSeverity?.none)
                    ForEach(AlertSeverity.allCases, id: \.self) { Text($0.title).tag(Optional($0)) }
                }
                .labelsHidden()
            }
            .width(110)
            TableColumn("Block Host") { row in
                if row.kind.entityIsHost {
                    Picker("Block Host", selection: policy(row.kind, \.block)) {
                        Text("No").tag(DetectionPolicy.Block.none)
                        Text("24 Hours").tag(DetectionPolicy.Block.day)
                        Text("Forever").tag(DetectionPolicy.Block.forever)
                    }
                    .labelsHidden()
                }
            }
            .width(110)
            TableColumn("Notify") { row in
                Toggle("Notify", isOn: policy(row.kind, \.notify)).labelsHidden()
            }
            .width(50)
            TableColumn("Webhook") { row in
                Toggle("Webhook", isOn: policy(row.kind, \.webhook))
                    .labelsHidden()
                    .disabled(model.settings.webhookURL.isEmpty)
            }
            .width(65)
            TableColumn("Found") { Text($0.found == 0 ? "" : Formatting.count($0.found)).monospacedDigit() }.width(60)
        }
        .navigationTitle(Route.detections.title)
        .navigationSubtitle(model.securityAlerts.count == 1 ? "1 finding" : "\(model.securityAlerts.count) findings")
        .toolbar {
            ToolbarItem {
                Button("Inspector", systemImage: "sidebar.trailing") { showInspector.toggle() }
                    .help("Show or hide what the selected detection means and found")
            }
        }
        .inspector(isPresented: $showInspector) {
            inspector.inspectorColumnWidth(min: 280, ideal: 340, max: 480)
        }
    }

    private func policy<Value>(_ kind: SecurityAlertKind, _ key: WritableKeyPath<DetectionPolicy, Value>) -> Binding<Value> {
        Binding(get: { model.detectionPolicy(for: kind)[keyPath: key] },
                set: { value in
                    var changed = model.detectionPolicy(for: kind)
                    changed[keyPath: key] = value
                    model.setDetectionPolicy(changed, for: kind)
                })
    }

    @ViewBuilder private var inspector: some View {
        if let kind = selection {
            let found = model.securityAlerts.filter { $0.kind == kind }
            Form {
                Section(kind.title) {
                    Text(kind.builtInExplanation).fixedSize(horizontal: false, vertical: true)
                }
                Section("Findings") {
                    if found.isEmpty { Text("None right now.").foregroundStyle(.secondary) }
                    ForEach(found.prefix(50)) { finding in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(finding.message).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                            HStack {
                                Text(finding.occurredAt, format: .dateTime.month().day().hour().minute())
                                    .font(.caption).foregroundStyle(.secondary)
                                Spacer()
                                Button("Show") { model.showSecurityAlertInMonitor(finding) }
                                if IPAddress(finding.entity) != nil {
                                    Button("Capture…") { model.draftCapture(host: finding.entity) }
                                }
                            }
                            .buttonStyle(.link)
                        }
                    }
                }
            }
            .formStyle(.grouped)
        } else {
            ContentUnavailableView("No Detection Selected", systemImage: "sidebar.trailing")
        }
    }
}
