import SwiftUI
import EgronCore

/// The packet rules checked against captures: the ready ones, an imported file and what they matched here.
struct CaptureRulesView: View {
    @Environment(AppModel.self) private var model
    let analysis: CaptureAnalysis
    @State private var importing = false
    @State private var problem: String?

    private var center: CaptureCenter { model.captures }

    var body: some View {
        List {
            Section("Matches in this capture") {
                if analysis.rules == nil {
                    Text("No rules are switched on.").foregroundStyle(.secondary)
                } else if analysis.ruleMatches.isEmpty {
                    Text("No rule matched in the packets checked.").foregroundStyle(.secondary)
                }
                ForEach(analysis.ruleMatches) { Text($0.line).textSelection(.enabled) }
                if analysis.report.truncated, analysis.rules != nil {
                    Text("Only the first \(Formatting.count(PcapSignals.maxPacketCount)) packets were checked.")
                }
            }
            Section("Ready rules") {
                HStack {
                    Button("Switch All On") { center.setBuiltInRules(Set(PacketRuleCatalog.all.map(\.sid))) }
                        .help("Check captures against every ready rule")
                    Button("Switch All Off") { center.setBuiltInRules([]) }
                        .help("Stop using the ready rules")
                }
                ForEach(PacketRuleCatalog.groups, id: \.self) { group in
                    DisclosureGroup(group) {
                        ForEach(PacketRuleCatalog.all.filter { $0.group == group }) { entry in
                            Toggle(entry.name, isOn: Binding(
                                get: { center.builtInRules.contains(entry.sid) },
                                set: { on in
                                    var sids = center.builtInRules
                                    if on { sids.insert(entry.sid) } else { sids.remove(entry.sid) }
                                    center.setBuiltInRules(sids)
                                }))
                                .help(entry.line)
                        }
                    }
                }
            }
            Section("Your rules file") {
                if let set = analysis.rules {
                    LabeledContent("Rules in use", value: Formatting.count(set.rules.count))
                    let partial = set.rules.filter(\.ignoresFlow).count
                    if partial > 0 { LabeledContent("Checked without their flow option", value: Formatting.count(partial)) }
                    if !set.skipped.isEmpty {
                        DisclosureGroup("Not supported: \(Formatting.count(set.skipped.count))") {
                            ForEach(set.skipped.prefix(200), id: \.self) {
                                Text("Line \(String($0.line)): \($0.reason)").textSelection(.enabled)
                            }
                        }
                    }
                }
                if let problem { Text(problem).foregroundStyle(.red) }
                HStack {
                    Button("Import Suricata or Snort Rules…") { importing = true }
                        .help("Choose rule files; they replace the file imported before")
                    if center.hasRules {
                        Button("Remove Imported Rules") { center.removeRules() }
                            .help("Forget the imported rules file")
                    }
                }
            }
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.data], allowsMultipleSelection: true) { result in
            guard let urls = try? result.get() else { return }
            do {
                try center.importRules(urls)
                problem = nil
            } catch let error as CaptureCenter.Failure {
                problem = error.message
            } catch {
                problem = error.localizedDescription
            }
        }
    }
}
