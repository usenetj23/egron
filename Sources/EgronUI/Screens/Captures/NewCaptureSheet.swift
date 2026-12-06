import SwiftUI
import EgronCore

/// The form for a new capture. Start stays off while the fields do not make a filter tcpdump can be given.
struct NewCaptureSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State var spec: CaptureSpec
    var onStart: (CaptureSpec) -> Void
    @State private var interfaces = CaptureSpec.systemInterfaces()

    private var problem: CaptureSpec.Invalid? {
        do { try spec.validate(); return nil } catch { return error }
    }

    var body: some View {
        Form {
            Section("Capture") {
                Picker("Interface", selection: $spec.interface) {
                    Text("All Interfaces").tag(CaptureSpec.anyInterface)
                    ForEach(interfaces, id: \.self) { Text($0).tag($0) }
                }
                TextField("Maximum duration (seconds)", value: $spec.seconds, format: .number.grouping(.never))
                TextField("Maximum packets (0 for no limit)", value: $spec.maxPackets, format: .number.grouping(.never))
                TextField("Bytes per packet (0 for whole)", value: $spec.snaplen, format: .number.grouping(.never))
            }
            Section("Filter") {
                field("Transport protocols", $spec.transports, "tcp, udp, icmp")
                field("Network protocols", $spec.networks, "ip, ip6, arp")
                field("Hosts and networks", $spec.hosts, "192.168.1.1, 2001:db8::/32")
                field("Ports", $spec.ports, "443, 8000-8010")
                field("MAC addresses", $spec.macs, "e8:2a:ea:44:55:66")
            }
            if let problem {
                Section { Label(problem.message, systemImage: "exclamationmark.triangle").foregroundStyle(.red) }
            }
        }
        .formStyle(.grouped)
        .frame(width: 540, height: 520)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            ToolbarItem(placement: .confirmationAction) {
                Button("Start") {
                    dismiss()
                    onStart(spec)
                }
                .disabled(problem != nil)
            }
        }
    }

    private func field(_ title: String, _ value: Binding<CaptureSpec.Field>, _ example: String) -> some View {
        LabeledContent(title) {
            HStack {
                Picker(title, selection: value.negated) {
                    Text("Is").tag(false)
                    Text("Is Not").tag(true)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .fixedSize()
                TextField(title, text: value.values, prompt: Text(example))
                    .labelsHidden()
                    .autocorrectionDisabled()
                    .frame(width: 210)
            }
        }
    }
}
