import AppKit
import EgronCore

/// Per-connection PCAP tools, honestly split in two modes:
///  * "Export flow metadata": a spec-valid pcap of headers and timings built from what Egron actually sees. Egron is a
///    NEFilter content filter: it never receives payload bytes.
///  * "Capture live packets": a `CaptureCenter` capture filtered to this connection.
/// Both end up in the Packet Captures window.
enum PCAPExport {
    // MARK: - Metadata export

    @MainActor
    static func run(for connection: Connection, in model: AppModel) {
        guard let url = destination("\(connection.endpoint.displayHost)-\(connection.endpoint.port)-meta.pcap") else { return }
        do {
            try PcapWriter.write(connections: [connection], to: url)
        } catch {
            fail("Could not write the PCAP file", error.localizedDescription)
            return
        }
        let id = model.captures.addFile(url, source: .metadata)
        followUp(url, id: id, host: model.hostName(for: connection.endpoint), model: model,
                 note: "The file holds this flow's headers and timings. Egron never sees payload bytes "
                     + "(content filter limitation). “Capture live packets” gets the data itself.")
    }

    // MARK: - Live payload capture

    @MainActor
    static func captureLive(for connection: Connection, in model: AppModel) {
        guard model.captures.activeID == nil else {
            fail("A capture is already running", "Stop it in the Packet Captures window first.")
            return
        }
        // The filter is built from validated values only: no free text reaches the command.
        let ip = connection.endpoint.ip
        guard !ip.isEmpty, IPAddress(ip) != nil else {
            fail("Cannot capture this connection", "The endpoint has no usable IP address.")
            return
        }
        guard let url = destination("\(connection.endpoint.displayHost)-\(connection.endpoint.port)-live.pcap") else { return }

        let ask = NSAlert()
        ask.messageText = "Capture live packets for \(LiveCapture.durationSeconds) s"
        ask.informativeText = "macOS asks for an admin password once: Egron runs the system tcpdump filtered to "
            + "\(ip) port \(connection.endpoint.port). When it finishes, you choose what to do with the file."
        ask.addButton(withTitle: "Start")
        ask.addButton(withTitle: "Cancel")
        guard ask.runModal() == .alertFirstButtonReturn else { return }

        let spec = CaptureSpec(seconds: LiveCapture.durationSeconds, maxPackets: 0,
                               hosts: .init(values: ip), ports: .init(values: "\(connection.endpoint.port)"))
        let host = model.hostName(for: connection.endpoint)
        do {
            try model.captures.start(spec, to: url) { record in
                guard record.state == .finished else {
                    fail("Capture did not finish", record.failure ?? "tcpdump produced no file.")
                    return
                }
                followUp(url, id: record.id, host: host, model: model,
                         note: "A full payload capture. Open it in your pcap analyzer or inspect it in Egron.")
            }
        } catch let error as CaptureSpec.Invalid {
            fail("Cannot capture this connection", error.message)
        } catch LiveCapture.CommandError.invalidUserName {
            fail("Cannot capture this connection",
                 "Your account name contains characters tcpdump cannot be given safely, so the capture was not started.")
        } catch {
            fail("Could not start the capture", error.localizedDescription)
        }
    }

    // MARK: - Dialogs

    @MainActor
    private static func destination(_ name: String) -> URL? {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = name
        panel.canCreateDirectories = true
        return panel.runModal() == .OK ? panel.url : nil
    }

    @MainActor
    private static func followUp(_ url: URL, id: UUID, host: String, model: AppModel, note: String) {
        // A minute may have passed; the user may be in another app.
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = "PCAP ready for \(host)"
        alert.informativeText = note
        alert.addButton(withTitle: "Open in pcap analyzer")   // system default (Tracexy/Wireshark/WareHound)
        alert.addButton(withTitle: "Reveal in Finder")
        alert.addButton(withTitle: "Analyze in Egron")
        alert.addButton(withTitle: "Done")
        switch alert.runModal() {
        case .alertFirstButtonReturn:
            NSWorkspace.shared.open(url)
        case .alertSecondButtonReturn:
            NSWorkspace.shared.activateFileViewerSelecting([url])
        case .alertThirdButtonReturn:
            model.showCaptures(selecting: id)
        default: break
        }
    }

    private static func fail(_ title: String, _ text: String) {
        Task { @MainActor in
            let a = NSAlert()
            a.messageText = title
            a.informativeText = text
            a.runModal()
        }
    }
}
