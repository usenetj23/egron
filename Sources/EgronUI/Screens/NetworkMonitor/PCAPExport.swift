import AppKit
import EgronCore

/// Per-connection PCAP tools, honestly split in two modes:
///  * "Export flow metadata" — a spec-valid pcap of headers and timings built
///    from what Egron actually sees. Egron is a NEFilter content filter: it
///    never receives payload bytes.
///  * "Capture live packets" — asks for admin rights once and runs the
///    system's own tcpdump for a fixed window filtered to this connection.
///    The result is a real payload capture for Tracexy, Wireshark or the
///    built-in reader + local-model digest.
enum PCAPExport {
    /// One capture at a time: two would write over each other and nothing shows that one is already running.
    @MainActor private static var isCapturing = false

    // MARK: - Metadata export

    @MainActor
    static func run(for connection: Connection, in model: AppModel) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "\(connection.endpoint.displayHost)-\(connection.endpoint.port)-meta.pcap"
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }

        do {
            try PcapWriter.write(connections: [connection], to: url)
        } catch {
            fail("Could not write the PCAP file", error.localizedDescription)
            return
        }
        followUp(url, host: model.hostName(for: connection.endpoint), model: model, connection: connection,
                 note: "The file holds this flow's headers and timings. Egron never sees payload bytes \n"
                     + "(content-filter limitation); “Capture live packets” gets the data itself.")
    }

    // MARK: - Live payload capture

    @MainActor
    static func captureLive(for connection: Connection, in model: AppModel) {
        guard !isCapturing else {
            fail("A capture is already running", "It ends within \(LiveCapture.durationSeconds) s of its start.")
            return
        }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "\(connection.endpoint.displayHost)-\(connection.endpoint.port)-live.pcap"
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }

        // The shell filter is built from validated values only — no free text reaches the command.
        let ip = connection.endpoint.ip
        guard !ip.isEmpty, IPAddress(ip) != nil else {
            fail("Cannot capture this connection", "The endpoint has no usable IP address.")
            return
        }
        let ask = NSAlert()
        ask.messageText = "Capture live packets for \(LiveCapture.durationSeconds) s"
        ask.informativeText = "macOS asks for an admin password once: Egron runs the system tcpdump filtered to "
            + "\(ip) port \(connection.endpoint.port). When it finishes, you choose what to do with the file."
        ask.addButton(withTitle: "Start")
        ask.addButton(withTitle: "Cancel")
        guard ask.runModal() == .alertFirstButtonReturn else { return }

        let shell: String
        do {
            shell = try LiveCapture.shellCommand(path: url.path, ip: ip, port: connection.endpoint.port,
                                                 user: NSUserName())
        } catch .invalidUserName {
            fail("Cannot capture this connection",
                 "Your account name contains characters tcpdump cannot be given safely, so the capture was not started.")
            return
        } catch {
            fail("Cannot capture this connection", "The endpoint has no usable IP address.")
            return
        }
        do {
            try LiveCapture.prepareOutput(at: url)
        } catch {
            fail("Could not replace the existing file", error.localizedDescription)
            return
        }
        let script = LiveCapture.appleScript(running: shell)
        isCapturing = true

        DispatchQueue.global(qos: .userInitiated).async {
            let task = Process()
            task.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            task.arguments = ["-e", script]
            let pipe = Pipe()
            task.standardOutput = pipe
            task.standardError = pipe
            var message = ""
            var status: Int32 = 1
            do {
                try task.run()
                task.waitUntilExit()
                status = task.terminationStatus
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                message = String(data: data, encoding: .utf8)?
                    .replacingOccurrences(of: "\\n", with: "\n")
                    .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            } catch {
                message = error.localizedDescription
            }
            let existed = FileManager.default.fileExists(atPath: url.path)
            DispatchQueue.main.async {
                isCapturing = false
                guard LiveCapture.succeeded(status: status, fileExists: existed) else {
                    fail(existed ? "Capture did not finish" : "Capture produced no file",
                         message.isEmpty ? "tcpdump exited with status \(status)." : message)
                    return
                }
                followUp(url, host: model.hostName(for: connection.endpoint), model: model, connection: connection,
                         note: "A full payload capture. Open it in your pcap analyzer, inspect it here,\n"
                             + "or have the local model read its digest.")
            }
        }
    }

    // MARK: - Follow-up and built-in analysis

    @MainActor
    private static func followUp(_ url: URL, host: String, model: AppModel, connection: Connection, note: String) {
        // A minute has passed; the user may be in another app.
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = "PCAP ready for \(host)"
        alert.informativeText = note
        alert.addButton(withTitle: "Open in pcap analyzer")   // system default (Tracexy/Wireshark/WareHound)
        alert.addButton(withTitle: "Reveal in Finder")
        alert.addButton(withTitle: "Analyze in Egron")        // built-in reader, model digest on demand
        alert.addButton(withTitle: "Done")
        switch alert.runModal() {
        case .alertFirstButtonReturn:
            NSWorkspace.shared.open(url)
        case .alertSecondButtonReturn:
            NSWorkspace.shared.activateFileViewerSelecting([url])
        case .alertThirdButtonReturn:
            analyze(url, model: model)
        default: break
        }
    }

    @MainActor
    private static func analyze(_ url: URL, model: AppModel) {
        guard let data = try? Data(contentsOf: url) else {
            fail("Could not read the file", url.path)
            return
        }
        let summary = PcapReader.summarize(data)
        let text = PcapReader.digestText(summary)

        // Payload signals from the raw bytes: JA3/JA4 against the shipped C2 table,
        // high-entropy cleartext, protocol/port mismatches, ICMP tunnels, mining pools.
        let report = PcapSignals.scan(data)
        var signalText = report.signals.isEmpty ? "None found in this capture." : ""
        for signal in report.signals {
            var line = "\(signal.kind.title): \(signal.srcIP) → \(signal.dstIP):\(signal.dstPort): \(signal.detail)"
            if let sni = signal.sni { line += "  sni=\(sni)" }
            signalText.append(line + "\n")
        }
        if report.truncated { signalText.append("(scan capped at \(PcapSignals.maxPacketCount) packets)\n") }
        let c2Hits = report.signals.filter { $0.kind == .c2Fingerprint }.count

        let scroll = NSScrollView()
        let view = NSTextView()
        view.isEditable = false
        let combined = (text.isEmpty ? "No decodable packets." : text) + "\n\n── Payload signals ──\n" + signalText
        view.textStorage?.setAttributedString(
            NSAttributedString(string: combined,
                               attributes: [.font: NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)]))
        view.minSize = NSSize(width: 620, height: 420)
        view.maxSize = NSSize(width: 10_000, height: 10_000)
        view.autoresizingMask = [.width]
        scroll.documentView = view
        scroll.hasVerticalScroller = true
        scroll.frame = NSRect(x: 0, y: 0, width: 640, height: 440)

        let alert = NSAlert()
        alert.messageText = "Capture summary: \(summary.packetCount) packets" + (c2Hits > 0 ? ", C2 match" : "")
        alert.informativeText = "Decoded locally by Egron's pcap reader; payload strings shown when present.\nSignals: TLS fingerprints (JA3/JA4-lite) checked against the shipped C2 table, high-entropy cleartext, protocol-vs-port mismatches, ICMP tunnels, mining traffic."
        alert.accessoryView = scroll
        alert.addButton(withTitle: "Ask the model")
        alert.addButton(withTitle: "Close")
        if alert.runModal() == .alertFirstButtonReturn {
            model.askAIAboutPCAP(file: url.lastPathComponent, digest: combined)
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
