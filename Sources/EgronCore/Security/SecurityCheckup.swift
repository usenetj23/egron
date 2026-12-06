//
//  SecurityCheckup.swift
//  EgronCore
//
//  macOS security posture checkup: a battery of read-only probes that report
//  the machine's hardening state as a scored, graded report.
//
//  Feature inspiration (ideas only — the Swift implementation here is
//  original work, not a port):
//    - mohammadmotallebi/Sorvik (MIT) — local security audit checklists
//    - Hamad-Alrashede/security-audit (MIT) — audit script structure
//
//  Every probe is a pure function of an injected `SecurityCommandRunner`, so
//  tests never spawn real processes. `SecurityCheckup.run(runner:)` is the
//  only aggregation point.
//

import Foundation

// MARK: - Command execution

/// Executes system commands on behalf of the checkup.
///
/// Production code uses `SystemSecurityCommandRunner`; tests inject a fake so
/// no real command is ever spawned. Implementations report failures through
/// the exit code rather than by throwing.
public protocol SecurityCommandRunner: Sendable {
    /// Runs `executable` with `args` and returns its stdout and exit code.
    func run(_ executable: String, _ args: [String]) -> (stdout: String, exitCode: Int32)
}

/// Spawns real processes synchronously with `Process`.
///
/// Blocking by design: call from a background context, never from the main
/// actor. Returns exit code `-1` if the process could not be spawned at all.
public struct SystemSecurityCommandRunner: SecurityCommandRunner {
    public init() {}

    public func run(_ executable: String, _ args: [String]) -> (stdout: String, exitCode: Int32) {
        do {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: executable)
            process.arguments = args
            process.standardError = FileHandle.nullDevice
            process.standardInput = FileHandle.nullDevice

            // Capture stdout into a temp file instead of a Pipe: large outputs
            // (e.g. system_profiler) would otherwise be able to fill the pipe
            // buffer and deadlock against a synchronous wait.
            let outURL = FileManager.default.temporaryDirectory
                .appendingPathComponent("egron-checkup-\(UUID().uuidString)")
            guard FileManager.default.createFile(atPath: outURL.path, contents: nil) else {
                return ("", -1)
            }
            let outHandle = try FileHandle(forWritingTo: outURL)
            process.standardOutput = outHandle
            try process.run()
            process.waitUntilExit()
            try? outHandle.close()
            let data = (try? Data(contentsOf: outURL)) ?? Data()
            try? FileManager.default.removeItem(at: outURL)
            return (String(data: data, encoding: .utf8) ?? "", process.terminationStatus)
        } catch {
            return ("", -1)
        }
    }
}

// MARK: - Model

/// Area of the machine a checkup item belongs to. Declaration order is the
/// secondary sort order in `SecurityCheckup.run`.
public enum SecurityCheckCategory: String, Codable, Sendable, CaseIterable, Hashable {
    case system
    case network
    case updates
    case exposure
    case persistence
}

/// Risk weight of a checkup finding.
///
/// Finding-based semantics: `.pass` and `.skipped` items are always `.info`;
/// `.warn`/`.fail` items carry the weight documented per probe (e.g. disabled
/// SIP is `.critical`, an open Wi-Fi network is `.high`, a loopback listener
/// is `.low`). `Comparable` orders info < low < medium < high < critical.
public enum Severity: String, Codable, Sendable, CaseIterable, Hashable {
    case info
    case low
    case medium
    case high
    case critical

    var rank: Int {
        switch self {
        case .info: return 0
        case .low: return 1
        case .medium: return 2
        case .high: return 3
        case .critical: return 4
        }
    }
}

extension Severity: Comparable {
    public static func < (lhs: Severity, rhs: Severity) -> Bool { lhs.rank < rhs.rank }
}

/// Outcome of a single check.
///
/// `.skipped` means the probe could not be evaluated (command unavailable,
/// unknown interface, ...); skipped items are excluded from scoring.
public enum Status: String, Codable, Sendable, CaseIterable, Hashable {
    case pass
    case warn
    case fail
    case skipped
}

/// One checkup finding.
public struct SecurityCheckItem: Codable, Sendable, Equatable, Hashable {
    public var id: String
    public var title: String
    public var category: SecurityCheckCategory
    public var severity: Severity
    public var status: Status
    public var detail: String
    public var fix: String?

    public init(id: String, title: String, category: SecurityCheckCategory,
                severity: Severity, status: Status, detail: String, fix: String? = nil) {
        self.id = id
        self.title = title
        self.category = category
        self.severity = severity
        self.status = status
        self.detail = detail
        self.fix = fix
    }
}

/// Aggregated checkup result. `score` is 0...100; `grade` is derived from it
/// via `SecurityCheckup.grade(for:)`.
public struct SecurityCheckupReport: Codable, Sendable, Equatable {
    public var items: [SecurityCheckItem]
    public var score: Int
    public var grade: String

    public init(items: [SecurityCheckItem], score: Int, grade: String) {
        self.items = items
        self.score = score
        self.grade = grade
    }
}

// MARK: - Checkup

/// macOS security posture checkup.
///
/// Probes and their documented heuristics:
/// - **SIP** — the `csrutil status` status line: "enabled" passes, "disabled"
///   fails (critical); a custom configuration warns (high) and fails only when
///   filesystem protections are disabled.
/// - **FileVault** — `fdesetup status`: "is On" passes, "is Off" fails.
/// - **Gatekeeper** — `spctl --status`: "enabled" passes, "disabled" fails.
/// - **Application firewall** — `socketfilterfw --getglobalstate`:
///   "State = 1" / "State = 2" (block all) passes, "State = 0" (or "disabled") fails.
/// - **Automatic updates** — `defaults read` of the SoftwareUpdate domain:
///   AutomaticDownload/AutomaticallyInstallMacOSUpdates/CriticalUpdateInstall
///   all set passes (AutomaticCheckEnabled only counts when explicitly 0);
///   missing keys are tolerated as a low-severity warn (per audit-script
///   convention), explicitly disabled settings warn at medium severity.
/// - **Listening ports** — `lsof -nP -iTCP -sTCP:LISTEN`: every listener is a
///   warn item; wildcard binds (0.0.0.0/::/*) are high severity, loopback
///   binds low, other addresses medium. lsof exit code 1 means "no matching
///   processes" and is treated as no listeners.
/// - **Login items** — `/bin/ls -1` of ~/Library/LaunchAgents and
///   /Library/LaunchAgents: each plist is a warn item; a missing or
///   unreadable directory is treated as empty; if neither directory can be
///   read at all the check warns instead of passing.
/// - **Wi-Fi security** — best effort: the interface is discovered from
///   `networksetup -listallhardwareports` (or passed explicitly), association
///   from `networksetup -getairportnetwork`, and the security mode from the
///   "Current Network Information" block of `system_profiler SPAirPortDataType`
///   (nearby networks are ignored). An open network ("Security: None")
///   fails; WPA/WPA2/WPA3 passes; if the mode cannot be determined the check
///   warns honestly rather than guessing. An unknown interface, no Wi-Fi
///   hardware, or no current association are skipped.
/// - **DNS privacy** — `scutil --dns`: scutil only exposes resolver
///   addresses, never whether transport is encrypted (DoH/DoT), so the
///   heuristic is deliberately conservative: if every nameserver is
///   loopback/private/link-local the check warns ("verify encryption
///   separately"); any public resolver passes, with the limitation stated in
///   the item detail.
public enum SecurityCheckup {

    // MARK: Public API

    /// Runs every probe and returns a report sorted by severity (worst first),
    /// then category (declaration order), then id.
    public static func run(runner: SecurityCommandRunner) -> SecurityCheckupReport {
        var items: [SecurityCheckItem] = []
        items.append(sipStatus(runner: runner))
        items.append(fileVaultStatus(runner: runner))
        items.append(gatekeeperStatus(runner: runner))
        items.append(applicationFirewallStatus(runner: runner))
        items.append(automaticUpdatesStatus(runner: runner))
        items.append(contentsOf: listeningPorts(runner: runner))
        items.append(contentsOf: loginItems(runner: runner))
        items.append(wifiSecurity(runner: runner))
        items.append(dnsPrivacy(runner: runner))
        let sorted = sortedItems(items)
        let score = score(items: sorted)
        return SecurityCheckupReport(items: sorted, score: score, grade: grade(for: score))
    }

    /// Score 0...100: pass = 100, warn = 60, fail = 0; skipped items are
    /// excluded. The mean is rounded to the nearest integer (half away from
    /// zero). A report with no scored items scores 0.
    public static func score(items: [SecurityCheckItem]) -> Int {
        let scored = items.filter { $0.status != .skipped }
        guard !scored.isEmpty else { return 0 }
        let total = scored.reduce(0) { sum, item in
            switch item.status {
            case .pass: return sum + 100
            case .warn: return sum + 60
            case .fail: return sum
            case .skipped: return sum
            }
        }
        return Int((Double(total) / Double(scored.count)).rounded())
    }

    /// 90+ Hardened, 75+ Good, 60+ Fair, below 60 Exposed. Values outside
    /// 0...100 are clamped by the same thresholds (e.g. 150 -> Hardened).
    public static func grade(for score: Int) -> String {
        switch score {
        case 90...: return "Hardened"
        case 75..<90: return "Good"
        case 60..<75: return "Fair"
        default: return "Exposed"
        }
    }

    // MARK: Probes

    /// System Integrity Protection via `csrutil status`.
    public static func sipStatus(runner: SecurityCommandRunner) -> SecurityCheckItem {
        let (out, code) = runner.run(SecurityCheckCommands.csrutil, ["status"])
        guard code == 0 else {
            return skipped("sip", "System Integrity Protection (SIP)", .system,
                           "csrutil status could not run (exit \(code)).")
        }
        // Only the status line decides: a custom configuration lists per-protection lines
        // ("Apple Internal: disabled") that say nothing about SIP as a whole.
        let lowered = out.lowercased()
        let statusLine = lowered.split(separator: "\n")
            .first { $0.contains("system integrity protection status") }.map(String.init) ?? lowered
        if statusLine.contains("custom configuration") {
            if lowered.contains("filesystem protections: disabled") {
                return makeItem(id: "sip", title: "System Integrity Protection (SIP)", category: .system,
                                severity: .critical, status: .fail,
                                detail: "System Integrity Protection runs a custom configuration with filesystem protections disabled.",
                                fix: "Re-enable SIP from Recovery OS: csrutil enable")
            }
            return makeItem(id: "sip", title: "System Integrity Protection (SIP)", category: .system,
                            severity: .high, status: .warn,
                            detail: "System Integrity Protection runs a custom configuration: some protections are turned off.",
                            fix: "Restore the full configuration from Recovery OS: csrutil enable")
        }
        if statusLine.contains("disabled") {
            return makeItem(id: "sip", title: "System Integrity Protection (SIP)", category: .system,
                            severity: .critical, status: .fail,
                            detail: "System Integrity Protection is disabled.",
                            fix: "Re-enable SIP from Recovery OS: csrutil enable")
        }
        if statusLine.contains("enabled") {
            return makeItem(id: "sip", title: "System Integrity Protection (SIP)", category: .system,
                            severity: .info, status: .pass,
                            detail: "System Integrity Protection is enabled.")
        }
        return makeItem(id: "sip", title: "System Integrity Protection (SIP)", category: .system,
                        severity: .medium, status: .warn,
                        detail: "Unrecognized csrutil output: \(preview(out))",
                        fix: "Verify SIP manually with csrutil status.")
    }

    /// FileVault disk encryption via `fdesetup status`.
    public static func fileVaultStatus(runner: SecurityCommandRunner) -> SecurityCheckItem {
        let (out, code) = runner.run(SecurityCheckCommands.fdesetup, ["status"])
        guard code == 0 else {
            return skipped("filevault", "FileVault disk encryption", .system,
                           "fdesetup status could not run (exit \(code)).")
        }
        let lowered = out.lowercased()
        if lowered.contains("off") {
            return makeItem(id: "filevault", title: "FileVault disk encryption", category: .system,
                            severity: .high, status: .fail,
                            detail: "FileVault is off: the disk is not encrypted at rest.",
                            fix: "Enable in System Settings → Privacy & Security → FileVault.")
        }
        if lowered.contains("on") {
            return makeItem(id: "filevault", title: "FileVault disk encryption", category: .system,
                            severity: .info, status: .pass,
                            detail: "FileVault is on.")
        }
        return makeItem(id: "filevault", title: "FileVault disk encryption", category: .system,
                        severity: .medium, status: .warn,
                        detail: "Unrecognized fdesetup output: \(preview(out))",
                        fix: "Verify FileVault manually in System Settings → Privacy & Security.")
    }

    /// Gatekeeper via `spctl --status`.
    public static func gatekeeperStatus(runner: SecurityCommandRunner) -> SecurityCheckItem {
        let (out, code) = runner.run(SecurityCheckCommands.spctl, ["--status"])
        guard code == 0 else {
            return skipped("gatekeeper", "Gatekeeper", .system,
                           "spctl --status could not run (exit \(code)).")
        }
        let lowered = out.lowercased()
        if lowered.contains("disabled") {
            return makeItem(id: "gatekeeper", title: "Gatekeeper", category: .system,
                            severity: .high, status: .fail,
                            detail: "Gatekeeper is disabled: unsigned software can run.",
                            fix: "Re-enable with: spctl --master-enable")
        }
        if lowered.contains("enabled") {
            return makeItem(id: "gatekeeper", title: "Gatekeeper", category: .system,
                            severity: .info, status: .pass,
                            detail: "Gatekeeper assessments are enabled.")
        }
        return makeItem(id: "gatekeeper", title: "Gatekeeper", category: .system,
                        severity: .medium, status: .warn,
                        detail: "Unrecognized spctl output: \(preview(out))",
                        fix: "Verify manually with spctl --status.")
    }

    /// Application firewall via `socketfilterfw --getglobalstate`.
    public static func applicationFirewallStatus(runner: SecurityCommandRunner) -> SecurityCheckItem {
        let (out, code) = runner.run(SecurityCheckCommands.socketfilterfw, ["--getglobalstate"])
        guard code == 0 else {
            return skipped("firewall", "Application firewall", .system,
                           "socketfilterfw could not run (exit \(code)).")
        }
        let lowered = out.lowercased()
        if lowered.contains("state = 0") || lowered.contains("disabled") {
            return makeItem(id: "firewall", title: "Application firewall", category: .system,
                            severity: .high, status: .fail,
                            detail: "The application firewall is off.",
                            fix: "Enable in System Settings → Network → Firewall.")
        }
        if lowered.contains("state = 2") || lowered.contains("blocking all") {
            return makeItem(id: "firewall", title: "Application firewall", category: .system,
                            severity: .info, status: .pass,
                            detail: "The application firewall blocks all non-essential incoming connections (State = 2).")
        }
        if lowered.contains("state = 1") || lowered.contains("enabled") {
            return makeItem(id: "firewall", title: "Application firewall", category: .system,
                            severity: .info, status: .pass,
                            detail: "The application firewall is enabled (State = 1).")
        }
        return makeItem(id: "firewall", title: "Application firewall", category: .system,
                        severity: .medium, status: .warn,
                        detail: "Unrecognized socketfilterfw output: \(preview(out))",
                        fix: "Verify manually with socketfilterfw --getglobalstate.")
    }

    /// Automatic updates via `defaults read` of the SoftwareUpdate domain.
    public static func automaticUpdatesStatus(runner: SecurityCommandRunner) -> SecurityCheckItem {
        let (out, code) = runner.run(SecurityCheckCommands.defaults,
                                     ["read", SecurityCheckCommands.softwareUpdateDomain])
        guard code == 0 else {
            return skipped("updates", "Automatic updates", .updates,
                           "defaults read could not run (exit \(code)).")
        }
        var values: [String: String] = [:]
        for raw in out.split(separator: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard let equals = line.firstIndex(of: "=") else { continue }
            let key = String(line[line.startIndex..<equals]).trimmingCharacters(in: .whitespaces)
            var value = String(line[line.index(after: equals)...]).trimmingCharacters(in: .whitespaces)
            if value.hasSuffix(";") { value.removeLast() }
            values[key] = value
        }
        // The keys macOS actually writes. `AutomaticCheckEnabled` is usually absent (it
        // defaults to on), so only an explicit 0 counts against it.
        let required = ["AutomaticDownload", "AutomaticallyInstallMacOSUpdates", "CriticalUpdateInstall"]
        let keys = ["AutomaticCheckEnabled"] + required
        let known = keys.filter { values[$0] != nil }
        guard !known.isEmpty else {
            return makeItem(id: "updates", title: "Automatic updates", category: .updates,
                            severity: .medium, status: .warn,
                            detail: "Could not recognize SoftwareUpdate preference keys in defaults output.",
                            fix: "Check System Settings → General → Software Update.")
        }
        let missing = required.filter { values[$0] == nil }
        let disabled = keys.filter { key in
            guard let value = values[key]?.lowercased() else { return false }
            return !(value == "1" || value == "true" || value == "yes")
        }
        if missing.isEmpty && disabled.isEmpty {
            return makeItem(id: "updates", title: "Automatic updates", category: .updates,
                            severity: .info, status: .pass,
                            detail: "Automatic updates are fully enabled (check, download, install).")
        }
        var detail = ""
        if !missing.isEmpty {
            detail += "Automatic update key(s) missing: \(missing.joined(separator: ", ")). "
        }
        if !disabled.isEmpty {
            detail += "Automatic update setting(s) disabled: \(disabled.joined(separator: ", "))."
        }
        let severity: Severity = disabled.isEmpty ? .low : .medium
        return makeItem(id: "updates", title: "Automatic updates", category: .updates,
                        severity: severity, status: .warn,
                        detail: detail.trimmingCharacters(in: .whitespaces),
                        fix: "Verify in System Settings → General → Software Update.")
    }

    /// Listening TCP ports via `lsof -nP -iTCP -sTCP:LISTEN`. One warn item
    /// per unique listener; severity depends on the bind address.
    public static func listeningPorts(runner: SecurityCommandRunner) -> [SecurityCheckItem] {
        let (out, code) = runner.run(SecurityCheckCommands.lsof, ["-nP", "-iTCP", "-sTCP:LISTEN"])
        guard code == 0 || code == 1 else {
            return [makeItem(id: "listeners", title: "Listening TCP ports", category: .exposure,
                             severity: .medium, status: .warn,
                             detail: "lsof could not run (exit \(code)).",
                             fix: "Re-run lsof -nP -iTCP -sTCP:LISTEN manually.")]
        }
        struct Listener: Hashable { let command: String; let pid: Int; let address: String; let port: String }
        var listeners: [Listener] = []
        var sawUnparsed = false
        for raw in out.split(separator: "\n", omittingEmptySubsequences: true) {
            let fields = raw.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
            guard fields.count >= 2 else { sawUnparsed = true; continue }
            if fields[0] == "COMMAND" && fields.count > 1 && fields[1] == "PID" { continue } // header
            guard let pidIndex = fields.dropFirst().firstIndex(where: { Int($0) != nil }) else {
                sawUnparsed = true
                continue
            }
            let command = fields[0..<pidIndex].joined(separator: " ")
            guard let pid = Int(fields[pidIndex]) else { sawUnparsed = true; continue }
            guard let endpoint = Self.endpoint(in: fields, after: pidIndex) else {
                sawUnparsed = true
                continue
            }
            let listener = Listener(command: command, pid: pid, address: endpoint.address, port: endpoint.port)
            if !listeners.contains(listener) { listeners.append(listener) }
        }
        guard !listeners.isEmpty else {
            if sawUnparsed {
                return [makeItem(id: "listeners", title: "Listening TCP ports", category: .exposure,
                                 severity: .medium, status: .warn,
                                 detail: "Could not parse lsof output.",
                                 fix: "Re-run lsof -nP -iTCP -sTCP:LISTEN manually.")]
            }
            return [makeItem(id: "listeners", title: "Listening TCP ports", category: .exposure,
                             severity: .info, status: .pass,
                             detail: "No listening TCP ports found.")]
        }
        return listeners.enumerated().map { index, listener in
            let scope = Self.bindScope(of: listener.address)
            let severity: Severity
            let fix: String
            switch scope {
            case .wildcard:
                severity = .high
                fix = "If this service is not expected to be reachable from the network, bind it to 127.0.0.1 or disable it."
            case .loopback:
                severity = .low
                fix = "Loopback-only; review if unexpected."
            case .other:
                severity = .medium
                fix = "Review whether this service should be listening on \(listener.address)."
            }
            return makeItem(id: "listener.\(index)", title: "Listening TCP port \(listener.port)",
                            category: .exposure, severity: severity, status: .warn,
                            detail: "'\(listener.command)' (pid \(listener.pid)) is listening on \(listener.address):\(listener.port).",
                            fix: fix)
        }
    }

    /// LaunchAgent login items in the user and system LaunchAgents directories.
    public static func loginItems(runner: SecurityCommandRunner,
                                  homeDirectory: String = NSHomeDirectory()) -> [SecurityCheckItem] {
        let directories: [(path: String, scope: String)] = [
            (homeDirectory + "/Library/LaunchAgents", "user"),
            ("/Library/LaunchAgents", "system"),
        ]
        var found: [(path: String, scope: String, name: String)] = []
        var unreadable = 0
        for directory in directories {
            let (out, code) = runner.run(SecurityCheckCommands.ls, ["-1", directory.path])
            if code != 0 {
                // A missing directory is normal; it is treated as empty.
                unreadable += 1
                continue
            }
            for raw in out.split(separator: "\n", omittingEmptySubsequences: true) {
                let name = raw.trimmingCharacters(in: .whitespaces)
                if name.hasSuffix(".plist") {
                    found.append((directory.path, directory.scope, name))
                }
            }
        }
        if found.isEmpty {
            if unreadable == directories.count {
                return [makeItem(id: "loginItems", title: "LaunchAgent login items", category: .persistence,
                                 severity: .low, status: .warn,
                                 detail: "Could not read the user or system LaunchAgents directories.",
                                 fix: "Check permissions on ~/Library/LaunchAgents and /Library/LaunchAgents.")]
            }
            return [makeItem(id: "loginItems", title: "LaunchAgent login items", category: .persistence,
                             severity: .info, status: .pass,
                             detail: "No LaunchAgent plists found in the user or system directories.")]
        }
        return found.map { entry in
            makeItem(id: "loginItem.\(entry.scope).\(entry.name)",
                     title: "LaunchAgent \(entry.name)", category: .persistence,
                     severity: .low, status: .warn,
                     detail: "'\(entry.name)' is loaded from \(entry.path).",
                     fix: "Review \(entry.path)/\(entry.name); unload with launchctl bootout if unexpected.")
        }
    }

    /// Wi-Fi security, best effort. See the type-level documentation for the
    /// heuristic. `interface` overrides hardware-port discovery.
    public static func wifiSecurity(runner: SecurityCommandRunner, interface: String? = nil) -> SecurityCheckItem {
        var iface = interface
        if iface == nil {
            let (out, code) = runner.run(SecurityCheckCommands.networksetup, ["-listallhardwareports"])
            guard code == 0 else {
                return skipped("wifi", "Wi-Fi security", .network,
                               "networksetup -listallhardwareports could not run (exit \(code)).")
            }
            guard let discovered = Self.wifiInterface(in: out) else {
                return skipped("wifi", "Wi-Fi security", .network,
                               "No Wi-Fi hardware port found on this machine.")
            }
            iface = discovered
        }
        guard let wifiInterface = iface else {
            return skipped("wifi", "Wi-Fi security", .network, "No Wi-Fi interface to evaluate.")
        }
        let (netOut, netCode) = runner.run(SecurityCheckCommands.networksetup,
                                           ["-getairportnetwork", wifiInterface])
        guard netCode == 0 else {
            return skipped("wifi", "Wi-Fi security", .network,
                           "networksetup -getairportnetwork could not run (exit \(netCode)).")
        }
        guard let ssid = Self.currentSSID(in: netOut) else {
            return skipped("wifi", "Wi-Fi security", .network,
                           "Not currently associated with a Wi-Fi network: nothing to evaluate.")
        }
        let (profOut, profCode) = runner.run(SecurityCheckCommands.systemProfiler, ["SPAirPortDataType"])
        guard profCode == 0 else {
            return makeItem(id: "wifi", title: "Wi-Fi security", category: .network,
                            severity: .medium, status: .warn,
                            detail: "Associated with '\(ssid)', but system_profiler could not run (exit \(profCode)), so the security mode is unknown.",
                            fix: "Check System Settings → Wi-Fi → Details for the network's security.")
        }
        let lowered = Self.currentNetworkSection(in: profOut.lowercased())
        if lowered.contains("security: none") {
            return makeItem(id: "wifi", title: "Wi-Fi security", category: .network,
                            severity: .high, status: .fail,
                            detail: "Connected to open network '\(ssid)': traffic is unencrypted.",
                            fix: "Avoid open Wi-Fi for sensitive traffic; use a WPA2/WPA3 network or a VPN.")
        }
        if lowered.contains("wpa") {
            return makeItem(id: "wifi", title: "Wi-Fi security", category: .network,
                            severity: .info, status: .pass,
                            detail: "Connected to '\(ssid)' with WPA protection.")
        }
        return makeItem(id: "wifi", title: "Wi-Fi security", category: .network,
                        severity: .medium, status: .warn,
                        detail: "Associated with '\(ssid)', but the security mode could not be determined from system_profiler output.",
                        fix: "Check System Settings → Wi-Fi → Details for the network's security.")
    }

    /// DNS privacy via `scutil --dns`. See the type-level documentation for
    /// the (deliberately conservative) heuristic.
    public static func dnsPrivacy(runner: SecurityCommandRunner) -> SecurityCheckItem {
        let (out, code) = runner.run(SecurityCheckCommands.scutil, ["--dns"])
        guard code == 0 else {
            return skipped("dns", "DNS privacy", .network,
                           "scutil --dns could not run (exit \(code)).")
        }
        var servers: [String] = []
        for raw in out.split(separator: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard line.lowercased().hasPrefix("nameserver") else { continue }
            guard let colon = line.firstIndex(of: ":") else { continue }
            let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            if !value.isEmpty, !servers.contains(value) { servers.append(value) }
        }
        guard !servers.isEmpty else {
            return makeItem(id: "dns", title: "DNS privacy", category: .network,
                            severity: .medium, status: .warn,
                            detail: "No nameservers found in scutil --dns output.",
                            fix: "Verify DNS configuration in System Settings → Network.")
        }
        let publicServers = servers.filter { !Self.isPrivateOrLoopbackAddress($0) }
        if publicServers.isEmpty {
            return makeItem(id: "dns", title: "DNS privacy", category: .network,
                            severity: .medium, status: .warn,
                            detail: "DNS resolves via local/private resolver(s): \(servers.joined(separator: ", ")). scutil --dns cannot show whether DNS-over-HTTPS/TLS is in use; verify encryption separately.",
                            fix: "Check System Settings → Wi-Fi → Details → DNS, or configure an encrypted resolver.")
        }
        return makeItem(id: "dns", title: "DNS privacy", category: .network,
                        severity: .info, status: .pass,
                        detail: "Public resolver(s) detected: \(publicServers.joined(separator: ", ")). Note: scutil cannot confirm transport encryption (DoH/DoT).")
    }

    // MARK: Helpers

    private static func sortedItems(_ items: [SecurityCheckItem]) -> [SecurityCheckItem] {
        items.sorted { lhs, rhs in
            if lhs.severity != rhs.severity { return lhs.severity > rhs.severity }
            let lhsOrder = SecurityCheckCategory.allCases.firstIndex(of: lhs.category) ?? 0
            let rhsOrder = SecurityCheckCategory.allCases.firstIndex(of: rhs.category) ?? 0
            if lhsOrder != rhsOrder { return lhsOrder < rhsOrder }
            return lhs.id < rhs.id
        }
    }

    private static func makeItem(id: String, title: String, category: SecurityCheckCategory,
                                 severity: Severity, status: Status, detail: String,
                                 fix: String? = nil) -> SecurityCheckItem {
        SecurityCheckItem(id: id, title: title, category: category, severity: severity,
                          status: status, detail: detail, fix: fix)
    }

    private static func skipped(_ id: String, _ title: String, _ category: SecurityCheckCategory,
                                _ detail: String) -> SecurityCheckItem {
        makeItem(id: id, title: title, category: category, severity: .info, status: .skipped, detail: detail)
    }

    private static func preview(_ text: String, limit: Int = 120) -> String {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.count > limit ? String(trimmed.prefix(limit)) + "…" : trimmed
    }

    private enum BindScope { case wildcard, loopback, other }

    private static func bindScope(of address: String) -> BindScope {
        let normalized = address.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        if normalized == "*" || normalized == "0.0.0.0" || normalized == "::" || normalized == ":::" {
            return .wildcard
        }
        if normalized == "::1" || normalized.hasPrefix("127.") {
            return .loopback
        }
        return .other
    }

    private struct Endpoint { let address: String; let port: String }

    /// Finds an `address:port` field (e.g. `*:22`, `127.0.0.1:5000`,
    /// `[::1]:631`) at or after `startIndex`.
    private static func endpoint(in fields: [String], after startIndex: Int) -> Endpoint? {
        guard startIndex < fields.count else { return nil }
        let allowed = CharacterSet(charactersIn: "*.[].:0123456789abcdefABCDEF")
        for field in fields[startIndex...] {
            guard let colon = field.lastIndex(of: ":"), colon > field.startIndex else { continue }
            let address = String(field[field.startIndex..<colon])
            let port = String(field[field.index(after: colon)...])
            guard !address.isEmpty, !port.isEmpty, port.allSatisfy(\.isNumber),
                  address.unicodeScalars.allSatisfy({ allowed.contains($0) }) else { continue }
            return Endpoint(address: address, port: port)
        }
        return nil
    }

    /// The "Current Network Information" block of lowercased `system_profiler SPAirPortDataType`
    /// output. The same output lists every network in range under "Other Local Wi-Fi
    /// Networks", and an open network nearby says nothing about the one in use. Output
    /// without the section header is returned whole.
    static func currentNetworkSection(in lowered: String) -> String {
        guard let start = lowered.range(of: "current network information:") else { return lowered }
        let rest = lowered[start.upperBound...]
        if let end = rest.range(of: "other local wi-fi networks:") { return String(rest[..<end.lowerBound]) }
        return String(rest)
    }

    /// Parses `networksetup -listallhardwareports` output for the Wi-Fi device.
    private static func wifiInterface(in output: String) -> String? {
        var port: String?
        for raw in output.split(separator: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            let lowered = line.lowercased()
            if lowered.hasPrefix("hardware port:") {
                port = String(line.dropFirst("hardware port:".count)).trimmingCharacters(in: .whitespaces)
            } else if lowered.hasPrefix("device:"), let current = port?.lowercased(),
                      current.contains("wi-fi") || current.contains("airport") {
                let device = String(line.dropFirst("device:".count)).trimmingCharacters(in: .whitespaces)
                if !device.isEmpty { return device }
            }
        }
        return nil
    }

    /// Extracts the current SSID from `networksetup -getairportnetwork` output.
    private static func currentSSID(in output: String) -> String? {
        for raw in output.split(separator: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard let range = line.range(of: "Current Wi-Fi Network:", options: [.caseInsensitive]) else { continue }
            let ssid = String(line[range.upperBound...]).trimmingCharacters(in: .whitespaces)
            return ssid.isEmpty ? nil : ssid
        }
        return nil
    }

    /// True for loopback, RFC1918, link-local, and unique-local addresses.
    /// Used only by the DNS heuristic; zone suffixes (`%en0`) are stripped.
    private static func isPrivateOrLoopbackAddress(_ raw: String) -> Bool {
        var text = raw
        if let percent = text.firstIndex(of: "%") { text = String(text[..<percent]) }
        text = text.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        let lowered = text.lowercased()
        if lowered == "::1" || lowered == "::" { return true }
        if lowered.hasPrefix("127.") { return true }
        if lowered.hasPrefix("10.") || lowered.hasPrefix("192.168.") { return true }
        if lowered.hasPrefix("172.") {
            let parts = lowered.split(separator: ".")
            if parts.count >= 2, let second = Int(parts[1]), (16...31).contains(second) { return true }
        }
        if lowered.hasPrefix("fe80") || lowered.hasPrefix("fd") || lowered.hasPrefix("fc") { return true }
        return false
    }
}

// MARK: - Command paths

/// Absolute paths of the utilities the checkup shells out to. Internal so
/// tests can key fake runners on the exact same strings.
enum SecurityCheckCommands {
    static let csrutil = "/usr/bin/csrutil"
    static let fdesetup = "/usr/bin/fdesetup"
    static let spctl = "/usr/sbin/spctl"
    static let socketfilterfw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
    static let defaults = "/usr/bin/defaults"
    static let softwareUpdateDomain = "/Library/Preferences/com.apple.SoftwareUpdate"
    static let lsof = "/usr/sbin/lsof"
    static let ls = "/bin/ls"
    static let networksetup = "/usr/sbin/networksetup"
    static let systemProfiler = "/usr/sbin/system_profiler"
    static let scutil = "/usr/sbin/scutil"
}