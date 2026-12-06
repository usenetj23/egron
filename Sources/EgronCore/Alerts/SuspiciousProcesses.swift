import Foundation

// MARK: - Dual-use / abused binaries
//
// Ported from Wiretap (AGPL-3.0-or-later), `backend/detection/anomaly.py`
// (`SUSPICIOUS_PROCESSES` + `_check_suspicious_process`).
//
// Wiretap's list is exactly twelve Windows "living off the land" binaries:
// `cmd.exe`, `powershell.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`,
// `regsvr32.exe`, `certutil.exe`, `bitsadmin.exe`, `rundll32.exe`,
// `msiexec.exe`, `schtasks.exe`, `at.exe`, with a flat `warning` severity and no
// per-entry category or note. Those names are kept verbatim — they still matter
// on a Mac: a process with one of those names is either Wine, a Windows-named
// artifact of a tool, or someone spoofing a Windows binary on purpose, and the
// last case is precisely the signal.
//
// Wiretap carries no tunnel/agent tooling because its host is Windows-centric.
// That gap is the one an macOS firewall cannot leave open, so a second,
// explicitly marked block (`fromWiretap == false`) covers the binaries that
// actually show up on macOS being abused: public-tunnel clients, lateral-movement
// drivers, pivot shells and offensive tooling. These are Egron's curated entries,
// with the category and note text authored here; Wiretap's own list carries
// neither. Severity is Egron's too — Wiretap grades every hit `warning`, which
// flattens the difference between `ngrok` (an everyday dev tool) and `psexec`
// (essentially never on a healthy Mac). The rule used here: a binary with a real
// legitimate user base on macOS is `warning`; one whose ordinary presence on a
// Mac is already the finding is `critical`.

/// One registry entry: name, why it is on the list, and how loud to be.
public struct SuspiciousProcessEntry: Sendable, Codable, Hashable {
    /// Executable name as listed (lowercase; `.exe` kept for Wiretap parity).
    public let name: String
    /// Coarse family for grouping in the UI: `lolbin`, `tunnel`,
    /// `lateral-movement`, `pivot-shell`, `offensive-tool`.
    public let category: String
    /// One line a human can act on — what the binary is abused for.
    public let note: String
    public let severity: AlertSeverity
    /// True for Wiretap's names; false for Egron's macOS additions.
    public let fromWiretap: Bool

    public init(name: String, category: String, severity: AlertSeverity, fromWiretap: Bool, note: String) {
        self.name = name; self.category = category; self.note = note
        self.severity = severity; self.fromWiretap = fromWiretap
    }
}

/// A registry match, ready to become an alert row.
public struct SuspiciousProcessHit: Sendable, Codable, Hashable {
    /// The registry name that matched (not necessarily the caller's spelling).
    public let name: String
    public let category: String
    public let note: String
    public let severity: AlertSeverity
    public let fromWiretap: Bool
    /// The lowercased executable leaf the match was made on.
    public let observedLeaf: String

    public init(name: String, category: String, note: String, severity: AlertSeverity,
                fromWiretap: Bool, observedLeaf: String) {
        self.name = name; self.category = category; self.note = note
        self.severity = severity; self.fromWiretap = fromWiretap; self.observedLeaf = observedLeaf
    }

    /// Wiretap's message text for `SUSPICIOUS_PROCESS`, with the reason added.
    public func message(against destination: String) -> String {
        "Suspicious process: \(name) → \(destination): \(note)"
    }
}

public enum SuspiciousProcesses {
    /// Wiretap's `SUSPICIOUS_PROCESSES`, verbatim, with Egron-authored notes.
    public static let wiretapEntries: [SuspiciousProcessEntry] = [
        .init(name: "cmd.exe", category: "lolbin", severity: .warning, fromWiretap: true,
              note: "Windows command shell: download cradles and reverse shells. Essentially never runs on a healthy Mac."),
        .init(name: "powershell.exe", category: "lolbin", severity: .warning, fromWiretap: true,
              note: "In-memory loader and download cradle (IEX, Invoke-WebRequest)."),
        .init(name: "wscript.exe", category: "lolbin", severity: .warning, fromWiretap: true,
              note: "Runs .vbs/.js droppers delivered by mail or office macros."),
        .init(name: "cscript.exe", category: "lolbin", severity: .warning, fromWiretap: true,
              note: "Console variant of the same script host abuse."),
        .init(name: "mshta.exe", category: "lolbin", severity: .warning, fromWiretap: true,
              note: "Fetches and executes HTML application payloads, bypassing script-block rules."),
        .init(name: "regsvr32.exe", category: "lolbin", severity: .warning, fromWiretap: true,
              note: "Squiblydoo: remote script execution through scrobj.dll."),
        .init(name: "certutil.exe", category: "lolbin", severity: .warning, fromWiretap: true,
              note: "Encoded payload download and decode, using a trusted Windows binary."),
        .init(name: "bitsadmin.exe", category: "lolbin", severity: .warning, fromWiretap: true,
              note: "Background transfer job used to pull payloads past the firewall's normal path."),
        .init(name: "rundll32.exe", category: "lolbin", severity: .warning, fromWiretap: true,
              note: "Loads arbitrary DLLs, including ones fetched over the network."),
        .init(name: "msiexec.exe", category: "lolbin", severity: .warning, fromWiretap: true,
              note: "Installs remote packages (`/i https://…`) as a user-privileged install."),
        .init(name: "schtasks.exe", category: "lolbin", severity: .warning, fromWiretap: true,
              note: "Creates the persistence an intrusion just bought."),
        .init(name: "at.exe", category: "lolbin", severity: .warning, fromWiretap: true,
              note: "Legacy scheduler with the same persistence role as schtasks."),
    ]

    /// Egron's macOS/Unix additions — not in Wiretap, clearly marked so the UI
    /// can say where a rule came from.
    public static let macOSEntries: [SuspiciousProcessEntry] = [
        .init(name: "ngrok", category: "tunnel", severity: .warning, fromWiretap: false,
              note: "Public tunnel client: opens a path from the internet into this Mac, past the firewall's whole premise."),
        .init(name: "cloudflared", category: "tunnel", severity: .warning, fromWiretap: false,
              note: "Zero-trust tunnel client. Widely legitimate, but it is still an inbound path."),
        .init(name: "frpc", category: "tunnel", severity: .warning, fromWiretap: false,
              note: "frp tunnel client: reverse-tunnels services to an attacker-controlled server."),
        .init(name: "frps", category: "tunnel", severity: .warning, fromWiretap: false,
              note: "frp tunnel host: this Mac is the rendezvous point for someone else's tunnels."),
        .init(name: "chisel", category: "tunnel", severity: .critical, fromWiretap: false,
              note: "HTTP/2 tunnelling tool built for pivoting; there is no ordinary reason to run it on a Mac."),
        .init(name: "bore", category: "tunnel", severity: .warning, fromWiretap: false,
              note: "Minimal public-port forwarder, same exposure shape as ngrok."),
        .init(name: "pagekite", category: "tunnel", severity: .warning, fromWiretap: false,
              note: "Makes a local port reachable through a public proxy."),
        .init(name: "rathp", category: "tunnel", severity: .critical, fromWiretap: false,
              note: "RAT through HTTP/SMTP: an implant that dials out to stay reachable."),
        .init(name: "psexec", category: "lateral-movement", severity: .critical, fromWiretap: false,
              note: "Remote service creation for lateral movement; a Mac running it is moving, not working."),
        .init(name: "psexec.py", category: "lateral-movement", severity: .critical, fromWiretap: false,
              note: "Impacket's PsExec over SMB (shebang-launched, so the script name is the process name)."),
        .init(name: "smbexec.py", category: "lateral-movement", severity: .critical, fromWiretap: false,
              note: "Impacket's agentless SMB command execution."),
        .init(name: "wmiexec.py", category: "lateral-movement", severity: .critical, fromWiretap: false,
              note: "Impacket's WMI command execution."),
        .init(name: "atexec.py", category: "lateral-movement", severity: .critical, fromWiretap: false,
              note: "Impacket's scheduled-task command execution."),
        .init(name: "secretsdump.py", category: "offensive-tool", severity: .critical, fromWiretap: false,
              note: "Remote credential harvesting (SAM/NTDS/LSA secrets)."),
        .init(name: "ntlmrelayx.py", category: "offensive-tool", severity: .critical, fromWiretap: false,
              note: "NTLM relay server: replays this machine's authentication against other hosts."),
        .init(name: "plink", category: "lateral-movement", severity: .warning, fromWiretap: false,
              note: "PuTTY's CLI SSH: scripted remote shells and `-R`/`-L` port forwarding."),
        .init(name: "sshpass", category: "lateral-movement", severity: .warning, fromWiretap: false,
              note: "Feeds a password to SSH non-interactively: the wrapper automation and credential-stuffing scripts use."),
        .init(name: "socat", category: "pivot-shell", severity: .warning, fromWiretap: false,
              note: "Arbitrary socket relay, the classic `EXEC:` bind shell."),
        .init(name: "ncat", category: "pivot-shell", severity: .warning, fromWiretap: false,
              note: "Nmap's netcat with `--sh-exec`; plain `nc` is deliberately not listed, it is an everyday admin tool."),
        .init(name: "ligolo", category: "pivot-shell", severity: .critical, fromWiretap: false,
              note: "Ligolo-ng proxy/implant: turns this Mac into a network pivot."),
        .init(name: "mimikatz", category: "offensive-tool", severity: .critical, fromWiretap: false,
              note: "Credential dumper. Its presence on a Mac means someone carried it in."),
    ]

    public static let registry: [SuspiciousProcessEntry] = wiretapEntries + macOSEntries

    /// Lowercased name → entry. Also carries the cross-platform aliases (see `aliases`).
    static let byName: [String: SuspiciousProcessEntry] = {
        var table: [String: SuspiciousProcessEntry] = [:]
        for entry in registry { table[DomainName.normalize(entry.name)] = entry }
        for (alias, canonical) in aliases {
            if let entry = table[canonical] { table[alias] = entry }
        }
        return table
    }()

    /// Names that legitimately appear without the `.exe` suffix on macOS.
    ///
    /// Deliberately NOT a blanket "strip `.exe`" rule: `at.exe` stripped becomes
    /// `at`, which is a real, licensed Unix job scheduler shipping with macOS, and
    /// matching it would flag the `at` queue. Every alias below is one whose bare
    /// form is not a macOS system binary.
    static let aliases: [String: String] = [
        "cmd": "cmd.exe",
        "powershell": "powershell.exe",
        "pwsh": "powershell.exe",         // PowerShell Core on macOS — Egron addition
        "wscript": "wscript.exe",
        "cscript": "cscript.exe",
        "mshta": "mshta.exe",
        "regsvr32": "regsvr32.exe",
        "certutil": "certutil.exe",
        "bitsadmin": "bitsadmin.exe",
        "rundll32": "rundll32.exe",
        "msiexec": "msiexec.exe",
        "schtasks": "schtasks.exe",
    ]

    /// Match a process name against the registry, case-insensitively, on the
    /// executable leaf — callers pass app names, bundle names, or whole paths,
    /// and `/usr/local/bin/ngrok` and `ngrok` are the same program.
    public static func verdict(forProcessName name: String) -> SuspiciousProcessHit? {
        guard let leaf = executableLeaf(of: name) else { return nil }
        guard let entry = byName[leaf] else { return nil }
        return SuspiciousProcessHit(name: entry.name, category: entry.category, note: entry.note,
                                    severity: entry.severity, fromWiretap: entry.fromWiretap,
                                    observedLeaf: leaf)
    }

    /// Same match driven from an `AppIdentity`: the executable path's leaf wins
    /// (it is the true binary name), then the display name, then a helper name.
    public static func verdict(for app: AppIdentity) -> SuspiciousProcessHit? {
        for candidate in [app.path, app.name, app.helperName ?? ""] {
            if let hit = verdict(forProcessName: candidate) { return hit }
        }
        return nil
    }

    /// Lowercased last path component, with the `.app` bundle suffix tolerated so
    /// a bundle-style name still resolves. Nil when nothing usable is left.
    static func executableLeaf(of name: String) -> String? {
        var leaf = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !leaf.isEmpty else { return nil }
        if let slash = leaf.lastIndex(of: "/") { leaf = String(leaf[leaf.index(after: slash)...]) }
        leaf = DomainName.normalize(leaf)
        if leaf.hasSuffix(".app") { leaf = String(leaf.dropLast(4)) }
        return leaf.isEmpty ? nil : leaf
    }

    /// Names the registry holds, for settings screens and rule prefilling.
    public static var knownNames: [String] { registry.map(\.name).sorted() }
}
