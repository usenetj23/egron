import Foundation
import Testing
@testable import EgronCore

/// Dual-use / abused binary registry (Wiretap `anomaly.py` `SUSPICIOUS_PROCESSES`).

@Suite("SuspiciousProcess registry")
struct SuspiciousProcessTests {
    // MARK: - Wiretap parity

    @Test("Wiretap's twelve LOLBin names are present, case-insensitively")
    func wiretapListParity() {
        let wiretapNames = ["cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                            "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "rundll32.exe",
                            "msiexec.exe", "schtasks.exe", "at.exe"]
        #expect(SuspiciousProcesses.wiretapEntries.map(\.name).sorted() == wiretapNames.sorted())
        for name in wiretapNames {
            let hit = SuspiciousProcesses.verdict(forProcessName: name)
            #expect(hit?.name == name, "\(name) should match")
            #expect(hit?.fromWiretap == true)
            #expect(hit?.category == "lolbin")
        }
        #expect(SuspiciousProcesses.wiretapEntries.allSatisfy { $0.severity == .warning })
        #expect(SuspiciousProcesses.macOSEntries.allSatisfy { !$0.fromWiretap })
    }

    @Test("Cross-platform names match without the .exe, except the Unix `at` scheduler")
    func bareNameAliases() {
        // PowerShell ships as `powershell`/`pwsh` on macOS.
        #expect(SuspiciousProcesses.verdict(forProcessName: "powershell")?.name == "powershell.exe")
        #expect(SuspiciousProcesses.verdict(forProcessName: "pwsh")?.name == "powershell.exe")
        #expect(SuspiciousProcesses.verdict(forProcessName: "PowerShell")?.name == "powershell.exe")
        // `at.exe` stripped is `at`, a real macOS scheduler: no alias, no hit.
        #expect(SuspiciousProcesses.verdict(forProcessName: "at") == nil)
        #expect(SuspiciousProcesses.verdict(forProcessName: "at.exe")?.name == "at.exe")
        #expect(SuspiciousProcesses.verdict(forProcessName: "attach") == nil)
    }

    // MARK: - Matching shape

    @Test("Match is on the executable leaf, case-insensitive")
    func matchesOnExecutableLeaf() {
        #expect(SuspiciousProcesses.verdict(forProcessName: "ngrok")?.category == "tunnel")
        #expect(SuspiciousProcesses.verdict(forProcessName: "/usr/local/bin/ngrok")?.name == "ngrok")
        #expect(SuspiciousProcesses.verdict(forProcessName: "/Applications/Ngrok.app/Contents/MacOS/Ngrok")?.name == "ngrok")
        #expect(SuspiciousProcesses.verdict(forProcessName: "  Chisel  ")?.name == "chisel")
        // Only the leaf counts: a path *containing* the word is not the binary.
        #expect(SuspiciousProcesses.verdict(forProcessName: "/Users/me/ngrok-helper") == nil)
        #expect(SuspiciousProcesses.verdict(forProcessName: "") == nil)
        #expect(SuspiciousProcesses.verdict(forProcessName: "/") == nil)
    }

    @Test("macOS tooling: tunnels warn, attack-only binaries are critical")
    func severitiesAndCategories() {
        let tunnel = SuspiciousProcesses.verdict(forProcessName: "ngrok")
        #expect(tunnel?.severity == .warning && tunnel?.category == "tunnel")
        #expect(tunnel?.note.contains("from the internet into this Mac") == true)

        let psexec = SuspiciousProcesses.verdict(forProcessName: "/Users/shared/PsExec")
        #expect(psexec?.category == "lateral-movement")
        #expect(psexec?.severity == .critical)
        #expect(psexec?.fromWiretap == false)

        #expect(SuspiciousProcesses.verdict(forProcessName: "secretsdump.py")?.severity == .critical)
        #expect(SuspiciousProcesses.verdict(forProcessName: "plink")?.category == "lateral-movement")
        #expect(SuspiciousProcesses.verdict(forProcessName: "frpc")?.category == "tunnel")
    }

    @Test("Everyday binaries are not on the list")
    func ordinaryToolsAreQuiet() {
        for name in ["safari", "Safari", "/Applications/Firefox.app/Contents/MacOS/firefox",
                     "python3", "node", "ssh", "scp", "git", "curl", "nc", "tar", "cron",
                     "Google Chrome Helper", "loginwindow"] {
            #expect(SuspiciousProcesses.verdict(forProcessName: name) == nil, "\(name) must not match")
        }
    }

    // MARK: - From an AppIdentity

    @Test("verdict(for:) reads the executable path first, then the display name")
    func verdictFromAppIdentity() throws {
        let chisel = AppIdentity(name: "Chisel", path: "/tmp/build/chisel", signing: CodeSigning(kind: .adHoc))
        let hit = try #require(SuspiciousProcesses.verdict(for: chisel))
        #expect(hit.name == "chisel" && hit.severity == .critical)

        // Path is clean, the display name is the Windows spoof.
        let spoof = AppIdentity(name: "certutil", path: "/Users/me/tools/updater", signing: CodeSigning(kind: .unsigned))
        #expect(SuspiciousProcesses.verdict(for: spoof)?.name == "certutil.exe")

        // A helper binary carries the match.
        let helper = AppIdentity(name: "Acme App", path: "/Applications/Acme.app/Contents/MacOS/Acme",
                                 helperName: "ngrok", signing: CodeSigning(kind: .developerID))
        #expect(SuspiciousProcesses.verdict(for: helper)?.name == "ngrok")

        let clean = AppIdentity(name: "Notes", path: "/System/Applications/Notes.app/Contents/MacOS/Notes",
                                signing: .apple)
        #expect(SuspiciousProcesses.verdict(for: clean) == nil)
    }

    @Test("Alert text names the binary, the destination and the reason")
    func alertText() throws {
        let hit = try #require(SuspiciousProcesses.verdict(forProcessName: "/opt/homebrew/bin/chisel"))
        let message = hit.message(against: "198.51.100.9")
        #expect(message.contains("Suspicious process: chisel → 198.51.100.9"))
        #expect(message.contains("pivoting"))
    }

    @Test("Registry is well-formed and names are unique")
    func registryIsWellFormed() {
        let names = SuspiciousProcesses.registry.map { $0.name.lowercased() }
        #expect(Set(names).count == names.count)
        #expect(SuspiciousProcesses.registry.allSatisfy { !$0.note.isEmpty && !$0.category.isEmpty })
        #expect(SuspiciousProcesses.knownNames.contains("ngrok") && SuspiciousProcesses.knownNames.contains("cmd.exe"))
        // 12 Wiretap + 21 Egron entries.
        #expect(SuspiciousProcesses.registry.count == 33)
    }
}
