//
//  SecurityCheckupTests.swift
//  EgronCoreTests
//
//  Hermetic tests for SecurityCheckup. Every probe is exercised through a
//  fake command runner keyed on executable + args, so no real system command
//  is ever spawned.
//

import Foundation
import Testing
@testable import EgronCore

// MARK: - Fake runner

private final class FakeCommandRunner: SecurityCommandRunner, @unchecked Sendable {
    var responses: [String: (stdout: String, exitCode: Int32)] = [:]
    var fallback: (stdout: String, exitCode: Int32) = ("", 0)
    private(set) var calls: [[String]] = []

    static func key(_ executable: String, _ args: [String]) -> String {
        ([executable] + args).joined(separator: "\u{1}")
    }

    func stub(_ executable: String, _ args: [String], _ stdout: String, exitCode: Int32 = 0) {
        responses[Self.key(executable, args)] = (stdout, exitCode)
    }

    func run(_ executable: String, _ args: [String]) -> (stdout: String, exitCode: Int32) {
        calls.append([executable] + args)
        return responses[Self.key(executable, args)] ?? fallback
    }

    func called(_ executable: String) -> Bool {
        calls.contains { $0.first == executable }
    }

    func calledWith(_ args: [String]) -> Bool {
        calls.contains { $0 == args }
    }
}

private func probeItem(_ status: Status, severity: Severity = .info) -> SecurityCheckItem {
    SecurityCheckItem(id: "probe", title: "probe", category: .system,
                      severity: severity, status: status, detail: "")
}

// MARK: - SIP

@Suite("SecurityCheckup SIP")
struct SecurityCheckupSIPTests {
    @Test("SIP enabled passes")
    func sipEnabledPasses() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.csrutil, ["status"],
                    "System Integrity Protection status: enabled.")
        let item = SecurityCheckup.sipStatus(runner: runner)
        #expect(item.id == "sip")
        #expect(item.status == .pass)
        #expect(item.severity == .info)
        #expect(item.category == .system)
    }

    @Test("SIP disabled fails critically")
    func sipDisabledFails() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.csrutil, ["status"],
                    "System Integrity Protection status: disabled.")
        let item = SecurityCheckup.sipStatus(runner: runner)
        #expect(item.status == .fail)
        #expect(item.severity == .critical)
        #expect(item.fix != nil)
    }

    @Test("SIP malformed output warns instead of crashing")
    func sipMalformedWarns() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.csrutil, ["status"], "??? garbage ???")
        let item = SecurityCheckup.sipStatus(runner: runner)
        #expect(item.status == .warn)
        #expect(item.severity == .medium)
    }

    @Test("SIP command failure is skipped")
    func sipFailureSkips() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.csrutil, ["status"], "", exitCode: 1)
        let item = SecurityCheckup.sipStatus(runner: runner)
        #expect(item.status == .skipped)
        #expect(item.severity == .info)
    }
}

// MARK: - FileVault

@Suite("SecurityCheckup FileVault")
struct SecurityCheckupFileVaultTests {
    @Test("FileVault on passes")
    func fileVaultOnPasses() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.fdesetup, ["status"], "FileVault is On.")
        let item = SecurityCheckup.fileVaultStatus(runner: runner)
        #expect(item.status == .pass)
        #expect(item.severity == .info)
    }

    @Test("FileVault off fails")
    func fileVaultOffFails() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.fdesetup, ["status"], "FileVault is Off.")
        let item = SecurityCheckup.fileVaultStatus(runner: runner)
        #expect(item.status == .fail)
        #expect(item.severity == .high)
    }

    @Test("FileVault malformed output warns")
    func fileVaultMalformedWarns() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.fdesetup, ["status"], "something else entirely")
        let item = SecurityCheckup.fileVaultStatus(runner: runner)
        #expect(item.status == .warn)
    }

    @Test("FileVault command failure is skipped")
    func fileVaultFailureSkips() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.fdesetup, ["status"], "", exitCode: 1)
        #expect(SecurityCheckup.fileVaultStatus(runner: runner).status == .skipped)
    }
}

// MARK: - Gatekeeper

@Suite("SecurityCheckup Gatekeeper")
struct SecurityCheckupGatekeeperTests {
    @Test("Gatekeeper enabled passes")
    func gatekeeperEnabledPasses() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.spctl, ["--status"], "assessments enabled")
        let item = SecurityCheckup.gatekeeperStatus(runner: runner)
        #expect(item.status == .pass)
    }

    @Test("Gatekeeper disabled fails")
    func gatekeeperDisabledFails() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.spctl, ["--status"], "assessments disabled")
        let item = SecurityCheckup.gatekeeperStatus(runner: runner)
        #expect(item.status == .fail)
        #expect(item.severity == .high)
    }

    @Test("Gatekeeper malformed output warns")
    func gatekeeperMalformedWarns() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.spctl, ["--status"], "huh")
        #expect(SecurityCheckup.gatekeeperStatus(runner: runner).status == .warn)
    }

    @Test("Gatekeeper command failure is skipped")
    func gatekeeperFailureSkips() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.spctl, ["--status"], "", exitCode: 1)
        #expect(SecurityCheckup.gatekeeperStatus(runner: runner).status == .skipped)
    }
}

// MARK: - Application firewall

@Suite("SecurityCheckup firewall")
struct SecurityCheckupFirewallTests {
    @Test("Firewall State = 1 passes")
    func firewallEnabledPasses() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.socketfilterfw, ["--getglobalstate"],
                    "Firewall is enabled. (State = 1)")
        let item = SecurityCheckup.applicationFirewallStatus(runner: runner)
        #expect(item.status == .pass)
    }

    @Test("Firewall State = 0 fails")
    func firewallDisabledFails() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.socketfilterfw, ["--getglobalstate"],
                    "Firewall is disabled. (State = 0)")
        let item = SecurityCheckup.applicationFirewallStatus(runner: runner)
        #expect(item.status == .fail)
        #expect(item.severity == .high)
    }

    @Test("Firewall malformed output warns")
    func firewallMalformedWarns() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.socketfilterfw, ["--getglobalstate"], "??")
        #expect(SecurityCheckup.applicationFirewallStatus(runner: runner).status == .warn)
    }

    @Test("Firewall command failure is skipped")
    func firewallFailureSkips() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.socketfilterfw, ["--getglobalstate"], "", exitCode: 1)
        #expect(SecurityCheckup.applicationFirewallStatus(runner: runner).status == .skipped)
    }
}

// MARK: - Automatic updates

@Suite("SecurityCheckup updates")
struct SecurityCheckupUpdatesTests {
    private let fullOutput = """
    {
        AutomaticCheckEnabled = 1;
        AutomaticDownload = 1;
        AutomaticallyInstallMacOSUpdates = 1;
        CriticalUpdateInstall = 1;
    }
    """

    @Test("All update keys enabled passes")
    func updatesAllEnabledPasses() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.defaults,
                    ["read", SecurityCheckCommands.softwareUpdateDomain], fullOutput)
        let item = SecurityCheckup.automaticUpdatesStatus(runner: runner)
        #expect(item.status == .pass)
        #expect(item.category == .updates)
    }

    @Test("Missing update keys warn at low severity")
    func updatesMissingKeysWarn() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.defaults,
                    ["read", SecurityCheckCommands.softwareUpdateDomain],
                    """
                    {
                        AutomaticCheckEnabled = 1;
                        AutomaticDownload = 1;
                        CriticalUpdateInstall = 1;
                    }
                    """)
        let item = SecurityCheckup.automaticUpdatesStatus(runner: runner)
        #expect(item.status == .warn)
        #expect(item.severity == .low)
        #expect(item.detail.contains("AutomaticallyInstallMacOSUpdates"))
    }

    @Test("Explicitly disabled update setting warns at medium severity")
    func updatesDisabledWarnsMedium() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.defaults,
                    ["read", SecurityCheckCommands.softwareUpdateDomain],
                    """
                    {
                        AutomaticCheckEnabled = 0;
                        AutomaticDownload = 1;
                        AutomaticallyInstallMacOSUpdates = 1;
                        CriticalUpdateInstall = 1;
                    }
                    """)
        let item = SecurityCheckup.automaticUpdatesStatus(runner: runner)
        #expect(item.status == .warn)
        #expect(item.severity == .medium)
        #expect(item.detail.contains("AutomaticCheckEnabled"))
    }

    @Test("Unrecognized defaults output warns")
    func updatesMalformedWarns() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.defaults,
                    ["read", SecurityCheckCommands.softwareUpdateDomain], "not a plist dump")
        #expect(SecurityCheckup.automaticUpdatesStatus(runner: runner).status == .warn)
    }

    @Test("defaults failure is skipped")
    func updatesFailureSkips() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.defaults,
                    ["read", SecurityCheckCommands.softwareUpdateDomain], "", exitCode: 1)
        #expect(SecurityCheckup.automaticUpdatesStatus(runner: runner).status == .skipped)
    }
}

// MARK: - Listening ports

@Suite("SecurityCheckup listening ports")
struct SecurityCheckupListenerTests {
    private static let header = "COMMAND   PID USER   FD   TYPE            DEVICE SIZE/OFF NODE NAME"

    @Test("No listeners (lsof exit 1, empty output) passes")
    func noListenersPasses() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.lsof, ["-nP", "-iTCP", "-sTCP:LISTEN"], "", exitCode: 1)
        let items = SecurityCheckup.listeningPorts(runner: runner)
        #expect(items.count == 1)
        #expect(items[0].status == .pass)
        #expect(items[0].category == .exposure)
    }

    @Test("Empty output with exit 0 passes")
    func emptyOutputPasses() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.lsof, ["-nP", "-iTCP", "-sTCP:LISTEN"], Self.header)
        let items = SecurityCheckup.listeningPorts(runner: runner)
        #expect(items.count == 1)
        #expect(items[0].status == .pass)
    }

    @Test("Wildcard listener warns at high severity")
    func wildcardListenerHigh() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.lsof, ["-nP", "-iTCP", "-sTCP:LISTEN"],
                    Self.header + "\nlaunchd     1 root   89u  IPv6 0x9d0f1a2b      0t0  TCP *:22 (LISTEN)")
        let items = SecurityCheckup.listeningPorts(runner: runner)
        #expect(items.count == 1)
        #expect(items[0].status == .warn)
        #expect(items[0].severity == .high)
        #expect(items[0].detail.contains("launchd"))
        #expect(items[0].detail.contains("22"))
    }

    @Test("Loopback listener warns at low severity")
    func loopbackListenerLow() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.lsof, ["-nP", "-iTCP", "-sTCP:LISTEN"],
                    Self.header + "\nrapportd  502  501    5u  IPv4 0x1234abcd      0t0  TCP 127.0.0.1:5000 (LISTEN)")
        let items = SecurityCheckup.listeningPorts(runner: runner)
        #expect(items.count == 1)
        #expect(items[0].severity == .low)
    }

    @Test("LAN address listener warns at medium severity")
    func lanListenerMedium() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.lsof, ["-nP", "-iTCP", "-sTCP:LISTEN"],
                    Self.header + "\npython3.1 610  501    3u  IPv4 0x55667788      0t0  TCP 192.168.1.50:49152 (LISTEN)")
        let items = SecurityCheckup.listeningPorts(runner: runner)
        #expect(items.count == 1)
        #expect(items[0].severity == .medium)
    }

    @Test("IPv6 loopback listener is loopback")
    func ipv6LoopbackLow() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.lsof, ["-nP", "-iTCP", "-sTCP:LISTEN"],
                    Self.header + "\ncupsd    513  root    7u  IPv6 0x99aabbcc      0t0  TCP [::1]:631 (LISTEN)")
        let items = SecurityCheckup.listeningPorts(runner: runner)
        #expect(items.count == 1)
        #expect(items[0].severity == .low)
    }

    @Test("Multiple listeners produce one item each, deduplicated")
    func multipleListenersDeduplicated() {
        let line = "launchd     1 root   89u  IPv6 0x9d0f1a2b      0t0  TCP *:22 (LISTEN)"
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.lsof, ["-nP", "-iTCP", "-sTCP:LISTEN"],
                    Self.header + "\n" + line + "\n" + line)
        let items = SecurityCheckup.listeningPorts(runner: runner)
        #expect(items.count == 1)
    }

    @Test("Malformed lsof output warns instead of crashing")
    func malformedOutputWarns() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.lsof, ["-nP", "-iTCP", "-sTCP:LISTEN"],
                    "this is definitely not lsof output")
        let items = SecurityCheckup.listeningPorts(runner: runner)
        #expect(items.count == 1)
        #expect(items[0].status == .warn)
    }

    @Test("lsof hard failure warns")
    func lsofFailureWarns() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.lsof, ["-nP", "-iTCP", "-sTCP:LISTEN"], "", exitCode: 2)
        let items = SecurityCheckup.listeningPorts(runner: runner)
        #expect(items.count == 1)
        #expect(items[0].status == .warn)
    }
}

// MARK: - Login items

@Suite("SecurityCheckup login items")
struct SecurityCheckupLoginItemTests {
    @Test("Empty LaunchAgents directories pass")
    func emptyDirectoriesPass() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.ls, ["-1", "/fake/home/Library/LaunchAgents"], "")
        runner.stub(SecurityCheckCommands.ls, ["-1", "/Library/LaunchAgents"], "")
        let items = SecurityCheckup.loginItems(runner: runner, homeDirectory: "/fake/home")
        #expect(items.count == 1)
        #expect(items[0].status == .pass)
        #expect(items[0].category == .persistence)
    }

    @Test("Each plist becomes a warn item; non-plists ignored")
    func plistsBecomeWarnItems() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.ls, ["-1", "/fake/home/Library/LaunchAgents"],
                    "com.example.agent.plist\nREADME.txt\n")
        runner.stub(SecurityCheckCommands.ls, ["-1", "/Library/LaunchAgents"], "")
        let items = SecurityCheckup.loginItems(runner: runner, homeDirectory: "/fake/home")
        #expect(items.count == 1)
        #expect(items[0].status == .warn)
        #expect(items[0].severity == .low)
        #expect(items[0].id == "loginItem.user.com.example.agent.plist")
        #expect(items[0].detail.contains("/fake/home/Library/LaunchAgents"))
    }

    @Test("System-scope plists are labelled system")
    func systemScopeLabelled() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.ls, ["-1", "/fake/home/Library/LaunchAgents"], "")
        runner.stub(SecurityCheckCommands.ls, ["-1", "/Library/LaunchAgents"],
                    "com.apple.system.agent.plist")
        let items = SecurityCheckup.loginItems(runner: runner, homeDirectory: "/fake/home")
        #expect(items.count == 1)
        #expect(items[0].id == "loginItem.system.com.apple.system.agent.plist")
    }

    @Test("Injected home directory is used")
    func homeDirectoryInjected() {
        let runner = FakeCommandRunner()
        _ = SecurityCheckup.loginItems(runner: runner, homeDirectory: "/custom/home")
        #expect(runner.calledWith([SecurityCheckCommands.ls, "-1", "/custom/home/Library/LaunchAgents"]))
    }

    @Test("Both directories unreadable warns")
    func bothUnreadableWarns() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.ls, ["-1", "/fake/home/Library/LaunchAgents"], "", exitCode: 1)
        runner.stub(SecurityCheckCommands.ls, ["-1", "/Library/LaunchAgents"], "", exitCode: 1)
        let items = SecurityCheckup.loginItems(runner: runner, homeDirectory: "/fake/home")
        #expect(items.count == 1)
        #expect(items[0].status == .warn)
    }
}

// MARK: - Wi-Fi security

@Suite("SecurityCheckup Wi-Fi")
struct SecurityCheckupWiFiTests {
    private let hardwarePorts = """
    Hardware Port: Thunderbolt Bridge
    Device: bridge0

    Hardware Port: Wi-Fi
    Device: en0

    Hardware Port: Ethernet
    Device: en1
    """

    private func associatedRunner(ssid: String, profilerOutput: String,
                                  profilerExit: Int32 = 0) -> FakeCommandRunner {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.networksetup, ["-getairportnetwork", "en0"],
                    "Current Wi-Fi Network: \(ssid)")
        runner.stub(SecurityCheckCommands.systemProfiler, ["SPAirPortDataType"],
                    profilerOutput, exitCode: profilerExit)
        return runner
    }

    @Test("Open network fails at high severity")
    func openNetworkFails() {
        let runner = associatedRunner(ssid: "CafeFree", profilerOutput: "Security: None")
        let item = SecurityCheckup.wifiSecurity(runner: runner, interface: "en0")
        #expect(item.status == .fail)
        #expect(item.severity == .high)
        #expect(item.detail.contains("CafeFree"))
    }

    @Test("WPA2 network passes")
    func wpa2Passes() {
        let runner = associatedRunner(ssid: "HomeNet", profilerOutput: "Security: WPA2 Personal")
        let item = SecurityCheckup.wifiSecurity(runner: runner, interface: "en0")
        #expect(item.status == .pass)
    }

    @Test("WPA3 network passes")
    func wpa3Passes() {
        let runner = associatedRunner(ssid: "HomeNet", profilerOutput: "Security: WPA3")
        #expect(SecurityCheckup.wifiSecurity(runner: runner, interface: "en0").status == .pass)
    }

    @Test("Undeterminable security mode warns honestly")
    func unknownSecurityWarns() {
        let runner = associatedRunner(ssid: "HomeNet", profilerOutput: "Channel: 6, Country Code: US")
        let item = SecurityCheckup.wifiSecurity(runner: runner, interface: "en0")
        #expect(item.status == .warn)
        #expect(item.severity == .medium)
    }

    @Test("system_profiler failure warns")
    func profilerFailureWarns() {
        let runner = associatedRunner(ssid: "HomeNet", profilerOutput: "", profilerExit: 1)
        #expect(SecurityCheckup.wifiSecurity(runner: runner, interface: "en0").status == .warn)
    }

    @Test("Not associated is skipped")
    func notAssociatedSkips() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.networksetup, ["-getairportnetwork", "en0"],
                    "You are not associated to any network.")
        let item = SecurityCheckup.wifiSecurity(runner: runner, interface: "en0")
        #expect(item.status == .skipped)
    }

    @Test("Interface is discovered from hardware ports when not given")
    func interfaceDiscovered() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.networksetup, ["-listallhardwareports"], hardwarePorts)
        runner.stub(SecurityCheckCommands.networksetup, ["-getairportnetwork", "en0"],
                    "Current Wi-Fi Network: HomeNet")
        runner.stub(SecurityCheckCommands.systemProfiler, ["SPAirPortDataType"],
                    "Security: WPA2 Personal")
        let item = SecurityCheckup.wifiSecurity(runner: runner)
        #expect(item.status == .pass)
        #expect(runner.calledWith([SecurityCheckCommands.networksetup, "-getairportnetwork", "en0"]))
    }

    @Test("Explicit interface skips hardware-port discovery")
    func explicitInterfaceSkipsDiscovery() {
        let runner = associatedRunner(ssid: "HomeNet", profilerOutput: "Security: WPA2 Personal")
        _ = SecurityCheckup.wifiSecurity(runner: runner, interface: "en0")
        #expect(!runner.calls.contains { $0.last == "-listallhardwareports" })
    }

    @Test("No Wi-Fi hardware is skipped")
    func noHardwareSkips() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.networksetup, ["-listallhardwareports"],
                    "Hardware Port: Ethernet\nDevice: en1\n")
        let item = SecurityCheckup.wifiSecurity(runner: runner)
        #expect(item.status == .skipped)
    }

    @Test("hardware-port listing failure is skipped")
    func hardwareListingFailureSkips() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.networksetup, ["-listallhardwareports"], "", exitCode: 1)
        #expect(SecurityCheckup.wifiSecurity(runner: runner).status == .skipped)
    }

    @Test("getairportnetwork failure is skipped")
    func airportNetworkFailureSkips() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.networksetup, ["-getairportnetwork", "en0"], "", exitCode: 1)
        #expect(SecurityCheckup.wifiSecurity(runner: runner, interface: "en0").status == .skipped)
    }
}

// MARK: - DNS privacy

@Suite("SecurityCheckup DNS")
struct SecurityCheckupDNSTests {
    private func scutilOutput(_ nameservers: [String]) -> String {
        let lines = nameservers.enumerated().map { index, server in
            "  nameserver[\(index)] : \(server)"
        }
        return (["resolver #1"] + lines + ["  if_index : 10"]).joined(separator: "\n")
    }

    @Test("Public resolver passes")
    func publicResolverPasses() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.scutil, ["--dns"], scutilOutput(["8.8.8.8"]))
        let item = SecurityCheckup.dnsPrivacy(runner: runner)
        #expect(item.status == .pass)
        #expect(item.detail.contains("8.8.8.8"))
        #expect(item.category == .network)
    }

    @Test("All-private resolvers warn with honest DoH caveat")
    func privateResolversWarn() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.scutil, ["--dns"], scutilOutput(["192.168.1.1"]))
        let item = SecurityCheckup.dnsPrivacy(runner: runner)
        #expect(item.status == .warn)
        #expect(item.severity == .medium)
        #expect(item.detail.contains("DNS-over-HTTPS"))
    }

    @Test("Loopback resolver warns")
    func loopbackResolverWarns() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.scutil, ["--dns"], scutilOutput(["127.0.0.1"]))
        #expect(SecurityCheckup.dnsPrivacy(runner: runner).status == .warn)
    }

    @Test("Link-local resolver with zone suffix is private")
    func linkLocalZoneWarns() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.scutil, ["--dns"], scutilOutput(["fe80::1%en0"]))
        #expect(SecurityCheckup.dnsPrivacy(runner: runner).status == .warn)
    }

    @Test("Mixed private and public resolvers pass")
    func mixedResolversPass() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.scutil, ["--dns"],
                    scutilOutput(["192.168.1.1", "1.1.1.1"]))
        #expect(SecurityCheckup.dnsPrivacy(runner: runner).status == .pass)
    }

    @Test("No nameservers warns")
    func noNameserversWarns() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.scutil, ["--dns"], "resolver #1\n  if_index : 10\n")
        #expect(SecurityCheckup.dnsPrivacy(runner: runner).status == .warn)
    }

    @Test("scutil failure is skipped")
    func scutilFailureSkips() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.scutil, ["--dns"], "", exitCode: 1)
        #expect(SecurityCheckup.dnsPrivacy(runner: runner).status == .skipped)
    }
}

// MARK: - Scoring

@Suite("SecurityCheckup scoring")
struct SecurityCheckupScoringTests {
    @Test("pass=100, warn=60, fail=0 averaged and rounded")
    func scoreAveraged() {
        let items = [probeItem(.pass), probeItem(.warn), probeItem(.fail)]
        // (100 + 60 + 0) / 3 = 53.33 -> 53
        #expect(SecurityCheckup.score(items: items) == 53)
    }

    @Test("Skipped items are excluded from scoring")
    func skippedExcluded() {
        let items = [probeItem(.pass), probeItem(.skipped)]
        #expect(SecurityCheckup.score(items: items) == 100)
    }

    @Test("All-skipped and empty reports score 0")
    func emptyAndAllSkippedScoreZero() {
        #expect(SecurityCheckup.score(items: []) == 0)
        #expect(SecurityCheckup.score(items: [probeItem(.skipped), probeItem(.skipped)]) == 0)
    }

    @Test("Half-point means round away from zero")
    func halfRoundsAwayFromZero() {
        var items = [probeItem(.pass)]
        items += (0..<15).map { _ in probeItem(.warn) }
        // (100 + 15*60) / 16 = 1000 / 16 = 62.5 -> 63
        #expect(SecurityCheckup.score(items: items) == 63)
    }

    @Test("Grade thresholds")
    func gradeThresholds() {
        #expect(SecurityCheckup.grade(for: 100) == "Hardened")
        #expect(SecurityCheckup.grade(for: 90) == "Hardened")
        #expect(SecurityCheckup.grade(for: 89) == "Good")
        #expect(SecurityCheckup.grade(for: 75) == "Good")
        #expect(SecurityCheckup.grade(for: 74) == "Fair")
        #expect(SecurityCheckup.grade(for: 60) == "Fair")
        #expect(SecurityCheckup.grade(for: 59) == "Exposed")
        #expect(SecurityCheckup.grade(for: 0) == "Exposed")
    }
}

// MARK: - Aggregated report

@Suite("SecurityCheckup report")
struct SecurityCheckupReportTests {
    @Test("Fully hardened machine scores 100 with Wi-Fi skipped")
    func hardenedMachine() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.csrutil, ["status"],
                    "System Integrity Protection status: enabled.")
        runner.stub(SecurityCheckCommands.fdesetup, ["status"], "FileVault is On.")
        runner.stub(SecurityCheckCommands.spctl, ["--status"], "assessments enabled")
        runner.stub(SecurityCheckCommands.socketfilterfw, ["--getglobalstate"],
                    "Firewall is enabled. (State = 1)")
        runner.stub(SecurityCheckCommands.defaults,
                    ["read", SecurityCheckCommands.softwareUpdateDomain],
                    """
                    {
                        AutomaticCheckEnabled = 1;
                        AutomaticDownload = 1;
                        AutomaticallyInstallMacOSUpdates = 1;
                        CriticalUpdateInstall = 1;
                    }
                    """)
        runner.stub(SecurityCheckCommands.lsof, ["-nP", "-iTCP", "-sTCP:LISTEN"], "", exitCode: 1)
        runner.stub(SecurityCheckCommands.scutil, ["--dns"],
                    "resolver #1\n  nameserver[0] : 8.8.8.8\n")
        // ls and hardware-port listing fall through to ("", 0): no login items,
        // no Wi-Fi hardware -> Wi-Fi skipped.

        let report = SecurityCheckup.run(runner: runner)
        #expect(report.items.count == 9)
        #expect(report.score == 100)
        #expect(report.grade == "Hardened")
        let wifi = report.items.first { $0.id == "wifi" }
        #expect(wifi?.status == .skipped)
        for executable in [SecurityCheckCommands.csrutil, SecurityCheckCommands.fdesetup,
                           SecurityCheckCommands.spctl, SecurityCheckCommands.socketfilterfw,
                           SecurityCheckCommands.defaults, SecurityCheckCommands.lsof,
                           SecurityCheckCommands.ls, SecurityCheckCommands.networksetup,
                           SecurityCheckCommands.scutil] {
            #expect(runner.called(executable), "expected \(executable) to be called")
        }
        #expect(!runner.called(SecurityCheckCommands.systemProfiler))
    }

    @Test("Report is sorted by severity, then category, then id")
    func reportSorted() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.csrutil, ["status"],
                    "System Integrity Protection status: disabled.")
        runner.stub(SecurityCheckCommands.fdesetup, ["status"], "FileVault is Off.")
        // Everything else falls through to ("", 0):
        // - spctl/socketfilterfw/defaults/scutil -> unrecognized/no nameservers -> warn (medium)
        // - lsof exit 0 empty -> no listeners -> pass
        // - ls empty -> no login items -> pass
        // - hardware ports empty -> no Wi-Fi -> skipped
        let report = SecurityCheckup.run(runner: runner)
        #expect(report.items.map(\.id) == ["sip", "filevault", "firewall", "gatekeeper",
                                           "dns", "updates", "wifi", "listeners", "loginItems"])
        for (lhs, rhs) in zip(report.items, report.items.dropFirst()) {
            #expect(lhs.severity >= rhs.severity)
            if lhs.severity == rhs.severity {
                let lhsOrder = SecurityCheckCategory.allCases.firstIndex(of: lhs.category) ?? 0
                let rhsOrder = SecurityCheckCategory.allCases.firstIndex(of: rhs.category) ?? 0
                #expect(lhsOrder <= rhsOrder)
                if lhs.category == rhs.category {
                    #expect(lhs.id <= rhs.id)
                }
            }
        }
        // 2 fail + 4 warn + 2 pass + 1 skipped: (0 + 240 + 200) / 8 = 55 -> Exposed
        #expect(report.score == 55)
        #expect(report.grade == SecurityCheckup.grade(for: report.score))
        #expect(report.grade == "Exposed")
    }

    @Test("Report round-trips through JSON")
    func reportCodableRoundTrip() throws {
        let report = SecurityCheckupReport(
            items: [probeItem(.pass), probeItem(.warn, severity: .medium)],
            score: 80,
            grade: "Good")
        let data = try JSONEncoder().encode(report)
        let decoded = try JSONDecoder().decode(SecurityCheckupReport.self, from: data)
        #expect(decoded == report)
    }
}