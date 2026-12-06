import Foundation
import EgronCore

/// Versions of the system hosts file, one switched on at a time. Applying asks for the administrator password: the
/// text goes through a private temporary file and the privileged script only copies that file, so no text of
/// the file reaches a shell.
extension AppModel {
    static let hostsPath = "/etc/hosts"

    public var activeHostsProfile: HostsProfile? { hostsProfiles.first(where: \.isEnabled) }

    /// What the system holds now, or empty when it cannot be read.
    public func systemHostsText() -> String {
        guard let data = FileManager.default.contents(atPath: Self.hostsPath), data.count <= HostsFile.maxBytes else { return "" }
        return String(decoding: data, as: UTF8.self)
    }

    /// Whether the system file is the text of the profile that is on.
    public var hostsAreApplied: Bool {
        guard let active = activeHostsProfile else { return false }
        return Self.normalized(systemHostsText()) == Self.normalized(active.content)
    }

    private static func normalized(_ text: String) -> String {
        text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
            .joined(separator: "\n").trimmingCharacters(in: .whitespacesAndNewlines)
    }

    @discardableResult
    public func addHostsProfile(name: String, content: String = "") -> HostsProfile? {
        guard hostsProfiles.count < HostsProfile.maxProfiles, HostsFile.analyze(content).isWritable else { return nil }
        let profile = HostsProfile(name: name, content: content)
        hostsProfiles.append(profile)
        persistHosts()
        return profile
    }

    public func updateHostsProfile(_ profile: HostsProfile) {
        guard let i = hostsProfiles.firstIndex(where: { $0.id == profile.id }), hostsProfiles[i] != profile,
              HostsFile.analyze(profile.content).isWritable else { return }
        hostsProfiles[i] = profile
        persistHosts()
    }

    public func deleteHostsProfile(_ id: UUID) {
        hostsProfiles.removeAll { $0.id == id }
        persistHosts()
    }

    /// Turns one profile on and the others off. Nothing is written to the system until `applyHosts`.
    public func setHostsProfileOn(_ id: UUID, _ on: Bool) {
        for i in hostsProfiles.indices { hostsProfiles[i].isEnabled = on && hostsProfiles[i].id == id }
        persistHosts()
    }

    /// Profiles from a HostSwitch file, added to the ones kept here.
    @discardableResult
    public func importHostSwitch(from url: URL) -> Int {
        do {
            let data = try Data(contentsOf: url)
            let found = try HostsFile.profiles(fromHostSwitch: data)
            var added = 0
            for profile in found where hostsProfiles.count < HostsProfile.maxProfiles {
                var named = profile
                let names = Set(hostsProfiles.map(\.name))
                if names.contains(named.name) { named.name += " (HostSwitch)" }
                hostsProfiles.append(named)
                added += 1
            }
            persistHosts()
            return added
        } catch {
            fail("Can’t import “\(url.lastPathComponent)”", error.localizedDescription)
            return 0
        }
    }

    /// Writes the profile that is on to the system, or the text the system had before the first apply.
    public func applyHosts(restoringOriginal: Bool = false) async {
        guard !hostsApplying else { return }
        let text: String
        if restoringOriginal {
            guard let original = hostsOriginal else { fail("Nothing to restore", "Egron has not changed the hosts file yet."); return }
            text = original
        } else {
            guard let active = activeHostsProfile else { fail("No profile is on", "Turn a profile on, then apply."); return }
            text = active.content
        }
        guard HostsFile.analyze(text).isWritable else { fail("Can’t write the hosts file", "The text is not valid."); return }
        // The first change keeps what the system had, so it can come back.
        if hostsOriginal == nil { hostsOriginal = systemHostsText(); persistHosts() }
        hostsApplying = true
        defer { hostsApplying = false }
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("egron-hosts-\(UUID().uuidString)")
        do {
            try Data(text.utf8).write(to: file, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        } catch {
            fail("Can’t write the hosts file", error.localizedDescription)
            return
        }
        defer { try? FileManager.default.removeItem(at: file) }
        let quoted = "'" + file.path.replacingOccurrences(of: "'", with: "'\\''") + "'"
        let shell = "/bin/cp \(quoted) \(Self.hostsPath) && /usr/sbin/chown root:wheel \(Self.hostsPath) && /bin/chmod 644 \(Self.hostsPath)"
            + " && { /usr/bin/dscacheutil -flushcache; /usr/bin/killall -HUP mDNSResponder; true; }"
        let result = await CaptureCenter.privilegedRun(shell, file)
        if result.status != 0 {
            // Cancelling the password sheet lands here too.
            if !result.output.contains("User canceled") { fail("Can’t write the hosts file", result.output.isEmpty ? "The change was not made." : result.output) }
        }
        hostsRevision &+= 1
    }

    func persistHosts() {
        if let data = try? JSONEncoder().encode(hostsProfiles) {
            persist(.setting(StoreKey.hostsProfiles, String(decoding: data, as: UTF8.self)))
        }
        if let original = hostsOriginal { persist(.setting(StoreKey.hostsOriginal, original)) }
    }
}
