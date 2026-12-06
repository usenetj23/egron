import Foundation

/// Builds the privileged tcpdump command behind "Capture live packets" and judges its outcome.
///
/// Kept pure so the parts that matter for safety can be tested without administrator rights:
/// * tcpdump drops to the logged-in user (`-Z`) before it opens the output file, so the file is
///   created with the user's rights and no root process ever touches the user-chosen path. That
///   is why there is no `chmod` afterwards: a root `chmod` on a path in a user-writable folder
///   follows a symlink planted there.
/// * Every value that reaches the shell is validated (address, user name) or single-quoted (path).
/// * The shell's exit status is tcpdump's own (`wait $pid`), or 0 when it had to be killed at the end of the
///   window. Success needs both status 0 and an output file. Any previous file at the path is removed before launch, so a stale capture
///   is never mistaken for a fresh one.
public enum LiveCapture {
    public static let durationSeconds = 60
    /// How long tcpdump gets to stop by itself before it is killed.
    static let stopGraceSeconds = 2

    public enum CommandError: Error, Equatable, Sendable {
        case invalidAddress
        case invalidUserName
    }

    /// Short POSIX account names only: letters, digits, `.`, `_`, `-`, not starting with `-`.
    public static func isValidUserName(_ name: String) -> Bool {
        guard let first = name.unicodeScalars.first, first != "-", name.utf8.count <= 255 else { return false }
        return name.unicodeScalars.allSatisfy { scalar in
            scalar.isASCII && (CharacterSet.alphanumerics.contains(scalar) || "._-".unicodeScalars.contains(scalar))
        }
    }

    /// `'…'` with embedded single quotes closed, escaped and reopened.
    public static func shellQuoted(_ text: String) -> String {
        "'" + text.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// The `sh` command line that captures `ip`:`port` into `path` for `durationSeconds`.
    public static func shellCommand(path: String, ip: String, port: UInt16, user: String,
                                    seconds: Int = durationSeconds, tool: String = "tcpdump") throws(CommandError) -> String {
        guard let address = IPAddress(ip) else { throw .invalidAddress }
        guard isValidUserName(user) else { throw .invalidUserName }
        let filter = "host \(address.description) and port \(port)"
        // On `-i any` tcpdump can sit on a stop request until another matching packet arrives, which for a closed
        // connection is never. It is then killed; `-U` has already written every packet it saw. A tcpdump that
        // ended before the time was up reports its own status.
        return "\(tool) -q -U -Z \(shellQuoted(user)) -i any -w \(shellQuoted(path)) \(shellQuoted(filter))"
            + " >/dev/null 2>&1 & pid=$!; sleep \(seconds);"
            + " kill -TERM $pid 2>/dev/null || { wait $pid; exit $?; };"
            + " sleep \(stopGraceSeconds); kill -KILL $pid 2>/dev/null && { wait $pid 2>/dev/null; exit 0; }; wait $pid"
    }

    /// The AppleScript that runs `shell` with administrator privileges.
    public static func appleScript(running shell: String) -> String {
        let escaped = shell.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        return "do shell script \"\(escaped)\" with administrator privileges"
    }

    /// Removes any file already at `url`, so only a capture written by this run can count.
    public static func prepareOutput(at url: URL) throws {
        guard FileManager.default.fileExists(atPath: url.path) else { return }
        try FileManager.default.removeItem(at: url)
    }

    /// A capture succeeded only when the privileged run exited 0 and left a file behind.
    public static func succeeded(status: Int32, fileExists: Bool) -> Bool {
        status == 0 && fileExists
    }
}
