import Foundation

/// Builds the privileged tcpdump command behind "Capture live packets" and judges its outcome.
///
/// Kept pure so the parts that matter for safety can be tested without administrator rights:
/// * tcpdump drops to the logged-in user (`-Z`) before it opens the output file, so the file is
///   created with the user's rights and no root process ever touches the user-chosen path. That
///   is why there is no `chmod` afterwards: a root `chmod` on a path in a user-writable folder
///   follows a symlink planted there.
/// * Every value that reaches the shell is validated (`CaptureSpec`, user name) or single-quoted (path).
/// * The shell's exit status is tcpdump's own (`wait $pid`), or 0 when it had to be killed at the end of the
///   window or on request. Success needs both status 0 and an output file. Any previous file at the path is removed before launch, so a stale capture
///   is never mistaken for a fresh one.
public enum LiveCapture {
    public static let durationSeconds = 60
    /// How long tcpdump gets to stop by itself before it is killed.
    static let stopGraceSeconds = 2

    public enum CommandError: Error, Equatable, Sendable {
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

    /// The `sh` command line for a capture the user described. It ends after `spec.seconds`, at the packet limit, or
    /// as soon as `stopFile` exists, so stopping it needs no second administrator prompt.
    public static func shellCommand(spec: CaptureSpec, path: String, user: String, stopFile: String,
                                    tool: String = "tcpdump") throws -> String {
        try spec.validate()
        guard isValidUserName(user) else { throw CommandError.invalidUserName }
        var options = "-i \(spec.interface)"
        if spec.maxPackets > 0 { options += " -c \(spec.maxPackets)" }
        if spec.snaplen > 0 { options += " -s \(spec.snaplen)" }
        return script(options: options, path: path, filter: try spec.filterExpression(), user: user,
                      seconds: spec.seconds, stopFile: stopFile, tool: tool)
    }

    /// tcpdump's messages go to the shell's standard output, which `do shell script` hands back to the app. The root
    /// shell writes no file of its own; it only asks whether the stop file exists.
    private static func script(options: String, path: String, filter: String, user: String, seconds: Int,
                               stopFile: String?, tool: String) -> String {
        var command = "\(tool) -q -U -Z \(shellQuoted(user)) \(options) -w \(shellQuoted(path))"
        if !filter.isEmpty { command += " \(shellQuoted(filter))" }
        var wait = "[ $n -lt \(seconds) ] && kill -0 $pid 2>/dev/null"
        if let stopFile { wait += " && [ ! -e \(shellQuoted(stopFile)) ]" }
        // On `-i any` tcpdump can sit on a stop request until another matching packet arrives, which for a closed
        // connection is never. It is then killed; `-U` has already written every packet it saw. A tcpdump that
        // ended before the time was up reports its own status.
        return command + " 2>&1 >/dev/null & pid=$!; n=0; while \(wait); do sleep 1; n=$((n+1)); done;"
            + " kill -TERM $pid 2>/dev/null || { wait $pid; exit $?; };"
            + " sleep \(stopGraceSeconds); kill -KILL $pid 2>/dev/null && { wait $pid 2>/dev/null; exit 0; }; wait $pid"
    }

    /// The "dropped by kernel" counter tcpdump prints when it ends by itself; nil when it was killed first.
    public static func droppedPackets(in output: String) -> Int? {
        for line in output.split(whereSeparator: \.isNewline) where line.hasSuffix("dropped by kernel") {
            return line.split(separator: " ").first.flatMap { Int($0) }
        }
        return nil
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
