import Foundation

/// One MCP server an AI tool on this Mac is set up to use. Read from the tool's own settings file; values of
/// environment variables and headers are never read into it.
public struct MCPServer: Sendable, Hashable, Identifiable {
    public var name: String
    public var client: String
    public var command: String
    public var arguments: [String]
    public var url: String
    public var environmentKeys: [String]
    public var file: String
    /// The project the entry belongs to, when it is not for every project.
    public var project: String?
    public var disabled = false

    public var isRemote: Bool { !url.isEmpty }
    public var host: String? { URLComponents(string: url)?.host }
    public var isLocalURL: Bool { host.map { $0 == "localhost" || IPAddress($0)?.isLoopback == true } ?? false }
    public var launch: String { isRemote ? url : ([command] + arguments).joined(separator: " ") }
    public var id: String { "\(client)|\(project ?? "")|\(name)|\(file)" }

    /// The part of the command line that tells this server's process from others.
    var marker: String {
        let word = arguments.last { !$0.hasPrefix("-") && $0.count > 3 && !$0.contains("***") }
        return word ?? (command as NSString).lastPathComponent
    }

    /// Whether one of these command lines looks like this server.
    public func isRunning(in commands: [String]) -> Bool {
        guard !isRemote, !command.isEmpty else { return false }
        let marker = marker
        // A bare runner name would match every other server started with it.
        guard !["node", "npx", "python", "python3", "uv", "uvx", "docker", "bun", "deno", "sh", "bash"].contains(marker) else { return false }
        return commands.contains { $0.contains(marker) }
    }
}

public enum MCPConfig {
    public static let maximumBytes = 32 * 1_048_576

    /// Settings files of the tools known to use MCP, relative to the home folder.
    public static let locations: [(client: String, path: String)] = [
        ("Claude Code", ".claude.json"),
        ("Claude Code", ".claude/settings.json"),
        ("Claude Desktop", "Library/Application Support/Claude/claude_desktop_config.json"),
        ("Cursor", ".cursor/mcp.json"),
        ("VS Code", "Library/Application Support/Code/User/mcp.json"),
        ("Windsurf", ".codeium/windsurf/mcp_config.json"),
        ("Codex", ".codex/config.toml"),
        ("Gemini CLI", ".gemini/settings.json"),
        ("Zed", ".config/zed/settings.json"),
        ("LM Studio", ".lmstudio/mcp.json"),
    ]

    public static func load(home: URL = FileManager.default.homeDirectoryForCurrentUser) -> [MCPServer] {
        locations.flatMap { location -> [MCPServer] in
            let url = home.appendingPathComponent(location.path)
            guard let size = (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize, size <= maximumBytes,
                  let text = try? String(contentsOf: url, encoding: .utf8) else { return [] }
            return location.path.hasSuffix(".toml")
                ? parse(toml: text, client: location.client, file: url.path)
                : parse(json: text, client: location.client, file: url.path)
        }
    }

    static func parse(json text: String, client: String, file: String) -> [MCPServer] {
        guard let root = try? JSONSerialization.jsonObject(with: Data(plainJSON(text).utf8)) as? [String: Any] else { return [] }
        var out: [MCPServer] = []
        func read(_ object: Any?, project: String?) {
            guard let servers = object as? [String: Any] else { return }
            for (name, value) in servers.sorted(by: { $0.key < $1.key }) {
                guard let entry = value as? [String: Any] else { continue }
                var command = entry["command"] as? String ?? ""
                var arguments = entry["args"] as? [String] ?? []
                // Zed nests the command: {"command": {"path": ..., "args": [...]}}.
                if let nested = entry["command"] as? [String: Any] {
                    command = nested["path"] as? String ?? ""
                    arguments = nested["args"] as? [String] ?? []
                }
                let address = (entry["url"] ?? entry["serverUrl"] ?? entry["httpUrl"]) as? String ?? ""
                guard !command.isEmpty || !address.isEmpty else { continue }
                var server = MCPServer(name: name, client: client, command: SecretRedactor.redact([command])[0],
                                       arguments: SecretRedactor.redact(arguments),
                                       url: address.isEmpty ? "" : SecretRedactor.redactURL(address),
                                       environmentKeys: ((entry["env"] as? [String: Any])?.keys.sorted()) ?? [],
                                       file: file, project: project)
                server.disabled = entry["disabled"] as? Bool ?? (entry["enabled"] as? Bool == false)
                out.append(server)
            }
        }
        read(root["mcpServers"], project: nil)
        read(root["servers"], project: nil)
        read(root["context_servers"], project: nil)
        if let projects = root["projects"] as? [String: Any] {
            for (path, value) in projects.sorted(by: { $0.key < $1.key }) {
                read((value as? [String: Any])?["mcpServers"], project: path)
            }
        }
        return out
    }

    /// Strips comments and trailing commas, which some editors allow in their settings.
    static func plainJSON(_ text: String) -> String {
        var out = [Character](), chars = Array(text), i = 0, quoted = false
        out.reserveCapacity(chars.count)
        while i < chars.count {
            let c = chars[i]
            if quoted {
                out.append(c)
                if c == "\\", i + 1 < chars.count { out.append(chars[i + 1]); i += 2; continue }
                if c == "\"" { quoted = false }
            } else if c == "\"" {
                quoted = true; out.append(c)
            } else if c == "/", i + 1 < chars.count, chars[i + 1] == "/" {
                while i < chars.count, !chars[i].isNewline { i += 1 }
                continue
            } else if c == "/", i + 1 < chars.count, chars[i + 1] == "*" {
                i += 2
                while i + 1 < chars.count, !(chars[i] == "*" && chars[i + 1] == "/") { i += 1 }
                i += 2
                continue
            } else {
                if c == "}" || c == "]", let last = out.lastIndex(where: { !$0.isWhitespace }), out[last] == "," { out.remove(at: last) }
                out.append(c)
            }
            i += 1
        }
        chars = []
        return String(out)
    }

    /// The `[mcp_servers.name]` tables of a Codex config: single line strings and string arrays.
    /// Comments removed, and an array written over several lines joined into one.
    private static func logicalLines(_ toml: String) -> [String] {
        var lines: [String] = [], pending = "", depth = 0
        for raw in toml.split(whereSeparator: \.isNewline) {
            var quote: Character?
            for c in raw {
                if let open = quote {
                    if c == open { quote = nil }
                } else if c == "#" {
                    break
                } else if c == "\"" || c == "'" {
                    quote = c
                } else if c == "[" {
                    depth += 1
                } else if c == "]" {
                    depth -= 1
                }
                pending.append(c)
            }
            if depth > 0 {
                pending.append(" ")
            } else {
                lines.append(pending.trimmingCharacters(in: .whitespaces))
                pending = ""; depth = 0
            }
        }
        return lines
    }

    static func parse(toml text: String, client: String, file: String) -> [MCPServer] {
        var out: [MCPServer] = []
        var current: Int?, inEnvironment = false
        func strings(_ value: String) -> [String] {
            var found: [String] = [], piece = "", quote: Character?
            for c in value {
                if let open = quote {
                    if c == open { found.append(piece); piece = ""; quote = nil } else { piece.append(c) }
                } else if c == "\"" || c == "'" {
                    quote = c
                }
            }
            return found
        }
        for line in logicalLines(text) {
            if line.hasPrefix("[") {
                current = nil; inEnvironment = false
                guard line.hasPrefix("[mcp_servers."), let end = line.firstIndex(of: "]") else { continue }
                var name = String(line[line.index(line.startIndex, offsetBy: 13) ..< end])
                if name.hasSuffix(".env") { name.removeLast(4); inEnvironment = true }
                name = name.trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                if let found = out.firstIndex(where: { $0.name == name }) {
                    current = found
                } else if !inEnvironment {
                    out.append(MCPServer(name: name, client: client, command: "", arguments: [], url: "",
                                         environmentKeys: [], file: file))
                    current = out.count - 1
                }
                continue
            }
            guard let i = current, let equals = line.firstIndex(of: "=") else { continue }
            let key = line[..<equals].trimmingCharacters(in: .whitespaces)
            let value = String(line[line.index(after: equals)...])
            if inEnvironment { out[i].environmentKeys.append(key); continue }
            switch key {
            case "command": out[i].command = SecretRedactor.redact([strings(value).first ?? ""])[0]
            case "args": out[i].arguments = SecretRedactor.redact(strings(value))
            case "url": out[i].url = strings(value).first.map(SecretRedactor.redactURL) ?? ""
            case "enabled": out[i].disabled = value.trimmingCharacters(in: .whitespaces) == "false"
            default: break
            }
        }
        return out.filter { !$0.command.isEmpty || !$0.url.isEmpty }
    }
}
