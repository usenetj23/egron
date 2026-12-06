import Foundation

/// A program waiting for connections on this Mac, and who is connected to it right now.
public struct LocalService: Sendable, Hashable, Identifiable {
    public struct Client: Sendable, Hashable, Identifiable {
        /// Remote address and port.
        public var address: String
        public var port: UInt16
        /// The program on the other end, known only when it runs on this Mac under the same user.
        public var process: String?
        public var pid: Int32?
        public var fromNetwork: Bool
        public var id: String { "\(address)|\(port)" }
        public var label: String { process ?? address }
    }

    public var pid: Int32
    public var process: String
    public var port: UInt16
    /// The addresses it is bound to; `*` means every interface.
    public var addresses: [String]
    public var command = ""
    public var name = ""
    public var kind = LocalServiceCatalog.Kind.other
    public var clients: [Client] = []
    public var id: String { "\(pid)|\(port)" }

    /// Bound to something other machines can reach.
    public var reachableFromNetwork: Bool {
        addresses.contains { address in
            guard address != "*" else { return true }
            return !(IPAddress(address)?.isLoopback ?? (address == "localhost"))
        }
    }
}

public enum LocalServiceCatalog {
    public enum Kind: String, Sendable, CaseIterable, Hashable {
        case model = "AI model server", ai = "AI tool", database = "Database", development = "Development", system = "macOS", other = "Other"
    }

    private static let known: [(needle: String, name: String, kind: Kind)] = [
        ("omlx", "oMLX", .model), ("splash", "Splash", .model), ("ollama", "Ollama", .model),
        ("lm studio", "LM Studio", .model), ("lmstudio", "LM Studio", .model), ("llama-server", "llama.cpp server", .model),
        ("llama.cpp", "llama.cpp server", .model), ("mlx_lm", "MLX LM server", .model), ("mlx-lm", "MLX LM server", .model),
        ("vllm", "vLLM", .model), ("litellm", "LiteLLM", .model), ("open-webui", "Open WebUI", .ai), ("comfyui", "ComfyUI", .ai),
        ("mcp", "MCP server", .ai), ("jupyter", "Jupyter", .development), ("postgres", "PostgreSQL", .database),
        ("redis-server", "Redis", .database), ("mongod", "MongoDB", .database), ("mysqld", "MySQL", .database),
        ("com.docker", "Docker", .development), ("vite", "Vite", .development), ("node_modules/.bin/next", "Next.js", .development),
    ]

    private static let system: [String: String] = [
        "ControlCenter": "AirPlay Receiver", "rapportd": "Handoff and Continuity", "ARDAgent": "Remote Management",
        "mediasharingd": "Media Sharing", "sshd": "Remote Login", "screensharingd": "Screen Sharing",
    ]

    public static func identify(process: String, command: String) -> (name: String, kind: Kind) {
        if let name = system[process] { return (name, .system) }
        let text = "\(process) \(command)".lowercased()
        if let hit = known.first(where: { text.contains($0.needle) }) { return (hit.name, hit.kind) }
        return (process, .other)
    }
}

/// One TCP or UDP socket of a program on this Mac.
public struct LocalSocket: Sendable, Hashable, Identifiable {
    public var pid: Int32
    public var process: String
    /// `TCP` or `UDP`.
    public var transport: String
    public var isIPv6: Bool
    /// `*` means every interface.
    public var localAddress: String
    /// 0 when no port is bound yet.
    public var localPort: UInt16
    public var remoteAddress: String?
    public var remotePort: UInt16?
    /// The TCP state as `lsof` names it; empty for UDP.
    public var state: String
    /// Tells apart sockets that are otherwise the same.
    public var id: String

    public var isListening: Bool { state == "LISTEN" }
    /// Both ends on this Mac, or bound to loopback only.
    public var isLoopback: Bool { IPAddress(remoteAddress ?? localAddress)?.isLoopback ?? false }

    public var stateTitle: String {
        state.split(separator: "_").map { $0.capitalized }.joined(separator: " ")
    }
}

/// Reads `lsof` and `ps` output. Without administrator rights only this user's programs are listed.
public enum LocalServiceScanner {
    static let lsof = "/usr/sbin/lsof"
    static let ps = "/bin/ps"
    static let lsofArguments = ["+c", "0", "-nP", "-iTCP", "-iUDP", "-FpcPtnT"]

    public static func sockets(runner: SecurityCommandRunner = SystemSecurityCommandRunner()) -> [LocalSocket] {
        parseSockets(runner.run(lsof, lsofArguments).stdout)
    }

    /// The listening ports among `sockets`, named and with their clients.
    public static func scan(runner: SecurityCommandRunner = SystemSecurityCommandRunner(),
                            sockets: [LocalSocket]? = nil) -> [LocalService] {
        var services = services(from: sockets ?? self.sockets(runner: runner))
        guard !services.isEmpty else { return [] }
        let pids = Set(services.map(\.pid)).sorted().map(String.init).joined(separator: ",")
        let commands = parseProcesses(runner.run(ps, ["-ww", "-o", "pid=,command=", "-p", pids]).stdout)
        for i in services.indices {
            let command = commands[services[i].pid] ?? ""
            let identity = LocalServiceCatalog.identify(process: services[i].process, command: command)
            services[i].command = SecretRedactor.redact(command)
            services[i].name = identity.name
            services[i].kind = identity.kind
        }
        return services
    }

    /// Every command line on this Mac, only for telling which configured servers run. Never shown or stored.
    public static func runningCommands(runner: SecurityCommandRunner = SystemSecurityCommandRunner()) -> [String] {
        runner.run(ps, ["-axww", "-o", "command="]).stdout.split(whereSeparator: \.isNewline).map { SecretRedactor.redact(String($0)) }
    }

    static func parseProcesses(_ output: String) -> [Int32: String] {
        var out: [Int32: String] = [:]
        for line in output.split(whereSeparator: \.isNewline) {
            let parts = line.trimmingCharacters(in: .whitespaces).split(separator: " ", maxSplits: 1)
            if parts.count == 2, let pid = Int32(parts[0]) { out[pid] = String(parts[1]) }
        }
        return out
    }

    /// Field output: `p` pid, `c` command, `f` descriptor, `t` family, `P` protocol, `n` name, `TST=` state.
    static func parseSockets(_ output: String) -> [LocalSocket] {
        var sockets: [LocalSocket] = []
        var pid: Int32 = 0, process = "", descriptor = "", name = "", state = "", transport = "TCP", family = "IPv4"
        func flush() {
            defer { name = ""; state = "" }
            guard !name.isEmpty else { return }
            let sides = name.components(separatedBy: "->")
            guard let local = endpoint(sides[0]) else { return }
            let peer = sides.count == 2 ? endpoint(sides[1]) : nil
            sockets.append(LocalSocket(pid: pid, process: process, transport: transport, isIPv6: family == "IPv6",
                                       localAddress: local.0, localPort: local.1, remoteAddress: peer?.0, remotePort: peer?.1,
                                       state: state, id: "\(pid)|\(descriptor)|\(transport)|\(name)"))
        }
        for line in output.split(whereSeparator: \.isNewline) {
            let value = String(line.dropFirst())
            switch line.first {
            case "p": flush(); pid = Int32(value) ?? 0
            case "c": process = value.replacingOccurrences(of: "\\x20", with: " ")
            case "f": flush(); descriptor = value; transport = "TCP"; family = "IPv4"
            case "t": family = value
            case "P": transport = value
            case "n": name = value
            case "T": if value.hasPrefix("ST=") { state = String(value.dropFirst(3)) }
            default: break
            }
        }
        flush()
        return sockets
    }

    static func services(from sockets: [LocalSocket]) -> [LocalService] {
        var services: [String: LocalService] = [:]
        var order: [String] = []
        for socket in sockets where socket.isListening {
            let key = "\(socket.pid)|\(socket.localPort)"
            if services[key] == nil {
                order.append(key)
                services[key] = LocalService(pid: socket.pid, process: socket.process, port: socket.localPort, addresses: [])
            }
            if services[key]?.addresses.contains(socket.localAddress) == false { services[key]?.addresses.append(socket.localAddress) }
        }
        let connected = sockets.filter { $0.transport == "TCP" && !$0.isListening && $0.remoteAddress != nil }
        for socket in connected {
            let key = "\(socket.pid)|\(socket.localPort)"
            guard services[key] != nil, let address = socket.remoteAddress, let port = socket.remotePort else { continue }
            // The other end, when it is a socket on this Mac too.
            let other = connected.first {
                $0.localAddress == address && $0.localPort == port && $0.remotePort == socket.localPort
            }
            let loopback = IPAddress(address)?.isLoopback ?? false
            let client = LocalService.Client(address: address, port: port, process: other?.process, pid: other?.pid,
                                             fromNetwork: !loopback && other == nil)
            if services[key]?.clients.contains(where: { $0.id == client.id }) == false { services[key]?.clients.append(client) }
        }
        return order.compactMap { services[$0] }.sorted { ($0.port, $0.pid) < ($1.port, $1.pid) }
    }

    private static func endpoint(_ text: String) -> (String, UInt16)? {
        guard let colon = text.lastIndex(of: ":") else { return nil }
        let digits = text[text.index(after: colon)...]
        guard let port = digits == "*" ? 0 : UInt16(digits) else { return nil }
        let host = text[..<colon].trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        return host.isEmpty ? nil : (host, port)
    }
}

/// Keeps keys and tokens out of anything shown on screen.
public enum SecretRedactor {
    private static let words = ["key", "token", "secret", "password", "passwd", "authorization", "bearer", "cookie", "credential", "auth"]
    private static let prefixes = ["sk-", "sk_", "ghp_", "gho_", "github_pat_", "xoxb-", "xoxp-", "hf_", "AIza", "AKIA", "eyJ", "ctx7sk"]

    public static func redact(_ command: String) -> String {
        redact(command.split(separator: " ").map(String.init)).joined(separator: " ")
    }

    public static func redact(_ arguments: [String]) -> [String] {
        var maskNext = false
        return arguments.map { argument in
            if maskNext { maskNext = false; return "***" }
            if argument.contains("://") { return redactURL(argument) }
            let lower = argument.lowercased()
            if let equals = argument.firstIndex(of: "="), words.contains(where: { lower[..<equals].contains($0) }) {
                return "\(argument[..<equals])=***"
            }
            if argument.hasPrefix("-"), words.contains(where: lower.contains) { maskNext = true; return argument }
            if lower.hasPrefix("authorization:") || lower == "bearer" { maskNext = true; return argument }
            if prefixes.contains(where: argument.hasPrefix) || looksRandom(argument) { return "***" }
            return argument
        }
    }

    /// Scheme, host, port and path only: user names, passwords and query strings carry keys.
    public static func redactURL(_ text: String) -> String {
        guard var parts = URLComponents(string: text), parts.host != nil else { return "***" }
        parts.user = nil; parts.password = nil; parts.query = nil; parts.fragment = nil
        let path = parts.path.split(separator: "/", omittingEmptySubsequences: false)
            .map { looksRandom(String($0)) ? "***" : String($0) }.joined(separator: "/")
        parts.path = path
        return parts.string ?? "***"
    }

    private static func looksRandom(_ text: String) -> Bool {
        text.count >= 24 && !text.contains("/") && !text.contains(".")
            && text.contains(where: \.isNumber) && text.contains(where: \.isLetter)
            && text.allSatisfy { $0.isLetter || $0.isNumber || "-_+=".contains($0) }
            && text.filter { $0 == "-" || $0 == "_" }.count < 4
    }
}
