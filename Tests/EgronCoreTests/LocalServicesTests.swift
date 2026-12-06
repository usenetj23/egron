import Foundation
import Testing
@testable import EgronCore

@Suite("Local services") struct LocalServicesTests {
    private let lsof = """
    p100
    cpython3.11
    f4
    n127.0.0.1:8000
    TST=LISTEN
    f9
    n127.0.0.1:8000->127.0.0.1:50001
    TST=ESTABLISHED
    p200
    cnode
    f7
    n127.0.0.1:50001->127.0.0.1:8000
    TST=ESTABLISHED
    p300
    cControlCenter
    f9
    n*:7000
    TST=LISTEN
    f10
    n*:7000
    TST=LISTEN
    f11
    n192.168.1.5:7000->192.168.1.9:61000
    TST=ESTABLISHED
    """

    private struct Fake: SecurityCommandRunner {
        let outputs: [String: String]
        func run(_ executable: String, _ args: [String]) -> (stdout: String, exitCode: Int32) { (outputs[executable] ?? "", 0) }
    }

    @Test func listenersCarryTheirClientsAndNames() throws {
        let services = LocalServiceScanner.scan(runner: Fake(outputs: [
            "/usr/sbin/lsof": lsof,
            "/bin/ps": "  100 /opt/python3.11 -m omlx serve --api-key abc123\n  300 /System/ControlCenter\n",
        ]))
        #expect(services.map(\.port) == [7000, 8000])
        let airplay = services[0], model = services[1]
        #expect(airplay.name == "AirPlay Receiver" && airplay.kind == .system && airplay.reachableFromNetwork)
        #expect(airplay.addresses == ["*"])
        #expect(airplay.clients.map(\.fromNetwork) == [true] && airplay.clients[0].process == nil)
        #expect(model.name == "oMLX" && model.kind == .model && !model.reachableFromNetwork)
        #expect(model.clients.map(\.process) == ["node"] && model.clients[0].fromNetwork == false)
        #expect(model.command == "/opt/python3.11 -m omlx serve --api-key ***")
    }

    @Test func everySocketIsListedWithItsProtocolAndState() {
        let output = "p5\ncidentityservicesd\nf1\ntIPv4\nPUDP\nn*:*\nf2\ntIPv6\nPTCP\nn[fe80::1]:5000->[fe80::2]:6000\nTST=CLOSE_WAIT\n"
        let sockets = LocalServiceScanner.parseSockets(output)
        #expect(sockets.map(\.transport) == ["UDP", "TCP"])
        #expect(sockets[0].localPort == 0 && sockets[0].localAddress == "*" && sockets[0].state.isEmpty)
        #expect(sockets[1].isIPv6 && sockets[1].remoteAddress == "fe80::2" && sockets[1].stateTitle == "Close Wait")
        #expect(LocalServiceScanner.services(from: sockets).isEmpty)
    }

    @Test(arguments: [
        ("run --token abc", "run --token ***"),
        ("API_KEY=abc serve", "API_KEY=*** serve"),
        ("x sk-abcdef", "x ***"),
        ("x https://user:pw@host.example/mcp?key=1", "x https://host.example/mcp"),
        ("x https://host.example/s/abcd1234abcd1234abcd1234abcd/mcp", "x https://host.example/s/***/mcp"),
        ("npx -y @modelcontextprotocol/server-filesystem /Users/me/projects", "npx -y @modelcontextprotocol/server-filesystem /Users/me/projects"),
    ])
    func secretsAreMasked(_ input: String, _ expected: String) {
        #expect(SecretRedactor.redact(input) == expected)
    }

    @Test func readsMCPServersWithoutTheirSecrets() {
        let json = """
        { // editors allow comments
          "mcpServers": {
            "files": {"command": "npx", "args": ["-y", "server-files", "--api-key", "hunter2"], "env": {"TOKEN": "hunter2"}},
            "web": {"url": "https://mcp.example.com/sse?token=hunter2", "headers": {"Authorization": "hunter2"}},
          },
          "projects": {"/p": {"mcpServers": {"local": {"command": "/bin/tool"}}}}
        }
        """
        let servers = MCPConfig.parse(json: json, client: "Claude Code", file: "f")
        #expect(servers.map(\.name) == ["files", "web", "local"])
        #expect(servers[0].environmentKeys == ["TOKEN"] && servers[2].project == "/p")
        #expect(servers[1].isRemote && servers[1].host == "mcp.example.com" && !servers[1].isLocalURL)
        #expect(!"\(servers)".contains("hunter2"))
        #expect(servers[0].isRunning(in: ["node /x/server-files --stdio"]))
        #expect(!servers[0].isRunning(in: ["node other"]))
    }

    @Test func readsCodexTables() {
        let toml = """
        model = "x"
        [mcp_servers.docs]
        command = "uvx"
        args = ["docs-server", "--token", "hunter2"] # comment
        [mcp_servers.docs.env]
        KEY = "hunter2"
        [mcp_servers."remote"]
        url = "http://127.0.0.1:9000/mcp"
        """
        let servers = MCPConfig.parse(toml: toml, client: "Codex", file: "f")
        #expect(servers.map(\.name) == ["docs", "remote"])
        #expect(servers[0].environmentKeys == ["KEY"] && servers[0].arguments == ["docs-server", "--token", "***"])
        #expect(servers[1].isLocalURL)
        #expect(!"\(servers)".contains("hunter2"))
    }

    @Test func readsAnArraySpreadOverSeveralLines() {
        let toml = """
        [mcp_servers.files]
        command = "npx"
        args = [
          "-y",  # a comment with ] in it
          "files-server",
          "--root=[x]",
          "--token", "hunter2",
        ]
        enabled = false
        """
        let servers = MCPConfig.parse(toml: toml, client: "Codex", file: "f")
        #expect(servers.first?.arguments == ["-y", "files-server", "--root=[x]", "--token", "***"])
        #expect(servers.first?.disabled == true)
    }
}

@Suite("Local model probe") struct LocalModelProbeTests {
    @Test func readsTheModelList() {
        let body = Data(#"{"object":"list","data":[{"id":"qwen"},{"id":"llama"}]}"#.utf8)
        #expect(LocalModelProbe.answer(status: 200, data: body) == .models(["qwen", "llama"]))
        #expect(LocalModelProbe.answer(status: 401, data: Data()) == .needsKey)
        #expect(LocalModelProbe.answer(status: 200, data: Data("<html>".utf8)) == .notAModelServer)
        #expect(LocalModelProbe.answer(status: 404, data: body) == .notAModelServer)
    }
}
