import Foundation
import Testing
@testable import EgronCore

/// URLProtocol double so verdict parsing is tested without a network.
final class IntelTestTransport: URLProtocol {
    nonisolated(unsafe) static var reply: (status: Int, body: Data) = (200, Data())
    nonisolated(unsafe) static var seen: [String] = []

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        Self.seen.append(request.url?.absoluteString ?? "")
        let response = HTTPURLResponse(url: request.url!, statusCode: Self.reply.status, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Self.reply.body)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}

    static func session() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [IntelTestTransport.self]
        return URLSession(configuration: config)
    }
}

@Suite(.serialized)
struct ThreatIntelTests {
    @Test("AbuseIPDB confidence drives the verdict")
    func abuseipdb() async {
        IntelTestTransport.reply = (200, Data(#"{"data":{"abuseConfidenceScore":80,"totalReports":12}}"#.utf8))
        let verdict = await ThreatIntelFetcher(session: IntelTestTransport.session())
            .check(ip: "1.2.3.4", provider: .abuseipdb, apiKey: "k")
        #expect(verdict.status == .malicious)
        #expect(verdict.score == 80)
    }

    @Test("OTX pulse count drives the verdict")
    func otx() async {
        IntelTestTransport.reply = (200, Data(#"{"pulse_info":{"count":1,"pulses":[{"name":"C2 feed"}]}}"#.utf8))
        let verdict = await ThreatIntelFetcher(session: IntelTestTransport.session())
            .check(ip: "1.2.3.4", provider: .otx, apiKey: "k")
        #expect(verdict.status == .suspicious)
        #expect(verdict.detail.contains("C2 feed"))
    }

    @Test("VirusTotal engine hits drive the verdict")
    func virustotal() async {
        IntelTestTransport.reply = (200, Data(#"{"data":{"attributes":{"last_analysis_stats":{"malicious":4,"suspicious":1}}}}"#.utf8))
        let verdict = await ThreatIntelFetcher(session: IntelTestTransport.session())
            .check(ip: "1.2.3.4", provider: .virustotal, apiKey: "k")
        #expect(verdict.status == .malicious)
    }

    @Test("OpenCTI: indicators above score 50 are malicious, none is clean")
    func opencti() async {
        let hot = Data(#"{"data":{"stixCoreObjects":{"edges":[{"node":{"id":"1","name":"Malware C2","x_opencti_score":75}}]}}}"#.utf8)
        IntelTestTransport.seen = []
        IntelTestTransport.reply = (200, hot)
        let verdict = await ThreatIntelFetcher(session: IntelTestTransport.session())
            .check(ip: "1.2.3.4", provider: .opencti, apiKey: "token", baseURL: "http://opencti.local:8080/")
        #expect(verdict.status == .malicious)
        #expect(verdict.detail.contains("Malware C2"))

        IntelTestTransport.reply = (200, Data(#"{"data":{"stixCoreObjects":{"edges":[]}}}"#.utf8))
        let clean = await ThreatIntelFetcher(session: IntelTestTransport.session())
            .check(ip: "1.2.3.4", provider: .opencti, apiKey: "token", baseURL: "http://opencti.local:8080")
        #expect(clean.status == .clean)
        // The GraphQL endpoint is reached at <base>/graphql without a double slash.
        #expect(IntelTestTransport.seen.last == "http://opencti.local:8080/graphql")
    }

    @Test("A rejected key surfaces as an error verdict, not a crash")
    func rejectedKey() async {
        IntelTestTransport.reply = (401, Data())
        let verdict = await ThreatIntelFetcher(session: IntelTestTransport.session())
            .check(ip: "1.2.3.4", provider: .abuseipdb, apiKey: "bad")
        #expect(verdict.status == .error)
        #expect(verdict.detail.contains("rejected"))
    }
}

@Suite("Traffic graph layout")
struct TrafficGraphLayoutTests {
    @Test("LAN nodes settle inside the remote ring and every id is placed")
    func lanes() {
        let layout = TrafficGraphLayout(size: CGSize(width: 800, height: 600))
        let items = [
            GraphItem(id: "me", lane: .center, weight: 1_000_000),
            GraphItem(id: "nas", lane: .lan, weight: 500),
            GraphItem(id: "printer", lane: .lan, weight: 10),
            GraphItem(id: "evil.example", lane: .remote, weight: 9_000_000),
            GraphItem(id: "cdn.example", lane: .remote, weight: 400_000),
        ]
        layout.setItems(items)
        for _ in 0..<80 { layout.step() }
        let placed = layout.placements()
        #expect(placed.count == items.count)
        let center = CGPoint(x: 400, y: 300)
        func distance(_ id: String) -> CGFloat {
            guard let p = placed.first(where: { $0.item.id == id })?.position else { return .greatestFiniteMagnitude }
            return hypot(p.x - center.x, p.y - center.y)
        }
        #expect(distance("me") < 1)
        #expect(distance("nas") < distance("evil.example"))
        #expect(distance("printer") < distance("cdn.example"))
    }

    @Test("Nodes never collapse onto each other")
    func repulsion() {
        let layout = TrafficGraphLayout(size: CGSize(width: 200, height: 200))
        let items = (1...12).map { GraphItem(id: "h\($0).example", lane: .remote, weight: UInt64($0 * 1000)) }
        layout.setItems(items)
        for _ in 0..<120 { layout.step() }
        let points = layout.placements().map(\.position)
        for (i, a) in points.enumerated() {
            for b in points.dropFirst(i + 1) {
                #expect(hypot(a.x - b.x, a.y - b.y) > 1)
            }
        }
    }

    @Test("Layout is deterministic for the same input")
    func deterministic() {
        func settle() -> [CGPoint] {
            let layout = TrafficGraphLayout(size: CGSize(width: 900, height: 700))
            layout.setItems([GraphItem(id: "a", lane: .remote, weight: 10), GraphItem(id: "b", lane: .lan, weight: 20)])
            for _ in 0..<50 { layout.step() }
            return layout.placements().map(\.position)
        }
        #expect(settle() == settle())
    }
}

final class ChatTestTransport: URLProtocol {
    nonisolated(unsafe) static var seen: [String] = []

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        Self.seen.append(request.url?.absoluteString ?? "")
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(#"{"choices":[{"message":{"content":"ok"}}]}"#.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}

    static func session() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [ChatTestTransport.self]
        return URLSession(configuration: config)
    }
}

@Suite(.serialized)
struct AlertExplanationTests {
    @Test("Bare host, /v1 and full-path base URLs all resolve to chat/completions")
    func urls() async {
        func asked(_ base: String) async -> String? {
            let explainer = AlertExplainer(session: ChatTestTransport.session())
            let reply = try? await explainer.complete(ChatCompletion(model: "m", messages: [.init(role: "user", content: "hi")]),
                                                      baseURL: base)
            #expect(reply == "ok")
            return ChatTestTransport.seen.last
        }
        #expect(await asked("http://127.0.0.1:8000") == "http://127.0.0.1:8000/v1/chat/completions")
        #expect(await asked("http://127.0.0.1:8000/v1") == "http://127.0.0.1:8000/v1/chat/completions")
        #expect(await asked("http://127.0.0.1:8000/v1/chat/completions") == "http://127.0.0.1:8000/v1/chat/completions")
    }

    @Test("Loopback detection labels endpoints honestly")
    func loopback() {
        #expect(AlertExplainer.isLoopback("http://127.0.0.1:8000/v1"))
        #expect(AlertExplainer.isLoopback("http://localhost:11434/v1"))
        #expect(!AlertExplainer.isLoopback("https://api.openai.com/v1"))
    }

    @Test("parseReply splits the trailing RECOMMENDATION line off the explanation")
    func parseRecommendation() {
        let raw = """
        The host looks benign — it is a Google reverse-DNS name.
        Watch it for a day.
        RECOMMENDATION: monitor
        """
        let (text, rec) = AlertExplainer.parseReply(raw)
        #expect(rec == .monitor)
        #expect(!text.contains("RECOMMENDATION"))
        #expect(text.contains("Google reverse-DNS"))
    }

    @Test("parseReply tolerates markdown noise, case and unknown values")
    func parseNoise() {
        let (_, rec) = AlertExplainer.parseReply("All good.\n**Recommendation:** **Block**")
        #expect(rec == .block)
        #expect(AlertExplainer.parseReply("No line here.").1 == nil)
        #expect(AlertExplainer.parseReply("RECOMMENDATION: delete-everything").1 == nil)
    }

    @Test("parseReply reads an emphasised or code-formatted key")
    func parseEmphasisedKey() {
        let bold = AlertExplainer.parseReply("Looks risky.\n**RECOMMENDATION**: block")
        #expect(bold.recommendation == .block)
        #expect(bold.text == "Looks risky.")
        let code = AlertExplainer.parseReply("Looks fine.\n`RECOMMENDATION`: `log`")
        #expect(code.recommendation == .log)
        #expect(code.text == "Looks fine.")
    }

    @Test("parseReply splits CRLF replies without losing the explanation")
    func parseCRLF() {
        let (text, rec) = AlertExplainer.parseReply("Looks risky.\r\nCheck the app.\r\nRECOMMENDATION: block\r\n")
        #expect(rec == .block)
        #expect(text == "Looks risky.\nCheck the app.")
    }
}
