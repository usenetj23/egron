import Foundation

/// Talks to an OpenAI-compatible chat endpoint — OMLX, Ollama's /v1 shim,
/// llama.cpp server, LM Studio. Only the alert/connection description is
/// sent, and the default address is loopback, so nothing leaves the Mac
/// unless the user points Egron somewhere else on purpose.
public struct ChatCompletion: Sendable, Codable, Equatable {
    public struct Message: Sendable, Codable, Equatable {
        public var role: String
        public var content: String
        public init(role: String, content: String) { self.role = role; self.content = content }
    }

    public var model: String
    public var messages: [Message]
    public var temperature: Double

    public init(model: String, messages: [Message], temperature: Double = 0.2) {
        self.model = model; self.messages = messages; self.temperature = temperature
    }
}

public enum AIRecommendation: String, Sendable, Hashable, CaseIterable, Codable {
    case block, allow, monitor, log, none
    public var label: String {
        switch self {
        case .block: "Block"
        case .allow: "Allow"
        case .monitor: "Monitor"
        case .log: "Log"
        case .none: "No action"
        }
    }
}

public struct AlertExplainer: Sendable {
    public var timeout: TimeInterval = 20

    private let session: URLSession
    public init(session: URLSession = .shared) { self.session = session }

    /// The action the model suggests, parsed from the trailing
    /// `RECOMMENDATION:` line of its reply, so the UI can offer it as a button.
    public static func parseReply(_ raw: String) -> (text: String, recommendation: AIRecommendation?) {
        // Any line break counts: "\r\n" is one Character, so splitting on "\n" alone
        // would keep a CRLF reply in one piece.
        var lines = raw.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline)
        // Markdown emphasis or code around the key (**RECOMMENDATION**: block) hides the
        // "recommendation:" marker, so the marker is looked up with that noise removed.
        func plain(_ line: Substring) -> Substring {
            Substring(line.replacingOccurrences(of: "*", with: "").replacingOccurrences(of: "`", with: ""))
        }
        guard let idx = lines.indices.last(where: {
            plain(lines[$0]).range(of: "recommendation:", options: .caseInsensitive) != nil
        }) else { return (raw, nil) }
        let line = plain(lines[idx])
        let markerRange = range(of: "recommendation:", caseInsensitive: true, in: line)
        guard let markerRange else { return (raw, nil) }
        let value = line[markerRange.upperBound...]
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "*", with: "")
            .replacingOccurrences(of: ".", with: "")
            .replacingOccurrences(of: "'", with: "")
            .replacingOccurrences(of: "\"", with: "")
            .replacingOccurrences(of: "`", with: "")
            .lowercased()
            // Markdown bold around the value (**RECOMMENDATION:** **block**) leaves
            // the closing ** inside the slice — stripping the noise can leave stray
            // edge whitespace, so trim again after the removals.
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard let rec = AIRecommendation(rawValue: value) else { return (raw, nil) }
        lines.remove(at: idx)
        return (lines.joined(separator: "\n").trimmingCharacters(in: .whitespacesAndNewlines), rec)
    }

    private static func range(of needle: String, caseInsensitive: Bool, in haystack: Substring) -> Range<Substring.Index>? {
        haystack.range(of: needle, options: caseInsensitive ? .caseInsensitive : [])
    }

    /// True for loopback hosts only — used to label the setting honestly. A `.local`
    /// name is another machine on the LAN, so it does not count.
    public static func isLoopback(_ baseURL: String) -> Bool {
        guard var host = URL(string: baseURL)?.host?.lowercased() else { return false }
        if host.hasPrefix("[") && host.hasSuffix("]") { host = String(host.dropFirst().dropLast()) }
        if host == "localhost" { return true }
        guard let address = IPAddress(host) else { return false }
        if address.isIPv4 { return address.bytes[0] == 127 }
        return address.bytes == [UInt8](repeating: 0, count: 15) + [1]
    }

    /// Sends the request to the provider and returns the reply text. `baseURL` is used by the custom server only.
    public func complete(_ request: ChatCompletion, baseURL: String, provider: AIProvider = .custom,
                         apiKey: String = "") async throws -> String {
        if provider == .apple {
            return try await AppleOnDeviceModel.complete(
                instructions: request.messages.filter { $0.role == "system" }.map(\.content).joined(separator: "\n"),
                prompt: request.messages.filter { $0.role != "system" }.map(\.content).joined(separator: "\n"))
        }
        let url = try Self.endpoint(provider == .anthropic ? "messages" : "chat/completions",
                                    base: provider.fixedBaseURL ?? baseURL)
        let httpRequest = try provider.chatRequest(request, url: url, key: apiKey, timeout: timeout)
        let (data, response) = try await session.data(for: httpRequest, delegate: NoRedirects())
        try Self.check(response)
        let text = provider.replyText(data)
        guard !text.isEmpty else {
            throw URLError(.badServerResponse, userInfo: [NSLocalizedDescriptionKey: "The model returned no text."])
        }
        return text
    }

    /// The models the provider offers for this key.
    public func models(provider: AIProvider, baseURL: String, apiKey: String = "") async throws -> [String] {
        guard provider != .apple else { return [] }
        var url = try Self.endpoint("models", base: provider.fixedBaseURL ?? baseURL)
        if provider == .anthropic { url.append(queryItems: [URLQueryItem(name: "limit", value: "1000")]) }
        var request = URLRequest(url: url, timeoutInterval: timeout)
        provider.authorize(&request, key: apiKey)
        let (data, response) = try await session.data(for: request, delegate: NoRedirects())
        try Self.check(response)
        return AIProvider.modelNames(data)
    }

    /// The OpenAI convention puts the API under /v1; an address with or without it, or already ending in the
    /// operation, all work.
    private static func endpoint(_ operation: String, base: String) throws -> URL {
        let invalid = URLError(.unsupportedURL, userInfo: [NSLocalizedDescriptionKey: "That model address is not a valid URL."])
        guard var components = URLComponents(string: base.trimmingCharacters(in: .whitespacesAndNewlines)) else { throw invalid }
        var path = components.path
        while path.hasSuffix("/") { path.removeLast() }
        if path.hasSuffix("/chat/completions") { path.removeLast("/chat/completions".count) }
        components.path = (path.isEmpty ? "/v1" : path) + "/" + operation
        guard let url = components.url else { throw invalid }
        return url
    }

    private static func check(_ response: URLResponse) throws {
        let code = (response as? HTTPURLResponse)?.statusCode ?? -1
        guard (200..<300).contains(code) else {
            let hint = code == 401 || code == 403 ? " (check the API key)" : ""
            throw URLError(.badServerResponse, userInfo: [NSLocalizedDescriptionKey: "The model server failed: HTTP \(code)\(hint)"])
        }
    }

    /// A key must not follow a redirect to another address.
    private final class NoRedirects: NSObject, URLSessionTaskDelegate, Sendable {
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest) async -> URLRequest? { nil }
    }
}
