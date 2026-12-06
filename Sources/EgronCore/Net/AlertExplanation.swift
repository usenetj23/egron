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

    /// Sends `request` to `<base>/chat/completions` and returns the reply text.
    public func complete(_ request: ChatCompletion, baseURL: String) async throws -> String {
        let trimmed = baseURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard var components = URLComponents(string: trimmed) else {
            throw URLError(.unsupportedURL, userInfo: [NSLocalizedDescriptionKey: "That model address is not a valid URL."])
        }
        // The OpenAI convention puts the API under /v1; accept both forms.
        var path = components.path
        while path.hasSuffix("/") { path.removeLast() }
        if path.isEmpty { components.path = "/v1/chat/completions" }
        else if path.hasSuffix("/chat/completions") {}
        else { components.path = path + "/chat/completions" }
        guard let url = components.url else {
            throw URLError(.unsupportedURL, userInfo: [NSLocalizedDescriptionKey: "That model address is not a valid URL."])
        }
        var httpRequest = URLRequest(url: url, timeoutInterval: timeout)
        httpRequest.httpMethod = "POST"
        httpRequest.setValue("application/json", forHTTPHeaderField: "Content-Type")
        httpRequest.httpBody = try JSONSerialization.data(withJSONObject: [
            "model": request.model,
            "messages": request.messages.map { ["role": $0.role, "content": $0.content] },
            "temperature": request.temperature,
            "max_tokens": 600,
        ])
        let (data, response) = try await session.data(for: httpRequest)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            let code = (response as? HTTPURLResponse)?.statusCode ?? -1
            throw URLError(.badServerResponse, userInfo: [NSLocalizedDescriptionKey: "The model server failed: HTTP \(code)"])
        }
        let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        let choices = root?["choices"] as? [[String: Any]] ?? []
        let message = choices.first?["message"] as? [String: Any]
        let content = message?["content"] as? String
        // Reasoning servers (oMLX and friends) sometimes fill only the reasoning field.
        let text = ((content ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    ? (message?["reasoning_content"] as? String) ?? ""
                    : content ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else {
            throw URLError(.badServerResponse, userInfo: [NSLocalizedDescriptionKey: "The model returned no text."])
        }
        return text
    }
}
