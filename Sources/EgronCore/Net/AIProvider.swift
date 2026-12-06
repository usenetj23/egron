import Foundation
#if canImport(FoundationModels)
import FoundationModels
#endif

/// Who answers when the user asks for an explanation.
public enum AIProvider: String, Codable, Sendable, CaseIterable, Hashable {
    /// An OpenAI compatible server at the address the user typed: oMLX, Splash, LM Studio, llama.cpp.
    case custom
    case apple, ollama, openai, anthropic, gemini, openrouter

    public var title: String {
        switch self {
        case .custom: "OpenAI compatible server"
        case .apple: "Apple on-device model"
        case .ollama: "Ollama"
        case .openai: "OpenAI"
        case .anthropic: "Anthropic"
        case .gemini: "Google Gemini"
        case .openrouter: "OpenRouter"
        }
    }

    /// Fixed for the hosted services, so a key can only ever go to the company that issued it.
    public var fixedBaseURL: String? {
        switch self {
        case .custom, .apple: nil
        case .ollama: "http://127.0.0.1:11434/v1"
        case .openai: "https://api.openai.com/v1"
        case .anthropic: "https://api.anthropic.com/v1"
        case .gemini: "https://generativelanguage.googleapis.com/v1beta/openai"
        case .openrouter: "https://openrouter.ai/api/v1"
        }
    }

    public var needsKey: Bool {
        switch self {
        case .openai, .anthropic, .gemini, .openrouter: true
        case .custom, .apple, .ollama: false
        }
    }

    static let anthropicVersion = "2026-10-21"
    static let maximumReplyTokens = 600

    /// The chat request in this provider's shape.
    func chatRequest(_ request: ChatCompletion, url: URL, key: String, timeout: TimeInterval) throws -> URLRequest {
        var http = URLRequest(url: url, timeoutInterval: timeout)
        http.httpMethod = "POST"
        http.setValue("application/json", forHTTPHeaderField: "Content-Type")
        authorize(&http, key: key)
        let turns = request.messages.filter { $0.role != "system" }.map { ["role": $0.role, "content": $0.content] }
        var body: [String: Any] = ["model": request.model]
        switch self {
        case .anthropic:
            body["system"] = request.messages.filter { $0.role == "system" }.map(\.content).joined(separator: "\n")
            body["messages"] = turns
            body["max_tokens"] = Self.maximumReplyTokens
        default:
            body["messages"] = request.messages.map { ["role": $0.role, "content": $0.content] }
            // Hosted services differ in which sampling settings they still take, so they get none.
            switch self {
            case .custom, .ollama:
                body["temperature"] = request.temperature
                body["max_tokens"] = Self.maximumReplyTokens
            case .openai:
                // Counts reasoning too, so the ceiling is higher than for a plain reply.
                body["max_completion_tokens"] = Self.maximumReplyTokens * 4
            default:
                break
            }
        }
        http.httpBody = try JSONSerialization.data(withJSONObject: body)
        return http
    }

    func authorize(_ request: inout URLRequest, key: String) {
        if self == .anthropic { request.setValue(Self.anthropicVersion, forHTTPHeaderField: "anthropic-version") }
        if needsKey, !key.isEmpty { request.setValue("Bearer \(key)", forHTTPHeaderField: "Authorization") }
    }

    func replyText(_ data: Data) -> String {
        let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        if self == .anthropic {
            let blocks = root?["content"] as? [[String: Any]] ?? []
            return blocks.filter { $0["type"] as? String == "text" }.compactMap { $0["text"] as? String }
                .joined(separator: "\n").trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let message = (root?["choices"] as? [[String: Any]])?.first?["message"] as? [String: Any]
        let content = (message?["content"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        // Reasoning servers (oMLX and friends) sometimes fill only the reasoning field.
        return content.isEmpty ? (message?["reasoning_content"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines) : content
    }

    static func modelNames(_ data: Data) -> [String] {
        let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        let list = root?["data"] as? [[String: Any]] ?? []
        // Gemini prefixes its ids with "models/", which the chat request does not want.
        return list.compactMap { ($0["id"] as? String).map { $0.hasPrefix("models/") ? String($0.dropFirst(7)) : $0 } }.sorted()
    }
}

/// The language model that ships with Apple Intelligence. It runs on this Mac and needs no key.
public enum AppleOnDeviceModel {
    /// Longer prompts do not fit its context window.
    static let maximumPromptCharacters = 8_000

    /// Nil when it can be used, otherwise why not.
    public static var unavailableReason: String? {
        #if canImport(FoundationModels)
        if #available(macOS 26, *) {
            switch SystemLanguageModel.default.availability {
            case .available: return nil
            case .unavailable(.deviceNotEligible): return "This Mac does not support Apple Intelligence."
            case .unavailable(.appleIntelligenceNotEnabled): return "Turn on Apple Intelligence in System Settings."
            case .unavailable(.modelNotReady): return "The model is not ready yet. It may still be downloading."
            default: return "The model is not available."
            }
        }
        #endif
        return "Needs macOS 26 or later."
    }

    public static func complete(instructions: String, prompt: String) async throws -> String {
        #if canImport(FoundationModels)
        if #available(macOS 26, *), unavailableReason == nil {
            // Facts from the network go into the prompt, never into the instructions.
            let session = LanguageModelSession(instructions: instructions)
            return try await session.respond(to: String(prompt.prefix(maximumPromptCharacters))).content
        }
        #endif
        throw URLError(.unsupportedURL, userInfo: [NSLocalizedDescriptionKey: unavailableReason ?? "The model is not available."])
    }
}
