import Foundation
import Testing
@testable import EgronCore

@Suite("AI providers") struct AIProviderTests {
    private let chat = ChatCompletion(model: "m", messages: [.init(role: "system", content: "rules"), .init(role: "user", content: "facts")])
    private let url = URL(string: "https://example.invalid/x")!

    private func body(_ provider: AIProvider, key: String = "k") throws -> (URLRequest, [String: Any]) {
        let request = try provider.chatRequest(chat, url: url, key: key, timeout: 1)
        let data = try #require(request.httpBody)
        let object = try JSONSerialization.jsonObject(with: data)
        let json = try #require(object as? [String: Any])
        return (request, json)
    }

    @Test func anthropicGetsItsOwnShapeWithoutTemperature() throws {
        let (request, json) = try body(.anthropic)
        #expect(request.value(forHTTPHeaderField: "Authorization") == "Bearer k")
        #expect(request.value(forHTTPHeaderField: "anthropic-version") == "2026-10-21")
        #expect(json["system"] as? String == "rules" && json["temperature"] == nil && json["max_tokens"] != nil)
        #expect((json["messages"] as? [[String: String]])?.map { $0["role"] } == ["user"])
        #expect(AIProvider.anthropic.replyText(Data(#"{"content":[{"type":"text","text":"hi"}]}"#.utf8)) == "hi")
    }

    @Test func eachProviderSendsOnlyWhatItTakes() throws {
        #expect(try body(.openai).1["max_completion_tokens"] != nil)
        #expect(try body(.openai).1["max_tokens"] == nil && body(.openai).1["temperature"] == nil)
        #expect(Set(try body(.gemini).1.keys) == ["model", "messages"])
        #expect(try body(.custom).1["temperature"] != nil)
    }

    @Test func aKeyGoesOnlyToProvidersThatNeedOne() throws {
        #expect(try body(.custom).0.value(forHTTPHeaderField: "Authorization") == nil)
        #expect(try body(.ollama).0.value(forHTTPHeaderField: "Authorization") == nil)
        for provider in AIProvider.allCases where provider.needsKey {
            #expect(provider.fixedBaseURL?.hasPrefix("https://") == true)
        }
    }

    @Test func modelListsDropTheGeminiPrefix() {
        #expect(AIProvider.modelNames(Data(#"{"data":[{"id":"models/b"},{"id":"a"}]}"#.utf8)) == ["a", "b"])
    }
}
