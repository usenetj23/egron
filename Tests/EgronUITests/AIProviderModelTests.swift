import Foundation
import Testing
@testable import EgronCore
@testable import EgronUI

@MainActor @Suite("AI provider settings") struct AIProviderModelTests {
    private func model() throws -> AppModel { AppModel(store: try Store(location: .memory)) }

    @Test func aHostedProviderNeedsAKeyAndAModel() throws {
        let m = try model()
        m.settings.aiExplanationsEnabled = true
        m.settings.aiProvider = .openai
        #expect(!m.aiConfigured && m.aiLeavesMac)
        m.setAIKey(" secret ", for: .openai)
        #expect(!m.aiConfigured)
        m.setAIModelName("some-model")
        #expect(m.aiConfigured && m.aiKey(for: .openai) == "secret" && m.aiKey(for: .anthropic).isEmpty)
        #expect(m.settings.aiModel.isEmpty, "the custom server keeps its own model")
        let saved = String(decoding: try JSONEncoder().encode(m.settings), as: UTF8.self)
        #expect(!saved.contains("secret"))
        m.setAIKey("", for: .openai)
        #expect(!m.aiConfigured)
    }

    @Test func localProvidersStayOnThisMac() throws {
        let m = try model()
        m.settings.aiProvider = .ollama
        #expect(!m.aiLeavesMac)
        m.settings.aiProvider = .custom
        #expect(!m.aiLeavesMac)
        m.settings.aiEndpointURL = "http://10.0.0.2:8000/v1"
        #expect(m.aiLeavesMac)
    }
}
