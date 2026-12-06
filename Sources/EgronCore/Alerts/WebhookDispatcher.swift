//
//  WebhookDispatcher.swift
//  EgronCore
//
//  Outbound alert webhooks for Discord, Slack and Telegram.
//
//  One generic JSON POST reaches Discord and Slack as-is: both platforms read a
//  plain `content`/`text` string field, so the payload carries both keys plus
//  structured detail for anything that can parse JSON. Telegram's bot API is the
//  exception — it wants a GET with query parameters — so a Telegram bot URL is
//  detected and routed through `sendMessage` with a configured chat id.
//
//  Delivery is fire-and-forget: a webhook outage must never stall the security
//  pipeline, so failures are counted and surfaced, never thrown into the caller.
//

import Foundation
import os

/// A rendered webhook message, ready to POST.
public struct WebhookMessage: Sendable, Equatable {
    public var title: String
    public var body: String
    public var severity: String
    public var entity: String
    public var occurredAt: Date

    public init(title: String, body: String, severity: String, entity: String, occurredAt: Date) {
        self.title = title
        self.body = body
        self.severity = severity
        self.entity = entity
        self.occurredAt = occurredAt
    }

    /// The one-line summary every platform shows.
    public var summary: String { "[\(severity)] \(title): \(entity)" }

    /// Generic JSON: Discord reads `content`, Slack reads `text`, everything else
    /// can consume the structured fields.
    public func genericJSON(iso8601: Bool = true) -> [String: Any] {
        let formatter = ISO8601DateFormatter()
        return [
            "content": summary,
            "text": summary,
            "title": title,
            "body": body,
            "severity": severity,
            "entity": entity,
            "timestamp": iso8601 ? formatter.string(from: occurredAt) : String(occurredAt.timeIntervalSince1970),
        ]
    }
}

/// Where the configured URL points.
public enum WebhookTarget: Sendable, Equatable {
    /// Discord / Slack / anything accepting a JSON POST.
    case generic
    /// `https://api.telegram.org/bot<token>/...` — needs a chat id to sendMessage.
    case telegram
}

/// Parses and delivers webhook messages. Stateless apart from the delivery
/// bookkeeping; the URL and chat id come from settings on every call.
public final class WebhookDispatcher: @unchecked Sendable {
    private let session: URLSession
    private let lock = NSLock()
    /// Consecutive failures — the UI shows this instead of silently dropping alerts.
    private var _consecutiveFailures = 0
    private var _lastError: String?

    public init(session: URLSession = .shared) {
        self.session = session
    }

    public var consecutiveFailures: Int { lock.lock(); defer { lock.unlock() }; return _consecutiveFailures }
    public var lastError: String? { lock.lock(); defer { lock.unlock() }; return _lastError }

    public static func target(for url: String) -> WebhookTarget? {
        let trimmed = url.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let parsed = URL(string: trimmed),
              let scheme = parsed.scheme, scheme.hasPrefix("http") else { return nil }
        return trimmed.contains("api.telegram.org") ? .telegram : .generic
    }

    /// Delivers one message. Returns true on a 2xx/3xx response.
    /// Never throws — webhook problems are operational noise, not pipeline errors.
    @discardableResult
    public func deliver(_ message: WebhookMessage, to urlString: String, telegramChatID: String = "") -> Bool {
        guard let target = Self.target(for: urlString) else {
            recordFailure("not a valid http(s) URL")
            return false
        }
        let ok: Bool
        switch target {
        case .generic:
            ok = postGeneric(message, to: urlString)
        case .telegram:
            ok = postTelegram(message, to: urlString, chatID: telegramChatID)
        }
        lock.lock()
        if ok { _consecutiveFailures = 0; _lastError = nil } else { _consecutiveFailures += 1 }
        lock.unlock()
        return ok
    }

    // MARK: - Transport

    private func postGeneric(_ message: WebhookMessage, to urlString: String) -> Bool {
        guard let url = URL(string: urlString),
              let body = try? JSONSerialization.data(withJSONObject: message.genericJSON()) else {
            recordFailure("payload serialization failed")
            return false
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = body
        request.timeoutInterval = 10
        return sendSynchronously(request)
    }

    private func postTelegram(_ message: WebhookMessage, to urlString: String, chatID: String) -> Bool {
        let chat = chatID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !chat.isEmpty, var components = URLComponents(string: urlString) else {
            recordFailure("telegram URL or chat id missing")
            return false
        }
        // sendMessage takes the text as a query parameter; the bot token lives in
        // the path the user pasted, so only the query is replaced.
        components.queryItems = [
            URLQueryItem(name: "chat_id", value: chat),
            URLQueryItem(name: "text", value: "\(message.summary)\n\(message.body)"),
        ]
        guard let url = components.url else { recordFailure("telegram URL malformed"); return false }
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.timeoutInterval = 10
        return sendSynchronously(request)
    }

    private func sendSynchronously(_ request: URLRequest) -> Bool {
        let semaphore = DispatchSemaphore(value: 0)
        let success = OSAllocatedUnfairLock(initialState: false)
        let task = session.dataTask(with: request) { _, response, error in
            defer { semaphore.signal() }
            if let error { self.recordFailure(error.localizedDescription); return }
            if let http = response as? HTTPURLResponse, (200..<400).contains(http.statusCode) {
                success.withLock { $0 = true }
            } else if let http = response as? HTTPURLResponse {
                self.recordFailure("HTTP \(http.statusCode)")
            } else {
                self.recordFailure("no HTTP response")
            }
        }
        task.resume()
        _ = semaphore.wait(timeout: .now() + 12)
        return success.withLock { $0 }
    }

    private func recordFailure(_ reason: String) {
        lock.lock(); _lastError = reason; lock.unlock()
    }
}