import Foundation
import EgronCore

/// Outbound alert webhooks. Critical findings only, one delivery
/// per (kind, entity) per 10 minutes, fire-and-forget off the main actor.
extension AppModel {
    /// Deliver newly-confirmed critical alerts to the configured webhook.
    /// Silently does nothing when no URL is configured or the URL is malformed.
    func dispatchWebhooks(for alerts: [SecurityAlert], now: Date, anySeverity: Bool = false) {
        let url = settings.webhookURL
        guard WebhookDispatcher.target(for: url) != nil else { return }
        let criticals = alerts.filter { anySeverity || $0.severity == .critical }
        guard !criticals.isEmpty else { return }

        // Prune dedup entries older than an hour so the dictionary cannot grow
        // without bound across long uptimes.
        webhookLastDispatch = webhookLastDispatch.filter { now.timeIntervalSince($0.value) < 3600 }

        for alert in criticals {
            let key = "\(alert.kind.rawValue)|\(alert.entity)"
            if let last = webhookLastDispatch[key], now.timeIntervalSince(last) < 600 { continue }
            webhookLastDispatch[key] = now

            let apps = alert.appNames.isEmpty ? "" : " (\(alert.appNames.joined(separator: ", ")))"
            let message = WebhookMessage(
                title: alert.kind.title,
                body: alert.message + apps,
                severity: alert.severity.title,
                entity: alert.entity,
                occurredAt: alert.occurredAt)

            let dispatcher = webhookDispatcher
            let chatID = settings.webhookTelegramChatID
            // Delivery blocks on the network; keep it off the main actor entirely.
            Task.detached(priority: .utility) {
                dispatcher.deliver(message, to: url, telegramChatID: chatID)
            }
        }
    }
}