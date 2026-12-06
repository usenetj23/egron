import UserNotifications
import EgronCore

/// Thin wrapper around UNUserNotificationCenter. Every post goes through here so
/// authorization and the per-category switches stay in one place.
enum SystemNotifier {
    /// Set once at startup; runs on the main actor when the user taps a notification
    /// action, so the app can react (open the window, jump to the right screen).
    static var actionHandler: (@MainActor (String, String) -> Void)?

    /// `UNUserNotificationCenter.current()` raises an uncatchable NSException when the
    /// process does not run from an app bundle — a bare `swift test` runner, whose bundle
    /// URL points into the Xcode toolchain, takes the whole process down with it. Every
    /// entry point checks for a real bundle first; a bundled app always has one, so this
    /// never skips a post in the shipping app.
    private static var isBundleBackedProcess: Bool { Bundle.main.bundleIdentifier != nil }

    /// Ask once; results are ignored — posting without authorization simply no-ops.
    /// Also registers the action categories and the tap delegate, so notifications
    /// posted before this point simply have no buttons.
    static func requestAuthorizationIfNeeded() {
        guard isBundleBackedProcess else { return }
        let center = UNUserNotificationCenter.current()
        center.delegate = ActionDelegate.shared
        center.setNotificationCategories(actionCategories())
        center.requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    /// Every category carries one action button ("Manage Rules" on threats, "Review
    /// Device" on new LAN devices, plain "Open Egron" on prompts), the
    /// notifications-with-actions pattern.
    private static func actionCategories() -> Set<UNNotificationCategory> {
        let openApp = UNNotificationAction(identifier: "open", title: "Open Egron", options: [.foreground])
        let manageRules = UNNotificationAction(identifier: "manageRules", title: "Manage Rules", options: [.foreground])
        let reviewDevice = UNNotificationAction(identifier: "reviewDevices", title: "Review Device", options: [.foreground])
        return [
            UNNotificationCategory(identifier: "prompt", actions: [openApp], intentIdentifiers: []),
            UNNotificationCategory(identifier: "threat", actions: [manageRules], intentIdentifiers: []),
            UNNotificationCategory(identifier: "device", actions: [reviewDevice], intentIdentifiers: []),
        ]
    }

    static func post(title: String, body: String, category: String) {
        guard isBundleBackedProcess else { return }
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.categoryIdentifier = category
        let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request, withCompletionHandler: nil)
    }
}

/// The delegate must be retained for the lifetime of the process, hence the singleton.
/// Taps arrive off the main actor; the handler is main-actor-bound and hops itself.
private final class ActionDelegate: NSObject, UNUserNotificationCenterDelegate {
    static let shared = ActionDelegate()

    func userNotificationCenter(_ center: UNUserNotificationCenter,
                                didReceive response: UNNotificationResponse,
                                withCompletionHandler completionHandler: @escaping () -> Void) {
        let category = response.notification.request.content.categoryIdentifier
        let action = response.actionIdentifier
        Task { @MainActor in
            SystemNotifier.actionHandler?(category, action)
        }
        completionHandler()
    }
}

extension AppModel {

    /// Connection prompt posted as a system notification. Called from enqueueAlert.
    func notifyPrompt(_ alert: PendingAlert) {
        guard settings.notificationsEnabled, settings.notifyOnPrompts else { return }
        SystemNotifier.post(title: "Egron needs your answer",
                            body: "\(alert.app.name) wants to reach \(alert.endpoint.displayHost).",
                            category: "prompt")
    }

    /// New high/critical security finding. Called when the detector pass appends extras.
    func notifyThreats(_ alerts: [SecurityAlert], anySeverity: Bool = false) {
        guard settings.notificationsEnabled, settings.notifyOnThreats else { return }
        let serious = alerts.filter { anySeverity || $0.severity == .critical }
        guard let first = serious.first else { return }
        let body = serious.count > 1
            ? "\(first.message), and \(serious.count - 1) more finding\(serious.count - 1 == 1 ? "" : "s")."
            : first.message
        SystemNotifier.post(title: "Egron security finding", body: body, category: "threat")
    }

    /// Device never seen/blessed joined the local network. Called from the LAN refresh once
    /// the baseline store is wired; kept here so the category switch has one home.
    func notifyNewDevice(_ label: String, address: String) {
        guard settings.notificationsEnabled, settings.notifyOnDevices else { return }
        SystemNotifier.post(title: "New device on your network",
                            body: "\(label) (\(address)) just appeared. Review it in LAN devices.",
                            category: "device")
    }
}