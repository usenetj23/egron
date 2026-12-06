import SwiftUI
import AppKit
import EgronCore

extension AppModel {
    /// The scene id of the main window. The app's `WindowGroup(id:)` must use it.
    public static let mainWindowID = "main"

    /// Makes `windowOpener` front the main window, or create it with `openWindow` if closed.
    public func installWindowOpener(_ openWindow: OpenWindowAction) {
        installWindowOpener { openWindow(id: $0) }
    }

    public func installWindowOpener(_ open: @escaping @MainActor (String) -> Void) {
        openWindowByID = open
        windowOpener = {
            NSApp.activate(ignoringOtherApps: true)
            if let window = NSApp.windows.first(where: { ($0.identifier?.rawValue ?? "").contains(Self.mainWindowID) && $0.canBecomeMain }) {
                if window.isMiniaturized { window.deminiaturize(nil) }
                window.makeKeyAndOrderFront(nil)
            } else {
                open(Self.mainWindowID)
            }
        }
    }

    /// Opens an identified window without touching `@Environment(\.openWindow)` — safe from
    /// `MenuBarExtra`-hosted views, which lack that key. Falls back to the main window when
    /// no scene has installed the opener yet.
    public func openWindow(id: String) {
        NSApp.activate(ignoringOtherApps: true)
        if let window = NSApp.windows.first(where: { ($0.identifier?.rawValue ?? "").contains(id) }) {
            if window.isMiniaturized { window.deminiaturize(nil) }
            window.makeKeyAndOrderFront(nil)
            return
        }
        if let openWindowByID { openWindowByID(id) } else { windowOpener?() }
    }

    /// The scene id of the Packet Captures window.
    public static let capturesWindowID = "captures"

    func showCaptures(selecting id: UUID? = nil) {
        if let id { captures.selection = [id] }
        openWindow(id: Self.capturesWindowID)
    }

    /// Opens the new capture form filled in for one address and port.
    func draftCapture(ip: String, port: UInt16) {
        captures.draft = CaptureSpec(hosts: .init(values: ip), ports: .init(values: "\(port)"))
        showCaptures()
    }

    /// Opens the new capture form filled in for one address, any port.
    func draftCapture(host: String) {
        captures.draft = CaptureSpec(hosts: .init(values: host))
        showCaptures()
    }

    /// Opens the Settings scene through AppKit's responder chain instead of
    /// `@Environment(\.openSettings)` (same missing-key trap in menu-bar hosting).
    public func openSettingsWindow() {
        NSApp.activate(ignoringOtherApps: true)
        if !NSApp.sendAction(Selector(("showSettingsWindow:")), to: nil, from: nil) {
            _ = NSApp.sendAction(Selector(("showPreferencesWindow:")), to: nil, from: nil)
        }
    }
}

/// The menu bar item: the mark, plus whatever `settings.menuBarDisplay` asks for.
/// Deliberately reads no environment actions — `MenuBarExtra`'s label environment
/// has no `openWindow` key, and declaring one crashes the status item on update.
public struct MenuBarLabel: View {
    private let model: AppModel
    public init(model: AppModel) { self.model = model }

    public var body: some View {
        switch model.settings.menuBarDisplay {
        // The mark, or the whole speed item: `MenuBarExtra` keeps one image of its label, so rates are drawn into it.
        case .icon, .rates:
            MenuBarIcon().environment(model)
        case .blocked:
            HStack(spacing: 4) {
                MenuBarIcon().environment(model)
                let blocked = model.deniedCount(last: 300)
                Text("\(blocked)")
                    .font(.system(size: 11))
                    .monospacedDigit()
                    .accessibilityLabel("\(blocked) connections blocked in the last 5 minutes")
            }
        }
    }
}

/// A "Show Egron" Window menu item that also installs the opener, so it exists even when the menu bar icon is hidden.
public struct WindowCommands: Commands {
    private let model: AppModel
    @Environment(\.openWindow) private var openWindow

    public init(model: AppModel) { self.model = model }

    public var body: some Commands {
        let _ = installOpener()
        CommandGroup(after: .windowArrangement) {
            Button("Show Egron") { model.windowOpener?() }
        }
    }

    private func installOpener() {
        if model.windowOpener == nil { model.installWindowOpener(openWindow) }
    }
}
