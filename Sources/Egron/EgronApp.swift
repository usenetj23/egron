import SwiftUI
import AppKit
import EgronUI
import EgronCore

@main
struct EgronApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @Environment(\.openWindow) private var openWindow
    @State private var model = AppRuntime.shared.model

    var body: some Scene {
        // Identified so the menu bar and alerts can reopen it.
        WindowGroup("Egron", id: AppRuntime.mainWindowID) {
            RootView()
                .environment(model)
                .onAppear { installWindowOpener() }
        }
        .defaultSize(width: 1280, height: 800)
        .windowToolbarStyle(.unified)
        .commands { EgronCommands(model: model); WindowCommands(model: model); MapCommands() }

        // Reachable from the menu bar panel and the Help menu.
        Window("What Was Blocked", id: AppModel.whatWasBlockedWindowID) {
            WhatWasBlockedView().environment(model)
        }
        .defaultSize(width: 600, height: 580)

        Window("Tidy Up", id: AppModel.tidyUpWindowID) {
            TidyUpView().environment(model)
        }
        .defaultSize(width: 1040, height: 760)

        Window("Packet Captures", id: AppModel.capturesWindowID) {
            CapturesView().environment(model)
        }
        .defaultSize(width: 1120, height: 760)
        .keyboardShortcut("p", modifiers: [.command, .shift])

        Window("Connection Log", id: AppModel.logWindowID) {
            LogsView().environment(model)
        }
        .defaultSize(width: 1240, height: 760)
        .keyboardShortcut("l", modifiers: [.command, .shift])

        MenuBarExtra(isInserted: Binding(get: { model.settings.showMenuBarIcon }, set: { v in if v != model.settings.showMenuBarIcon { model.updateSettings { $0.showMenuBarIcon = v } } })) {
            MenuBarContent().environment(model)
        } label: {
            MenuBarLabel(model: model).environment(model)
        }
        .menuBarExtraStyle(.window)

        Settings {
            SettingsContent().environment(model)
        }
        .defaultSize(width: 640, height: 640)
        .windowResizability(.contentMinSize)
    }

    private func installWindowOpener() {
        model.installWindowOpener(openWindow)
    }
}

/// Objects that live as long as the process, independent of any window.
@MainActor
final class AppRuntime {
    static let mainWindowID = "main"
    static let shared = AppRuntime()

    let model: AppModel
    let alerts: AlertPanelController
    let dockIcon: DockIconController

    private init() {
        model = Composition.make().model
        alerts = AlertPanelController(model: model)
        dockIcon = DockIconController(model: model)
    }

    func start() {
        alerts.start()
        dockIcon.start()
        Task { await model.start() }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        AppRuntime.shared.start()
    }

    /// Menu bar and alerts keep working with no window open.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag { AppRuntime.shared.model.windowOpener?() }
        return true
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        Task {
            await AppRuntime.shared.model.stop()
            NSApp.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }
}

struct EgronCommands: Commands {
    let model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some Commands {
        CommandGroup(after: .appInfo) {
            if let updater = model.softwareUpdater { CheckForUpdatesButton(updater: updater) }
        }
        CommandGroup(replacing: .appTermination) {
            Button("Quit Egron") { model.quit() }.keyboardShortcut("q", modifiers: .command)
        }
        CommandGroup(replacing: .newItem) {
            Button("New Rule…") { model.presentNewRuleEditor() }.keyboardShortcut("n", modifiers: .command)
        }
        CommandGroup(after: .textEditing) {
            Button("Find") { model.searchFocusToken += 1 }.keyboardShortcut("f", modifiers: .command)
        }
        CommandGroup(after: .help) {
            Button("Focus Egron") {
                NSApp.activate(ignoringOtherApps: true)
                model.windowOpener?()
            }
            .keyboardShortcut("n", modifiers: [.command, .control, .option])
            Button("What Was Blocked…") {
                NSApp.activate(ignoringOtherApps: true)
                openWindow(id: AppModel.whatWasBlockedWindowID)
            }
            Divider()
            ReportProblemMenu(model: model)
        }
        CommandMenu("Go") {
            ForEach(Route.allCases.filter { $0.shortcutKey != nil }) { route in
                Button(route.title) { model.navigate(to: route) }.keyboardShortcut(route.shortcutKey!, modifiers: .command)
            }
        }
    }
}
