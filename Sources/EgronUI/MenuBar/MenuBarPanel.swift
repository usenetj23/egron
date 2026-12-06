import SwiftUI
import AppKit
import EgronCore

/// Fixed dimensions: the panel never changes size, so every section is always present and reserves its space.
enum MenuBarMetrics {
    static let width: CGFloat = 344
    static let padding: CGFloat = 14
    static let spacing: CGFloat = 8
    static let rowCount = 3

    static let header: CGFloat = 48
    static let traffic: CGFloat = 80
    static let sparkline: CGFloat = 36
    static let mode: CGFloat = 128
    static let profile: CGFloat = 48
    static let pause: CGFloat = 48
    static let footer: CGFloat = 32

    static let cardInsetTop: CGFloat = 10
    static let cardInsetBottom: CGFloat = 8
    static let cardTitle: CGFloat = 22
    static let deniedRow: CGFloat = 36
    static let activeRow: CGFloat = 28
    static var denied: CGFloat { cardInsetTop + cardTitle + CGFloat(rowCount) * deniedRow + cardInsetBottom }
    static var mostActive: CGFloat { cardInsetTop + cardTitle + CGFloat(rowCount) * activeRow + cardInsetBottom }

    static var contentHeight: CGFloat {
        let sections = [header, traffic, mode, profile, pause, denied, mostActive, footer]
        return sections.reduce(0, +) + spacing * CGFloat(sections.count - 1)
    }
    static var height: CGFloat { contentHeight + padding * 2 }
}

struct MenuBarPanel: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        VStack(alignment: .leading, spacing: MenuBarMetrics.spacing) {
            MenuBarHeader()
            MenuBarTrafficCard()
            MenuBarModeCard()
            MenuBarProfileRow()
            MenuBarPauseRow()
            MenuBarRecentlyDenied()
            MenuBarMostActive()
            MenuBarFooter()
        }
        .padding(MenuBarMetrics.padding)
        .frame(width: MenuBarMetrics.width, height: MenuBarMetrics.height, alignment: .top)
        // Navigation goes through `model.windowOpener`/`openWindowByID`, which the window
        // scenes install. This panel must not declare `@Environment(\.openWindow)` itself:
        // MenuBarExtra's hosting environment lacks that key and updating the property traps.
    }
}

/// The Egron mark in the menu bar, dimmed while protection is paused, a padlock while lockdown is on.
/// Same size either way, so nothing shifts.
public struct MenuBarIcon: View {
    @Environment(AppModel.self) private var model: AppModel?

    public init() {}

    private var isPaused: Bool { model.map { $0.pause != nil && $0.status.isFiltering } ?? false }
    private var isLocked: Bool { model?.isLockdownEnforced ?? false }

    public var body: some View {
        if isLocked {
            // A lockdown has to be visible without opening the panel — that is the point
            // of a panic switch: you check from across the room that it is still on.
            Image(systemName: "lock.fill")
                .accessibilityLabel("Egron, lockdown is on")
        } else if let model, model.settings.menuBarDisplay == .rates {
            let paused = isPaused
            Image(nsImage: MenuBarSpeedImage.image(history: model.speedHistory, received: model.liveInRate,
                                                   sent: model.liveOutRate, mode: model.mode, paused: paused))
                .accessibilityLabel(MenuBarSpeedImage.accessibilityText(received: model.liveInRate, sent: model.liveOutRate,
                                                                        mode: model.mode, paused: paused))
        } else {
            Image(nsImage: Self.image(paused: isPaused))
                .accessibilityLabel(isPaused ? "Egron, protection paused" : "Egron")
        }
    }

    private static func image(paused: Bool) -> NSImage {
        guard paused else { return EgronMark.menuBarImage(height: 15) }
        let height: CGFloat = 15
        let size = NSSize(width: height * EgronMark.viewBox.width / EgronMark.viewBox.height, height: height)
        let image = NSImage(size: size, flipped: true) { rect in
            guard let ctx = NSGraphicsContext.current?.cgContext else { return false }
            ctx.setStrokeColor(NSColor.black.withAlphaComponent(0.4).cgColor)
            ctx.setLineWidth(EgronMark.strokeWidth * height / EgronMark.viewBox.height)
            ctx.setLineJoin(.round)
            ctx.addPath(EgronMark().path(in: rect).cgPath)
            ctx.strokePath()
            return true
        }
        image.isTemplate = true
        image.accessibilityDescription = "Egron, protection paused"
        return image
    }
}

#Preview("Menu bar panel") { MenuBarPanel().environment(AppModel.preview) }
