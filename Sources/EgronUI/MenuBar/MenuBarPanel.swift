import SwiftUI
import AppKit
import EgronCore

/// Fixed dimensions: the panel never changes size, so every section is always present and reserves its space.
enum MenuBarMetrics {
    static let width: CGFloat = 344
    static let padding: CGFloat = 12
    static let spacing: CGFloat = 8
    static let rowCount = 5

    static let header: CGFloat = 54
    static let cardInset: CGFloat = 10
    static let chart: CGFloat = 96
    static let chartAxis: CGFloat = 16
    static let activeRow: CGFloat = 28
    static var activity: CGFloat { cardInset * 2 + chart + chartAxis + spacing + CGFloat(rowCount) * activeRow }
    static let denied: CGFloat = 40
    static let tile: CGFloat = 46
    static var tiles: CGFloat { tile * 2 + spacing }
    static let footer: CGFloat = 30

    static var contentHeight: CGFloat {
        let sections = [header, activity, denied, tiles, footer]
        return sections.reduce(0, +) + spacing * CGFloat(sections.count - 1)
    }
    static var height: CGFloat { contentHeight + padding * 2 }
}

struct MenuBarPanel: View {
    var body: some View {
        VStack(alignment: .leading, spacing: MenuBarMetrics.spacing) {
            MenuBarHeader()
            MenuBarActivityCard()
            MenuBarRecentlyDenied()
            MenuBarTiles()
            MenuBarFooter()
        }
        .padding(MenuBarMetrics.padding)
        .frame(width: MenuBarMetrics.width, height: MenuBarMetrics.height, alignment: .top)
        // Navigation goes through `model.windowOpener`/`openWindowByID`, which the window
        // scenes install. This panel must not declare `@Environment(\.openWindow)` itself:
        // MenuBarExtra's hosting environment lacks that key and updating the property traps.
    }
}

/// The menu bar item. On its own, the Egron mark, dimmed while protection is paused and a padlock while lockdown is
/// on. With any part of `settings.menuBarItem` turned on, one image of those parts.
public struct MenuBarIcon: View {
    @Environment(AppModel.self) private var model: AppModel?

    public init() {}

    private var isPaused: Bool { model.map { $0.pause != nil && $0.status.isFiltering } ?? false }

    public var body: some View {
        if let model, let image = image(model) {
            Image(nsImage: image).accessibilityLabel(image.accessibilityDescription ?? "Egron")
        } else if model?.isLockdownEnforced == true {
            // A lockdown has to be visible without opening the panel: that is the point
            // of a panic switch, you check from across the room that it is still on.
            Image(systemName: "lock.fill").accessibilityLabel("Egron, lockdown is on")
        } else {
            Image(nsImage: Self.mark(paused: isPaused))
                .accessibilityLabel(isPaused ? "Egron, protection paused" : "Egron")
        }
    }

    private func image(_ model: AppModel) -> NSImage? {
        let style = model.settings.menuBarItem
        guard !style.isPlain else { return nil }
        let state = MenuBarItemState(history: model.speedHistory, received: model.liveInRate, sent: model.liveOutRate,
                                     mode: model.mode, paused: isPaused, locked: model.isLockdownEnforced,
                                     blocked: style.blocked ? model.deniedCount(last: 300) : 0)
        return MenuBarItemImage.image(style: style, state: state)
    }

    private static func mark(paused: Bool) -> NSImage {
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
