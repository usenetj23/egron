import AppKit
import SwiftUI
import EgronCore

/// One second of whole system traffic, in bytes per second.
public struct RatePoint: Sendable, Hashable {
    public var received: Double
    public var sent: Double
}

/// What the item shows right now.
struct MenuBarItemState {
    var history: [RatePoint]
    var received: Double
    var sent: Double
    var mode: OperatingMode
    var paused: Bool
    var locked: Bool
    /// Connections blocked in the last 5 minutes.
    var blocked: Int
}

/// The menu bar item once it shows more than the mark: upload over download, a graph, the operating mode and the
/// blocked count, each only when turned on.
///
/// `MenuBarExtra` keeps a single image of its label, so the whole item is one image. Its drawing handler runs when
/// the menu bar draws it, so system colors resolve against the menu bar's own appearance. Every part has a fixed
/// width, so the item never changes size as the numbers change.
enum MenuBarItemImage {
    static let historyLength = 30

    private static let height: CGFloat = 22
    private static let rowHeight: CGFloat = 11
    private static let spacing: CGFloat = 4
    private static let barCount = 10
    private static let barWidth: CGFloat = 2
    private static let graphWidth: CGFloat = 29
    private static let traceHeight: CGFloat = 8
    private static let symbolWidth: CGFloat = 16
    private static let markHeight: CGFloat = 15
    private static let valueFont = NSFont.monospacedDigitSystemFont(ofSize: 9, weight: .semibold)
    private static let unitFont = NSFont.monospacedDigitSystemFont(ofSize: 9, weight: .regular)
    private static let countFont = NSFont.monospacedDigitSystemFont(ofSize: 11, weight: .medium)
    private static let valueWidth = widest(["999", "99.9"], font: valueFont)
    private static let unitWidth = widest(["B/s", "KB/s", "MB/s", "GB/s", "TB/s", "PB/s"], font: unitFont)
    private static let countWidth = widest(["999+"], font: countFont)

    private struct Part {
        let width: CGFloat
        let draw: (_ x: CGFloat) -> Void
    }

    /// nil when there is nothing but the mark, which the caller draws as a template image.
    static func image(style: MenuBarItemStyle, state: MenuBarItemState) -> NSImage? {
        guard !style.isPlain || state.locked else { return nil }
        let parts = parts(style: style, state: state)
        let width = parts.reduce(0) { $0 + $1.width } + spacing * CGFloat(parts.count - 1)
        let image = NSImage(size: NSSize(width: width, height: height), flipped: true) { _ in
            guard let ctx = NSGraphicsContext.current?.cgContext else { return false }
            if state.paused { ctx.setAlpha(0.4) }
            ctx.beginTransparencyLayer(auxiliaryInfo: nil)
            var x: CGFloat = 0
            for part in parts {
                part.draw(x)
                x += part.width + spacing
            }
            ctx.endTransparencyLayer()
            return true
        }
        image.accessibilityDescription = accessibilityText(style: style, state: state)
        return image
    }

    static func accessibilityText(style: MenuBarItemStyle, state: MenuBarItemState) -> String {
        var texts = ["Egron"]
        if state.locked { texts.append("lockdown is on") }
        if state.paused { texts.append("protection paused") }
        if style.mode { texts.append(state.mode.title) }
        if style.speed { texts.append("upload \(Formatting.rate(state.sent)), download \(Formatting.rate(state.received))") }
        if style.blocked { texts.append("\(state.blocked) blocked in the last 5 minutes") }
        return texts.joined(separator: ", ")
    }

    private static func parts(style: MenuBarItemStyle, state: MenuBarItemState) -> [Part] {
        var parts: [Part] = []
        if !style.speed && style.graph == .none { parts.append(mark()) }
        if style.speed { parts.append(rates(sent: state.sent, received: state.received)) }
        if style.graph != .none { parts.append(graph(style.graph, history: state.history)) }
        if state.locked {
            parts.append(symbol("lock.fill", color: NSColor(Theme.denied)))
        } else if style.mode {
            parts.append(symbol(state.mode.symbolName, color: NSColor(state.mode.tint)))
        }
        if style.blocked { parts.append(count(state.blocked)) }
        return parts
    }

    private static func mark() -> Part {
        let width = markHeight * EgronMark.viewBox.width / EgronMark.viewBox.height
        return Part(width: width) { x in
            guard let ctx = NSGraphicsContext.current?.cgContext else { return }
            ctx.saveGState()
            ctx.setStrokeColor(NSColor.labelColor.cgColor)
            ctx.setLineWidth(EgronMark.strokeWidth * markHeight / EgronMark.viewBox.height)
            ctx.setLineJoin(.round)
            ctx.addPath(EgronMark().path(in: CGRect(x: x, y: (height - markHeight) / 2, width: width, height: markHeight)).cgPath)
            ctx.strokePath()
            ctx.restoreGState()
        }
    }

    private static func rates(sent: Double, received: Double) -> Part {
        Part(width: valueWidth + 2 + unitWidth) { x in
            for (top, rate) in [(0, sent), (rowHeight, received)] {
                let parts = Formatting.rateParts(rate)
                draw(parts.value, font: valueFont, color: .labelColor, x: x + valueWidth - width(parts.value, font: valueFont), top: top)
                draw(parts.unit, font: unitFont, color: .secondaryLabelColor, x: x + valueWidth + 2, top: top)
            }
        }
    }

    private static func graph(_ graph: MenuBarItemStyle.Graph, history: [RatePoint]) -> Part {
        Part(width: graphWidth) { x in
            let rows = [(CGFloat(0), history.map(\.sent), NSColor(Theme.outgoing)),
                        (rowHeight, history.map(\.received), NSColor(Theme.incoming))]
            for (top, values, color) in rows {
                if graph == .bars {
                    drawBars(values, color: color, x: x, top: top)
                } else {
                    drawLine(values, color: color, x: x, top: top)
                }
            }
        }
    }

    /// The last seconds as bars on a faint track, newest on the right.
    private static func drawBars(_ values: [Double], color: NSColor, x: CGFloat, top: CGFloat) {
        let shown = Array(values.suffix(barCount))
        let peak = max(1, shown.max() ?? 0)
        let bottom = top + rowHeight - 1
        for slot in 0..<barCount {
            let left = x + CGFloat(slot) * (barWidth + 1)
            NSColor.quaternaryLabelColor.setFill()
            NSRect(x: left, y: bottom - traceHeight - 1, width: barWidth, height: traceHeight + 1).fill()
            let index = slot - (barCount - shown.count)
            guard index >= 0 else { continue }
            let barHeight = max(1, traceHeight * CGFloat(max(0, shown[index]) / peak))
            color.setFill()
            NSRect(x: left, y: bottom - barHeight, width: barWidth, height: barHeight).fill()
        }
    }

    private static func drawLine(_ values: [Double], color: NSColor, x: CGFloat, top: CGFloat) {
        let baseline = top + (rowHeight + traceHeight) / 2
        let peak = max(1, values.max() ?? 0)
        let points = values.isEmpty ? [0] : values
        let path = NSBezierPath()
        for (i, value) in points.enumerated() {
            let slot = CGFloat(historyLength - points.count + i)
            let point = NSPoint(x: x + graphWidth * slot / CGFloat(historyLength - 1),
                                y: baseline - traceHeight * CGFloat(max(0, value) / peak))
            if i == 0 { path.move(to: point) } else { path.line(to: point) }
        }
        if points.count == 1 { path.line(to: NSPoint(x: x + graphWidth, y: baseline)) }
        path.lineWidth = 1.2
        path.lineJoinStyle = .round
        color.setStroke()
        path.stroke()
    }

    private static func symbol(_ name: String, color: NSColor) -> Part {
        Part(width: symbolWidth) { x in
            let config = NSImage.SymbolConfiguration(pointSize: 13, weight: .medium)
                .applying(NSImage.SymbolConfiguration(paletteColors: [color]))
            guard let symbol = NSImage(systemSymbolName: name, accessibilityDescription: nil)?.withSymbolConfiguration(config) else { return }
            symbol.draw(in: NSRect(x: x + (symbolWidth - symbol.size.width) / 2, y: (height - symbol.size.height) / 2,
                                   width: symbol.size.width, height: symbol.size.height))
        }
    }

    private static func count(_ blocked: Int) -> Part {
        let text = blocked > 999 ? "999+" : String(blocked)
        return Part(width: countWidth) { x in
            draw(text, font: countFont, color: blocked > 0 ? NSColor(Theme.denied) : .secondaryLabelColor,
                 x: x + countWidth - width(text, font: countFont), top: (height - rowHeight) / 2)
        }
    }

    private static func draw(_ text: String, font: NSFont, color: NSColor, x: CGFloat, top: CGFloat) {
        let y = top + (rowHeight - (font.ascender - font.descender)) / 2
        (text as NSString).draw(at: NSPoint(x: x, y: y), withAttributes: [.font: font, .foregroundColor: color])
    }

    private static func width(_ text: String, font: NSFont) -> CGFloat {
        (text as NSString).size(withAttributes: [.font: font]).width
    }

    private static func widest(_ texts: [String], font: NSFont) -> CGFloat {
        ceil(texts.map { width($0, font: font) }.max() ?? 0)
    }
}
