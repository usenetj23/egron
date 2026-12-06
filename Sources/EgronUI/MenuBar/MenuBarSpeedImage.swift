import AppKit
import SwiftUI
import EgronCore

/// One second of whole system traffic, in bytes per second.
public struct RatePoint: Sendable, Hashable {
    public var received: Double
    public var sent: Double
}

/// The menu bar item while network speed is on: upload over download, each a trace of the last 30 seconds and the
/// current rate, then the filter mode symbol in its color.
///
/// `MenuBarExtra` keeps a single image of its label, so the whole item is one image. Its drawing handler runs when
/// the menu bar draws it, so system colors resolve against the menu bar's own appearance. Every column has a fixed
/// width, so the item never changes size as the numbers change.
enum MenuBarSpeedImage {
    static let historyLength = 30

    private static let height: CGFloat = 22
    private static let rowHeight: CGFloat = 11
    private static let traceWidth: CGFloat = 16
    private static let traceHeight: CGFloat = 7
    private static let symbolWidth: CGFloat = 16
    private static let valueFont = NSFont.monospacedDigitSystemFont(ofSize: 9, weight: .semibold)
    private static let unitFont = NSFont.monospacedDigitSystemFont(ofSize: 9, weight: .regular)
    private static let valueWidth = widest(["999", "99.9"], font: valueFont)
    private static let unitWidth = widest(["B/s", "KB/s", "MB/s", "GB/s", "TB/s", "PB/s"], font: unitFont)

    private static var size: NSSize {
        NSSize(width: traceWidth + 3 + valueWidth + 2 + unitWidth + 4 + symbolWidth, height: height)
    }

    static func image(history: [RatePoint], received: Double, sent: Double, mode: OperatingMode, paused: Bool) -> NSImage {
        let image = NSImage(size: size, flipped: true) { _ in
            guard let ctx = NSGraphicsContext.current?.cgContext else { return false }
            if paused { ctx.setAlpha(0.4) }
            ctx.beginTransparencyLayer(auxiliaryInfo: nil)
            drawRow(top: 0, rate: sent, trace: history.map(\.sent), color: NSColor(Theme.outgoing))
            drawRow(top: rowHeight, rate: received, trace: history.map(\.received), color: NSColor(Theme.incoming))
            drawSymbol(mode)
            ctx.endTransparencyLayer()
            return true
        }
        image.accessibilityDescription = accessibilityText(received: received, sent: sent, mode: mode, paused: paused)
        return image
    }

    static func accessibilityText(received: Double, sent: Double, mode: OperatingMode, paused: Bool) -> String {
        "Egron, \(mode.title)\(paused ? ", protection paused" : ""), upload \(Formatting.rate(sent)), download \(Formatting.rate(received))"
    }

    /// The image's width, which no rate or mode changes.
    static var width: CGFloat { size.width }

    private static func drawRow(top: CGFloat, rate: Double, trace: [Double], color: NSColor) {
        let baseline = top + (rowHeight + traceHeight) / 2
        let peak = max(1, trace.max() ?? 0)
        let path = NSBezierPath()
        let points = trace.isEmpty ? [0] : trace
        for (i, value) in points.enumerated() {
            let slot = CGFloat(historyLength - points.count + i)
            let point = NSPoint(x: traceWidth * slot / CGFloat(historyLength - 1), y: baseline - traceHeight * CGFloat(max(0, value) / peak))
            if i == 0 { path.move(to: point) } else { path.line(to: point) }
        }
        if points.count == 1 { path.line(to: NSPoint(x: traceWidth, y: baseline)) }
        path.lineWidth = 1.2
        path.lineJoinStyle = .round
        color.setStroke()
        path.stroke()

        let parts = Formatting.rateParts(rate)
        let valueX = traceWidth + 3
        draw(parts.value, font: valueFont, color: .labelColor, x: valueX + valueWidth - width(parts.value, font: valueFont), top: top)
        draw(parts.unit, font: unitFont, color: .secondaryLabelColor, x: valueX + valueWidth + 2, top: top)
    }

    private static func drawSymbol(_ mode: OperatingMode) {
        let config = NSImage.SymbolConfiguration(pointSize: 13, weight: .medium)
            .applying(NSImage.SymbolConfiguration(paletteColors: [NSColor(mode.tint)]))
        guard let symbol = NSImage(systemSymbolName: mode.symbolName, accessibilityDescription: nil)?.withSymbolConfiguration(config) else { return }
        let x = size.width - symbolWidth + (symbolWidth - symbol.size.width) / 2
        symbol.draw(in: NSRect(x: x, y: (height - symbol.size.height) / 2, width: symbol.size.width, height: symbol.size.height))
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
