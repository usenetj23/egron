import CoreGraphics

/// Zoom and pan of the Traffic graph, as a value.
///
/// Layout coordinates are scaled about the canvas center and then shifted by `pan`. Zooming keeps the layout point
/// under an anchor (the cursor, the pinch location) where it is, which is what makes wheel and pinch zoom feel direct.
/// The layout itself never changes on zoom or pan: only this transform does.
public struct GraphViewport: Sendable, Equatable {
    public static let zoomRange: ClosedRange<CGFloat> = 0.4...4

    public let zoom: CGFloat
    public let pan: CGSize

    public init(zoom: CGFloat = 1, pan: CGSize = .zero) {
        self.zoom = min(max(zoom, Self.zoomRange.lowerBound), Self.zoomRange.upperBound)
        self.pan = pan
    }

    public func screenPoint(for layoutPoint: CGPoint, center: CGPoint) -> CGPoint {
        CGPoint(x: (layoutPoint.x - center.x) * zoom + center.x + pan.width,
                y: (layoutPoint.y - center.y) * zoom + center.y + pan.height)
    }

    public func layoutPoint(for screenPoint: CGPoint, center: CGPoint) -> CGPoint {
        CGPoint(x: (screenPoint.x - pan.width - center.x) / zoom + center.x,
                y: (screenPoint.y - pan.height - center.y) / zoom + center.y)
    }

    /// A viewport zoomed by `factor`, keeping the layout point under `anchor` (screen coordinates) fixed.
    public func zoomed(by factor: CGFloat, about anchor: CGPoint, center: CGPoint) -> GraphViewport {
        guard factor.isFinite, factor > 0 else { return self }
        let newZoom = min(max(zoom * factor, Self.zoomRange.lowerBound), Self.zoomRange.upperBound)
        guard newZoom != zoom else { return self }
        let fixed = layoutPoint(for: anchor, center: center)
        return GraphViewport(zoom: newZoom,
                             pan: CGSize(width: anchor.x - center.x - (fixed.x - center.x) * newZoom,
                                         height: anchor.y - center.y - (fixed.y - center.y) * newZoom))
    }

    public func panned(by delta: CGSize) -> GraphViewport {
        GraphViewport(zoom: zoom, pan: CGSize(width: pan.width + delta.width, height: pan.height + delta.height))
    }
}
