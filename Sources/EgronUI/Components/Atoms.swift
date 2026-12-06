import SwiftUI
import AppKit
import EgronCore

/// The app's icon from `NSWorkspace`, or a coloured letter tile when the app is not on disk.
public struct AppIconTile: View {
    let name: String, letter: String, tileHex: String, bundleID: String?, path: String?, size: CGFloat

    public init(app: AppIdentity, size: CGFloat = 20) {
        self.init(name: app.name, letter: app.letter, tileHex: app.tileHex, bundleID: app.bundleID, path: app.path, size: size)
    }
    public init(ref: AppRef, size: CGFloat = 20) {
        self.init(name: ref.name, letter: ref.letter, tileHex: ref.tileHex, bundleID: ref.bundleID, path: ref.path, size: size)
    }
    public init(name: String, letter: String, tileHex: String = "#8E8E93", bundleID: String? = nil, path: String? = nil, size: CGFloat = 20) {
        self.name = name; self.letter = letter; self.tileHex = tileHex; self.bundleID = bundleID; self.path = path; self.size = size
    }

    public var body: some View {
        Group {
            if let icon = AppIconCache.icon(bundleID: bundleID, path: path) {
                Image(nsImage: icon).resizable().interpolation(.high)
            } else {
                RoundedRectangle(cornerRadius: size * Theme.Radius.tile, style: .continuous)
                    .fill(Theme.tileColor(tileHex))
                    .overlay(Text(letter).font(.system(size: size * 0.55, weight: .semibold)).foregroundStyle(.white))
            }
        }
        .frame(width: size, height: size)
        .accessibilityElement()
        .accessibilityLabel(name)
    }
}

/// Looks icons up once per process and remembers missing apps so lists do not hit the file system repeatedly.
@MainActor enum AppIconCache {
    private static var cache: [String: NSImage] = [:]
    private static var misses: Set<String> = []

    static func icon(bundleID: String?, path: String?) -> NSImage? {
        let key = bundleID ?? path ?? ""
        guard !key.isEmpty, !misses.contains(key) else { return nil }
        if let hit = cache[key] { return hit }
        let ws = NSWorkspace.shared
        var bundlePath: String?
        if let bundleID, let url = ws.urlForApplication(withBundleIdentifier: bundleID) { bundlePath = url.path }
        else if let path, let range = path.range(of: ".app") {
            let candidate = String(path[..<range.upperBound])
            if FileManager.default.fileExists(atPath: candidate) { bundlePath = candidate }
        }
        guard let bundlePath else { misses.insert(key); return nil }
        let image = ws.icon(forFile: bundlePath)
        cache[key] = image
        return image
    }
}

public struct RuleBadge: View {
    public enum Kind: Sendable, Hashable { case allowed, denied, mixed }
    let kind: Kind
    let size: CGFloat
    let showsLabel: Bool

    public init(_ kind: Kind, size: CGFloat = 15, showsLabel: Bool = false) { self.kind = kind; self.size = size; self.showsLabel = showsLabel }
    public init(action: RuleAction, size: CGFloat = 15, showsLabel: Bool = false) {
        self.init(action == .deny ? .denied : .allowed, size: size, showsLabel: showsLabel)
    }

    var title: String { switch kind { case .allowed: "Allowed"; case .denied: "Denied"; case .mixed: "Mixed" } }

    public var body: some View {
        HStack(spacing: 4) {
            symbol.frame(width: size, height: size)
            if showsLabel { Text(title).foregroundStyle(kind == .denied ? Theme.denied : (kind == .allowed ? Theme.allowed : .secondary)) }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(title)
    }

    @ViewBuilder private var symbol: some View {
        switch kind {
        case .allowed: Image(systemName: "checkmark.circle.fill").resizable().scaledToFit().foregroundStyle(Theme.allowed)
        case .denied: Image(systemName: "minus.circle.fill").resizable().scaledToFit().foregroundStyle(Theme.denied)
        case .mixed:
            ZStack {
                Circle().fill(Theme.denied)
                Circle().trim(from: 0, to: 0.5).rotation(.degrees(90)).fill(Theme.allowed)
            }
        }
    }
}

/// Green dot with a pulsing ring; static when Reduce Motion is on or `isLive` is false.
public struct LiveDot: View {
    let isLive: Bool
    let color: Color
    let size: CGFloat
    @State private var pulse = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    let pulses: Bool

    /// Pass `pulses: false` in table and list rows: a repeating animation per row relays out the table every frame.
    public init(isLive: Bool = true, color: Color = Theme.allowed, size: CGFloat = 8, pulses: Bool = true) {
        self.isLive = isLive; self.color = color; self.size = size; self.pulses = pulses
    }

    public var body: some View {
        ZStack {
            if isLive && pulses && !reduceMotion {
                Circle().fill(color.opacity(0.5)).frame(width: size, height: size)
                    .scaleEffect(pulse ? 2.4 : 1).opacity(pulse ? 0 : 0.8)
                    .animation(.easeOut(duration: 1.6).repeatForever(autoreverses: false), value: pulse)
            }
            Circle().fill(isLive ? color : Color.secondary.opacity(0.5)).frame(width: size, height: size)
        }
        .frame(width: size, height: size)
        .onAppear { pulse = true }
        .accessibilityHidden(true)
    }
}

public struct Card<Content: View>: View {
    let padding: CGFloat
    let content: Content
    public init(padding: CGFloat = Theme.Spacing.l, @ViewBuilder content: () -> Content) { self.padding = padding; self.content = content() }

    public var body: some View {
        content
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.cardBackground, in: RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous).strokeBorder(Theme.hairline.opacity(0.5)))
    }
}

public struct SectionCard<Content: View, Accessory: View>: View {
    let title: String
    let accessory: Accessory
    let content: Content
    private var collapseKey: String?
    @State private var isCollapsed = false

    public init(_ title: String, @ViewBuilder accessory: () -> Accessory, @ViewBuilder content: () -> Content) {
        self.title = title; self.accessory = accessory(); self.content = content()
    }

    /// A card whose title row folds the content away, remembered across launches.
    public func collapsible() -> SectionCard {
        var copy = self
        copy.collapseKey = "egron.collapsed.\(title)"
        return copy
    }

    public var body: some View {
        Card {
            VStack(alignment: .leading, spacing: Theme.Spacing.m) {
                HStack {
                    if collapseKey != nil {
                        Button { toggle() } label: {
                            HStack(spacing: Theme.Spacing.xs) {
                                Image(systemName: "chevron.right").rotationEffect(.degrees(isCollapsed ? 0 : 90)).font(.caption.weight(.semibold))
                                Text(title).font(.egSectionTitle)
                            }
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("\(title), \(isCollapsed ? "collapsed" : "expanded")")
                    } else {
                        Text(title).font(.egSectionTitle)
                    }
                    Spacer()
                    accessory
                }
                if !isCollapsed { content }
            }
        }
        .onAppear { if let collapseKey { isCollapsed = UserDefaults.standard.bool(forKey: collapseKey) } }
    }

    private func toggle() {
        isCollapsed.toggle()
        if let collapseKey { UserDefaults.standard.set(isCollapsed, forKey: collapseKey) }
    }
}

public extension SectionCard where Accessory == EmptyView {
    init(_ title: String, @ViewBuilder content: () -> Content) { self.init(title, accessory: { EmptyView() }, content: content) }
}

public struct KeyValueRow<Value: View>: View {
    let key: String
    let value: Value
    public init(_ key: String, @ViewBuilder value: () -> Value) { self.key = key; self.value = value() }

    public var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.m) {
            Text(key).foregroundStyle(.secondary)
            Spacer(minLength: Theme.Spacing.m)
            value.multilineTextAlignment(.trailing).tabularNumbers()
        }
        .font(.callout)
        .accessibilityElement(children: .combine)
    }
}

public extension KeyValueRow where Value == Text {
    init(_ key: String, _ value: String, mono: Bool = false) {
        self.init(key) { mono ? Text(value).font(.egMonoSmall) : Text(value) }
    }
}

public struct PillSegmented<Value: Hashable>: View {
    @Binding var selection: Value
    let options: [(value: Value, label: String)]
    let accessibilityLabel: String

    public init(selection: Binding<Value>, options: [(Value, String)], accessibilityLabel: String) {
        self._selection = selection; self.options = options.map { (value: $0.0, label: $0.1) }; self.accessibilityLabel = accessibilityLabel
    }

    public var body: some View {
        Picker(accessibilityLabel, selection: $selection) {
            ForEach(options, id: \.value) { Text($0.label).tag($0.value) }
        }
        .pickerStyle(.segmented)
        .labelsHidden()
        .fixedSize()
        .accessibilityLabel(accessibilityLabel)
    }
}

public struct EmptyState: View {
    let title: String, message: String?, systemImage: String
    public init(_ title: String, systemImage: String, message: String? = nil) { self.title = title; self.systemImage = systemImage; self.message = message }
    public var body: some View {
        ContentUnavailableView { Label(title, systemImage: systemImage) } description: { if let message { Text(message) } }
    }
}

public struct TagLabel: View {
    public enum Tone: Sendable { case neutral, warning, danger, success, info }
    let text: String, tone: Tone
    public init(_ text: String, tone: Tone = .neutral) { self.text = text; self.tone = tone }
    var color: Color {
        switch tone { case .neutral: .secondary; case .warning: .orange; case .danger: .red; case .success: .green; case .info: .blue }
    }
    public var body: some View {
        Text(text).font(.caption2.weight(.semibold)).padding(.horizontal, 6).padding(.vertical, 2)
            .foregroundStyle(color).background(color.opacity(0.14), in: Capsule())
    }
}

/// The country's flag, or its code in a capsule when there is no flag for it.
public struct CountryTag: View {
    @Environment(AppModel.self) private var model
    let code: String
    public init(_ code: String) { self.code = code }
    public var body: some View {
        Group {
            if CountryFlagImage.exists(code, in: model) {
                CountryFlagImage(code: code, width: 20)
            } else {
                Text(code).font(.caption2.weight(.semibold).monospaced()).padding(.horizontal, 5).padding(.vertical, 1)
                    .background(.quaternary, in: Capsule()).foregroundStyle(.secondary)
            }
        }
        .help(code)
        .accessibilityElement()
        .accessibilityLabel("Country \(code)")
    }
}

/// A quiet row of small borderless buttons under an inspector's main decision control.
struct SecondaryActions<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        HStack(spacing: Theme.Spacing.l) { content }
            .buttonStyle(.borderless)
            .controlSize(.small)
    }
}
