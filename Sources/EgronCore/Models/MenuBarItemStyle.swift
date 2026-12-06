import Foundation

/// The parts of the menu bar item the user turns on. With none of them it is the Egron mark alone.
public struct MenuBarItemStyle: Sendable, Codable, Hashable {
    public enum Graph: String, Sendable, Codable, CaseIterable {
        case none, bars, line

        public var title: String {
            switch self { case .none: "None"; case .bars: "Bars"; case .line: "Line" }
        }
    }

    /// Upload over download.
    public var speed: Bool
    public var graph: Graph
    /// The operating mode's symbol.
    public var mode: Bool
    /// Connections blocked in the last 5 minutes.
    public var blocked: Bool

    public init(speed: Bool = false, graph: Graph = .none, mode: Bool = false, blocked: Bool = false) {
        self.speed = speed; self.graph = graph; self.mode = mode; self.blocked = blocked
    }

    public var isPlain: Bool { self == MenuBarItemStyle() }
    /// Whether the item draws a history of rates, which then has to be recorded.
    public var drawsHistory: Bool { graph != .none }
}

/// Settings saved before the item had separate parts: a display picker, or a network speed switch.
enum EarlierMenuBarKeys: String, CodingKey { case menuBarDisplay, showNetworkSpeed }

extension MenuBarItemStyle {
    init(earlier values: KeyedDecodingContainer<EarlierMenuBarKeys>) throws {
        let display = try values.decodeIfPresent(String.self, forKey: .menuBarDisplay)
        let speed = try values.decodeIfPresent(Bool.self, forKey: .showNetworkSpeed) ?? false
        self.init(speed: speed || display == "rates", blocked: display == "blocked")
    }
}
