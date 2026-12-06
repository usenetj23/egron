import Foundation

/// Which content of a blocklist a configuration refers to. A list's entries change only through an import, which
/// moves `updatedAt`.
public struct BlocklistVersion: Sendable, Hashable, Codable {
    public var id: UUID
    public var updatedAt: Date
    public var count: Int

    public init(id: UUID, updatedAt: Date, count: Int) {
        self.id = id; self.updatedAt = updatedAt; self.count = count
    }
}

extension Blocklist {
    public var version: BlocklistVersion { BlocklistVersion(id: id, updatedAt: updatedAt, count: entries.count) }
}

/// A configuration as sent to the filter extension.
///
/// Blocklists can hold hundreds of thousands of entries while rules change many times a minute, so the
/// configuration travels with its lists' entries left out, and a list's entries travel only when the extension does
/// not have that version of them yet (`BlocklistShipping`, `BlocklistContentStore`).
public struct ConfigurationUpdate: Sendable, Codable {
    public struct Content: Sendable, Codable {
        public var version: BlocklistVersion
        public var entries: [BlocklistEntry]
    }

    /// Every list is present with its metadata; its `entries` are always empty here.
    public var configuration: FilterConfiguration
    public var contents: [Content]
}

/// App side: remembers which list contents the extension has been sent on the current connection.
public struct BlocklistShipping: Sendable {
    private var sent: Set<BlocklistVersion> = []

    public init() {}

    /// The update to send for `configuration`, carrying only list contents not sent before. Call `reset()` when the
    /// connection changes or the extension reports it is missing a list.
    public mutating func update(for configuration: FilterConfiguration) -> ConfigurationUpdate {
        var stripped = configuration
        var contents: [ConfigurationUpdate.Content] = []
        for i in stripped.blocklists.indices {
            let list = stripped.blocklists[i]
            if !sent.contains(list.version) {
                contents.append(.init(version: list.version, entries: list.entries))
            }
            stripped.blocklists[i].entries = []
            // The filter never downloads lists, so feed credentials have no business there.
            stripped.blocklists[i].feedAuth = nil
        }
        sent = Set(configuration.blocklists.map(\.version))
        return ConfigurationUpdate(configuration: stripped, contents: contents)
    }

    public mutating func reset() { sent.removeAll() }
}

/// Extension side: the entries of each blocklist, kept in memory and saved one file per list, so the configuration
/// file stays small and a list is written only when its content changes.
public final class BlocklistContentStore: @unchecked Sendable {
    private struct Stored: Codable {
        var version: BlocklistVersion
        var entries: [BlocklistEntry]
    }

    private let lock = NSLock()
    private var lists: [UUID: Stored] = [:]
    private let directory: URL?

    /// - Parameter directory: Where list files are kept; `nil` keeps them in memory only.
    public init(directory: URL?) {
        self.directory = directory
        guard let directory else { return }
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        let files = (try? FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? []
        for file in files where file.pathExtension == "json" {
            guard let data = try? Data(contentsOf: file), let stored = FilterIPC.decode(Stored.self, from: data) else { continue }
            lists[stored.version.id] = stored
        }
    }

    /// The full configuration an update describes, with every list's entries filled in, or `nil` when the update
    /// refers to a list version this store does not have (the sender must then send every list again).
    public func merge(_ update: ConfigurationUpdate) -> FilterConfiguration? {
        lock.withLock {
            for content in update.contents where lists[content.version.id]?.version != content.version {
                let stored = Stored(version: content.version, entries: content.entries)
                lists[content.version.id] = stored
                save(stored)
            }
            var configuration = update.configuration
            for i in configuration.blocklists.indices {
                let list = configuration.blocklists[i]
                guard let stored = lists[list.id], stored.version.updatedAt == list.updatedAt else { return nil }
                configuration.blocklists[i].entries = stored.entries
            }
            forget(keeping: Set(configuration.blocklists.map(\.id)))
            return configuration
        }
    }

    /// Fills the entries of a configuration saved without them. Lists that still carry entries (a configuration
    /// saved by an older version) are kept as they are and stored.
    public func fill(_ saved: FilterConfiguration) -> FilterConfiguration {
        lock.withLock {
            var configuration = saved
            for i in configuration.blocklists.indices {
                let list = configuration.blocklists[i]
                if !list.entries.isEmpty {
                    if lists[list.id]?.version != list.version {
                        let stored = Stored(version: list.version, entries: list.entries)
                        lists[list.id] = stored
                        save(stored)
                    }
                } else if let stored = lists[list.id], stored.version.updatedAt == list.updatedAt {
                    configuration.blocklists[i].entries = stored.entries
                }
            }
            return configuration
        }
    }

    /// Call with `lock` held.
    private func save(_ stored: Stored) {
        guard let directory, let data = FilterIPC.encode(stored) else { return }
        let url = directory.appendingPathComponent("\(stored.version.id.uuidString).json")
        try? data.write(to: url, options: [.atomic])
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    /// Removes lists the configuration no longer has. Call with `lock` held.
    private func forget(keeping ids: Set<UUID>) {
        for id in lists.keys where !ids.contains(id) {
            lists[id] = nil
            if let directory { try? FileManager.default.removeItem(at: directory.appendingPathComponent("\(id.uuidString).json")) }
        }
    }
}
