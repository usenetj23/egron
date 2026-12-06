import Foundation
import os

/// Load-time decode failures are logged here instead of thrown: one bad row must not take
/// the whole library down (see `loadSnapshot`).
private let storeLog = Logger(subsystem: "io.egron.app", category: "store")

/// Everything persisted, loaded in one go at startup.
public struct StoreSnapshot: Sendable {
    public var groups: [RuleGroup] = []
    public var rules: [Rule] = []
    public var appGroups: [AppGroup] = []
    public var profiles: [Profile] = []
    public var blocklists: [Blocklist] = []
    public var connections: [Connection] = []
    public var trafficRows: [TrafficLedger.Row] = []
    public init() {}
}

public enum StoreKey {
    public static let appSettings = "appSettings"
    public static let mode = "mode"
    public static let activeProfileID = "activeProfileID"
    public static let filterEnabled = "filterEnabled"
    /// IDS mode: rules are evaluated and recorded, but nothing is blocked.
    public static let monitorOnly = "monitorOnly"
    /// Start of the local day that `Blocklist.blockedToday` counts (seconds since 1970), so the counters reset at midnight.
    public static let blockedTodayStart = "blockedTodayStart"
    public static let bootTime = "bootTime"
    /// Set once the built-in Apple Services group was created or offered, so an existing user is asked only once.
    public static let appleServicesOffered = "appleServicesOffered"
    public static let threatIntelCache = "threatIntelCache"
    /// The named sections of the All Rules list as JSON.
    public static let ruleSeparators = "ruleSeparators"
    /// The top to bottom evaluation order as a JSON array of ids, empty while precedence decides.
    public static let evaluationOrder = "evaluationOrder"
    /// Where each separator stands in the evaluation order as JSON, for while it is empty.
    public static let separatorPlaces = "separatorPlaces"
    /// The host groups as JSON.
    public static let hostGroups = "hostGroups"
    public static let portGroups = "portGroups"
    public static let schedules = "schedules"
    public static let hostsProfiles = "hostsProfiles"
    public static let hostsOriginal = "hostsOriginal"
    /// The current `FilterPause` as JSON, absent when not paused.
    public static let pause = "pause"
    /// Lockdown (panic mode) across restarts: "1" while engaged.
    public static let lockdown = "lockdown"
    /// JSON array of (process, provider) keys already reported as AI first contacts.
    public static let aiSeenContacts = "aiSeenContacts"
    /// User alert rules as a versioned JSON envelope (`CustomAlertRuleJSON`).
    public static let customAlertRules = "customAlertRules"
    /// JSON map of critical alert ids to the `occurredAt` that already triggered auto-lockdown,
    /// notifications and webhooks.
    public static let handledCriticalAlerts = "handledCriticalAlerts"
    public static let lanBaseline = "lanBaseline"
    /// Ransomware canary files Egron created (Security/Tripwire.swift), as TripwireMonitor JSON.
    public static let tripwireCanaries = "tripwireCanaries"
    /// Set once the built-in Known Trackers list was created or offered, so an existing user is asked only once.
    public static let trackerListOffered = "trackerListOffered"
    public static let loginSession = "loginSession"
    /// Per-app EWMA volume baselines plus the last folded minute bucket, as JSON (`VolumeBaselineState`).
    public static let volumeBaselines = "volumeBaselines"
    public static let alertFeedback = "alertFeedback"
    public static let offenseLedger = "offenseLedger"
    /// `DetectionPolicy` by finding kind, as JSON.
    public static let detectionPolicies = "detectionPolicies"
    /// Findings a detection policy already acted on, as JSON ids and dates.
    public static let handledReactions = "handledReactions"
    /// Saved Connection Log filters, as JSON.
    public static let logFilters = "logFilters"
}

/// SQLite persistence (WAL) under `~/Library/Application Support/Egron/`. All SQL is constant text with bound
/// parameters; models are stored as JSON blobs next to the few columns that need indexing.
public actor Store {
    public enum Location: Sendable {
        case memory
        case file(URL)
    }

    /// Schema migrations, applied in order. Append only: never edit a shipped migration.
    /// Each entry runs in one transaction and bumps `PRAGMA user_version`.
    static let migrations: [[StaticString]] = [
        [
            "CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
            "CREATE TABLE rule_groups (id TEXT PRIMARY KEY, sort_order INTEGER NOT NULL, json BLOB NOT NULL)",
            "CREATE TABLE rules (id TEXT PRIMARY KEY, group_id TEXT NOT NULL, sort_order INTEGER NOT NULL, enabled INTEGER NOT NULL, json BLOB NOT NULL)",
            "CREATE INDEX rules_group ON rules(group_id)",
            "CREATE TABLE app_groups (id TEXT PRIMARY KEY, json BLOB NOT NULL)",
            "CREATE TABLE profiles (id TEXT PRIMARY KEY, sort_order INTEGER NOT NULL, json BLOB NOT NULL)",
            "CREATE TABLE blocklists (id TEXT PRIMARY KEY, sort_order INTEGER NOT NULL, enabled INTEGER NOT NULL, json BLOB NOT NULL)",
            "CREATE TABLE blocklist_entries (list_id TEXT NOT NULL REFERENCES blocklists(id) ON DELETE CASCADE, value TEXT NOT NULL, PRIMARY KEY (list_id, value)) WITHOUT ROWID",
            "CREATE TABLE connections (id TEXT PRIMARY KEY, app_id TEXT NOT NULL, host TEXT NOT NULL, country_code TEXT, action TEXT NOT NULL, connection_count INTEGER NOT NULL, bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL, last_seen REAL NOT NULL, json BLOB NOT NULL)",
            "CREATE INDEX connections_last_seen ON connections(last_seen)",
            "CREATE TABLE traffic_buckets (resolution INTEGER NOT NULL, bucket_start INTEGER NOT NULL, app_id TEXT NOT NULL, bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL, connections INTEGER NOT NULL, denied INTEGER NOT NULL, PRIMARY KEY (resolution, bucket_start, app_id)) WITHOUT ROWID",
            "CREATE TABLE apps (id TEXT PRIMARY KEY, json BLOB NOT NULL)",
        ],
        [
            "CREATE TABLE connection_log (seq INTEGER PRIMARY KEY, at REAL NOT NULL, app_id TEXT NOT NULL, app_name TEXT NOT NULL, action TEXT NOT NULL, host TEXT NOT NULL, ip TEXT NOT NULL, port INTEGER NOT NULL, protocol TEXT NOT NULL, direction TEXT NOT NULL, interface TEXT NOT NULL, country TEXT NOT NULL, reason TEXT NOT NULL)",
            "CREATE INDEX connection_log_at ON connection_log(at)",
        ],
    ]

    public static var latestSchemaVersion: Int { migrations.count }

    private let db: SQLiteDatabase
    /// The database file's URL, or nil for an in-memory store. Callers that place sibling files
    /// (imported list files, exports) derive their location from this, never from `defaultURL()`.
    /// Nonisolated: an immutable Sendable constant, safe to read from any isolation domain.
    public nonisolated let url: URL?
    private let encoder: JSONEncoder = {
        let e = JSONEncoder(); e.dateEncodingStrategy = .secondsSince1970; e.outputFormatting = [.sortedKeys]; return e
    }()
    private let decoder: JSONDecoder = {
        let d = JSONDecoder(); d.dateDecodingStrategy = .secondsSince1970; return d
    }()

    public init(location: Location) throws {
        switch location {
        case .memory:
            db = try SQLiteDatabase(path: ":memory:")
            url = nil
        case .file(let fileURL):
            try FileManager.default.createDirectory(at: fileURL.deletingLastPathComponent(), withIntermediateDirectories: true)
            db = try SQLiteDatabase(path: fileURL.path)
            url = fileURL
            try db.execute("PRAGMA journal_mode = WAL")
            try db.execute("PRAGMA synchronous = NORMAL")
        }
        try db.execute("PRAGMA foreign_keys = ON")
        try Self.migrate(db)
    }

    public static func defaultURL() -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory() + "/Library/Application Support")
        return base.appendingPathComponent("Egron", isDirectory: true).appendingPathComponent("egron.sqlite")
    }

    private static func migrate(_ db: SQLiteDatabase) throws {
        let current = try db.userVersion
        guard current < migrations.count else { return }
        for version in current..<migrations.count {
            try db.transaction {
                for stmt in migrations[version] { try db.execute(stmt) }
                try db.setUserVersion(version + 1)
            }
        }
    }

    public var schemaVersion: Int { (try? db.userVersion) ?? 0 }

    public func setting(_ key: String) throws -> String? {
        try db.query("SELECT value FROM settings WHERE key = ?", [.text(key)]) { $0.text(0) }.first
    }

    public func setSetting(_ key: String, _ value: String) throws {
        try db.run("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                   [.text(key), .text(value)])
    }

    public func loadAppSettings() throws -> AppSettings {
        guard let s = try setting(StoreKey.appSettings), let d = s.data(using: .utf8),
              let v = try? decoder.decode(AppSettings.self, from: d) else { return AppSettings() }
        return v
    }

    public func saveAppSettings(_ settings: AppSettings) throws {
        try setSetting(StoreKey.appSettings, String(decoding: try encoder.encode(settings), as: UTF8.self))
    }

    public func loadSnapshot(connectionsSince: Date = .distantPast) throws -> StoreSnapshot {
        var s = StoreSnapshot()
        s.groups = try db.query("SELECT json FROM rule_groups ORDER BY sort_order, rowid", []) { try decoder.decode(RuleGroup.self, from: $0.data(0)) }
        s.rules = try db.query("SELECT json FROM rules ORDER BY group_id, sort_order, rowid", []) { try decoder.decode(Rule.self, from: $0.data(0)) }
        s.appGroups = try db.query("SELECT json FROM app_groups ORDER BY rowid", []) { try decoder.decode(AppGroup.self, from: $0.data(0)) }
        s.profiles = try db.query("SELECT json FROM profiles ORDER BY sort_order, rowid", []) { try decoder.decode(Profile.self, from: $0.data(0)) }
        // Per-row tolerance: a list this build cannot decode is skipped and logged, not fatal.
        // The row stays in SQLite (saves are upserts by id), so a future format change degrades
        // to "that list is missing" instead of "the app starts with an error and nothing loads".
        // Decoding must happen inside the query callback — SQLRow is only valid there.
        var lists = try db.query("SELECT json FROM blocklists ORDER BY sort_order, rowid", []) { row -> Blocklist? in
            do { return try decoder.decode(Blocklist.self, from: row.data(0)) }
            catch {
                storeLog.error("Skipping undecodable blocklist row: \(error.localizedDescription, privacy: .public)")
                return nil
            }
        }.compactMap { $0 }
        for i in lists.indices {
            let id = lists[i].id.uuidString
            lists[i].entries = try db.query("SELECT value FROM blocklist_entries WHERE list_id = ? ORDER BY value", [.text(id)]) { BlocklistEntry($0.text(0)) }.compactMap { $0 }
        }
        s.blocklists = lists
        s.connections = try db.query("SELECT json FROM connections WHERE last_seen >= ? ORDER BY last_seen DESC", [.date(connectionsSince)]) {
            try decoder.decode(Connection.self, from: $0.data(0))
        }
        s.trafficRows = try db.query("SELECT resolution, bucket_start, app_id, bytes_in, bytes_out, connections, denied FROM traffic_buckets", []) { r in
            TrafficLedger.Row(resolution: TrafficResolution(rawValue: Int(r.int(0))) ?? .minute, bucketStart: Int(r.int(1)), appID: r.text(2),
                              cell: .init(bytesIn: UInt64(max(0, r.int(3))), bytesOut: UInt64(max(0, r.int(4))), connections: Int(r.int(5)), denied: Int(r.int(6))))
        }
        return s
    }

    public func loadApps() throws -> [AppIdentity] {
        try db.query("SELECT json FROM apps", []) { try decoder.decode(AppIdentity.self, from: $0.data(0)) }
    }

    public func saveApps(_ apps: [AppIdentity]) throws {
        try db.transaction {
            for a in apps {
                try db.run("INSERT INTO apps (id, json) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET json = excluded.json",
                           [.text(a.id), .blob(try encoder.encode(a))])
            }
        }
    }

    // MARK: - Rules & groups

    public func save(rules: [Rule]) throws {
        try db.transaction {
            for r in rules {
                try db.run("INSERT INTO rules (id, group_id, sort_order, enabled, json) VALUES (?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET group_id = excluded.group_id, sort_order = excluded.sort_order, enabled = excluded.enabled, json = excluded.json",
                           [.text(r.id.uuidString), .text(r.groupID.uuidString), .int(r.sortOrder), .bool(r.isEnabled), .blob(try encoder.encode(r))])
            }
        }
    }

    public func deleteRules(ids: [UUID]) throws {
        try db.transaction { for id in ids { try db.run("DELETE FROM rules WHERE id = ?", [.text(id.uuidString)]) } }
    }

    public func save(groups: [RuleGroup]) throws {
        try db.transaction {
            for g in groups {
                try db.run("INSERT INTO rule_groups (id, sort_order, json) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET sort_order = excluded.sort_order, json = excluded.json",
                           [.text(g.id.uuidString), .int(g.sortOrder), .blob(try encoder.encode(g))])
            }
        }
    }

    public func deleteGroup(id: UUID) throws {
        try db.transaction {
            try db.run("DELETE FROM rules WHERE group_id = ?", [.text(id.uuidString)])
            try db.run("DELETE FROM rule_groups WHERE id = ?", [.text(id.uuidString)])
        }
    }

    public func save(appGroups: [AppGroup]) throws {
        try db.transaction {
            for g in appGroups {
                try db.run("INSERT INTO app_groups (id, json) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET json = excluded.json",
                           [.text(g.id.uuidString), .blob(try encoder.encode(g))])
            }
        }
    }

    public func deleteAppGroup(id: UUID) throws { try db.run("DELETE FROM app_groups WHERE id = ?", [.text(id.uuidString)]) }

    public func save(profiles: [Profile]) throws {
        try db.transaction {
            for p in profiles {
                try db.run("INSERT INTO profiles (id, sort_order, json) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET sort_order = excluded.sort_order, json = excluded.json",
                           [.text(p.id.uuidString), .int(p.sortOrder), .blob(try encoder.encode(p))])
            }
        }
    }

    public func deleteProfile(id: UUID) throws { try db.run("DELETE FROM profiles WHERE id = ?", [.text(id.uuidString)]) }

    public func save(blocklist list: Blocklist, replacingEntries: Bool = true) throws {
        var meta = list
        meta.entries = []
        let json = try encoder.encode(meta)
        try db.transaction {
            try db.run("INSERT INTO blocklists (id, sort_order, enabled, json) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET sort_order = excluded.sort_order, enabled = excluded.enabled, json = excluded.json",
                       [.text(list.id.uuidString), .int(list.sortOrder), .bool(list.isEnabled), .blob(json)])
            if replacingEntries {
                try db.run("DELETE FROM blocklist_entries WHERE list_id = ?", [.text(list.id.uuidString)])
                for e in list.entries {
                    try db.run("INSERT OR IGNORE INTO blocklist_entries (list_id, value) VALUES (?, ?)", [.text(list.id.uuidString), .text(e.value)])
                }
            }
        }
    }

    public func deleteBlocklist(id: UUID) throws { try db.run("DELETE FROM blocklists WHERE id = ?", [.text(id.uuidString)]) }

    // MARK: - Connections & traffic

    public func save(connections: [Connection]) throws {
        try db.transaction {
            for c in connections {
                try db.run("INSERT INTO connections (id, app_id, host, country_code, action, connection_count, bytes_in, bytes_out, last_seen, json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET action = excluded.action, connection_count = excluded.connection_count, bytes_in = excluded.bytes_in, bytes_out = excluded.bytes_out, last_seen = excluded.last_seen, country_code = excluded.country_code, json = excluded.json",
                           [.text(c.id), .text(c.app.id), .text(c.endpoint.displayHost), .optionalText(c.endpoint.geo?.countryCode),
                            .text(c.verdict.action.rawValue), .int(c.connectionCount), .int(Int64(clamping: c.bytesReceived)),
                            .int(Int64(clamping: c.bytesSent)), .date(c.lastSeen), .blob(try encoder.encode(c))])
            }
        }
    }

    public func connectionCount() throws -> Int {
        Int(try db.query("SELECT COUNT(*) FROM connections", []) { $0.int(0) }.first ?? 0)
    }

    public func save(trafficRows rows: [TrafficLedger.Row]) throws {
        try db.transaction {
            for r in rows {
                try db.run("INSERT INTO traffic_buckets (resolution, bucket_start, app_id, bytes_in, bytes_out, connections, denied) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(resolution, bucket_start, app_id) DO UPDATE SET bytes_in = excluded.bytes_in, bytes_out = excluded.bytes_out, connections = excluded.connections, denied = excluded.denied",
                           [.int(r.resolution.rawValue), .int(r.bucketStart), .text(r.appID), .int(Int64(clamping: r.cell.bytesIn)),
                            .int(Int64(clamping: r.cell.bytesOut)), .int(r.cell.connections), .int(r.cell.denied)])
            }
        }
    }

    /// Removes connection history and traffic aggregates. Rules, profiles and blocklists are untouched.
    public func clearHistory() throws {
        try db.transaction {
            try db.run("DELETE FROM connections")
            try db.run("DELETE FROM traffic_buckets")
            try db.run("DELETE FROM connection_log")
        }
    }

    public func pruneHistory(now: Date, connectionRetentionDays: Int, ledgerCutoffs: [TrafficResolution: Int]) throws {
        let cutoff = now.addingTimeInterval(-Double(max(1, connectionRetentionDays)) * 86_400)
        try db.transaction {
            try db.run("DELETE FROM connections WHERE last_seen < ?", [.date(cutoff)])
            for (res, start) in ledgerCutoffs {
                try db.run("DELETE FROM traffic_buckets WHERE resolution = ? AND bucket_start < ?", [.int(res.rawValue), .int(start)])
            }
        }
        try pruneLog(before: cutoff)
    }

    // MARK: - Connection log

    public func append(log entries: [LogEntry]) throws {
        try db.transaction {
            for e in entries {
                try db.run("INSERT INTO connection_log (at, app_id, app_name, action, host, ip, port, protocol, direction, interface, country, reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                           [.date(e.at), .text(e.appID), .text(e.appName), .text(e.action.rawValue), .text(e.host), .text(e.ip),
                            .int(Int(e.port)), .text(e.transport.rawValue), .text(e.direction.rawValue), .text(e.interface),
                            .text(e.country), .text(e.reason)])
            }
        }
    }

    /// Newest first.
    public func logEntries(_ query: LogQuery, since: Date, limit: Int = 1000, offset: Int = 0) throws -> [LogEntry] {
        let needle = query.text.trimmingCharacters(in: .whitespaces)
        let pattern = needle.isEmpty ? nil : "%" + needle.replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "%", with: "\\%").replacingOccurrences(of: "_", with: "\\_") + "%"
        // Each field that is filtered binds one text of its values between separators; the row matches when its own
        // value, between separators, is found in it. The statement stays fixed.
        return try db.query("SELECT seq, at, app_id, app_name, action, host, ip, port, protocol, direction, interface, country, reason FROM connection_log WHERE at >= ?1 AND (?2 IS NULL OR action = ?2) AND (?3 IS NULL OR app_name LIKE ?3 ESCAPE '\\' OR host LIKE ?3 ESCAPE '\\' OR ip LIKE ?3 ESCAPE '\\' OR CAST(port AS TEXT) LIKE ?3 ESCAPE '\\') AND (?6 IS NULL OR instr(?6, char(31) || app_name || char(31)) > 0) AND (?7 IS NULL OR instr(?7, char(31) || host || char(31)) > 0) AND (?8 IS NULL OR instr(?8, char(31) || ip || char(31)) > 0) AND (?9 IS NULL OR instr(?9, char(31) || CAST(port AS TEXT) || char(31)) > 0) AND (?10 IS NULL OR instr(?10, char(31) || protocol || char(31)) > 0) AND (?11 IS NULL OR instr(?11, char(31) || direction || char(31)) > 0) AND (?12 IS NULL OR instr(?12, char(31) || country || char(31)) > 0) AND (?13 IS NULL OR instr(?13, char(31) || interface || char(31)) > 0) AND (?14 IS NULL OR instr(?14, char(31) || reason || char(31)) > 0) ORDER BY at DESC, seq DESC LIMIT ?4 OFFSET ?5",
                            [.date(since), .optionalText(query.action?.rawValue), .optionalText(pattern), .int(limit), .int(offset),
                             .optionalText(query.bound(.application)), .optionalText(query.bound(.host)), .optionalText(query.bound(.address)),
                             .optionalText(query.bound(.port)), .optionalText(query.bound(.transport)), .optionalText(query.bound(.direction)),
                             .optionalText(query.bound(.country)), .optionalText(query.bound(.interface)), .optionalText(query.bound(.reason))]) { row in
            LogEntry(id: row.int(0), at: row.date(1), appID: row.text(2), appName: row.text(3),
                     action: RuleAction(rawValue: row.text(4)) ?? .deny, host: row.text(5), ip: row.text(6),
                     port: UInt16(clamping: row.int(7)), transport: TransportProtocol(rawValue: row.text(8)) ?? .tcp,
                     direction: TrafficDirection(rawValue: row.text(9)) ?? .outgoing, interface: row.text(10),
                     country: row.text(11), reason: row.text(12))
        }
    }

    /// Drops entries older than `cutoff` and all but the newest `keeping`.
    public func pruneLog(before cutoff: Date, keeping: Int = LogEntry.maximumKept) throws {
        try db.transaction {
            try db.run("DELETE FROM connection_log WHERE at < ?", [.date(cutoff)])
            try db.run("DELETE FROM connection_log WHERE seq <= (SELECT MAX(seq) FROM connection_log) - ?", [.int(keeping)])
        }
    }

    // MARK: - Whole-database operations

    /// Replaces rules/groups wholesale (used by "import rules, replace existing").
    public func replaceRules(groups: [RuleGroup], rules: [Rule]) throws {
        try db.transaction {
            try db.run("DELETE FROM rules")
            try db.run("DELETE FROM rule_groups")
        }
        try save(groups: groups)
        try save(rules: rules)
    }
}
