import Foundation

// MARK: - AI traffic governance
//
// Ported from Wiretap (AGPL-3.0-or-later), `backend/detection/aiwatch.py`.
//
// Wiretap's framing, kept: since agents, copilots and MCP servers became
// everyday software, the sensitive question is not only "who does my computer
// talk to" but "which AI tools ship what data to which model providers". This
// answers it from flow metadata only — destinations, volumes, process names.
// Payload content is never seen by Egron's network extension at all, and
// nothing leaves the Mac.
//
// What ports cleanly and what does not:
//
//   * The provider registry ports as-is (21 entries, Wiretap's exact domain
//     lists), plus a clearly separated Egron block for the agent platforms the
//     task list names but Wiretap never carried (Ollama Cloud, Windsurf, Replit,
//     Lovable, Bolt, Character.AI, Poe, Manus). `AIContact.addedByEgron` records
//     every domain this file adds inside an otherwise-Wiretap entry, so the
//     provenance stays auditable rather than silently blended.
//   * Wiretap's matcher is a plain domain-suffix test. Egron keeps that as the
//     first pass (parity) and adds a registrable-domain pass through
//     `DomainName.baseDomain(of:)`, which uses the Public Suffix List when one is
//     installed. That catches provider endpoints that share the registrable
//     domain without being a literal subdomain of a Wiretap entry — the common
//     case being cloud-hosted deployments. Known limit, deliberately not
//     papered over: a host like `bedrock-runtime.us-east-1.amazonaws.com` has a
//     registrable domain of `amazonaws.com` (shared hosting), which is not in the
//     registry, so regional cloud endpoints stay unmatched. Matching them by label
//     search would flag other tenants' buckets, which is worse.
//   * Wiretap's SHADOW_AI / upload-spike accounting is fed one packet at a time.
//     Egron has 24 h aggregated `Connection`s, so the same accounting is a pure
//     function over the snapshot: byte totals per (process, provider), and
//     "first contact" becomes a diff against a caller-held set of keys rather
//     than in-process memory. That is on purpose — the parent can persist that
//     set across launches, which makes "first time this app talked to Anthropic"
//     mean its first time ever, not its first time since the app restarted.

/// One registry row.
public struct AIContact: Sendable, Codable, Hashable {
    /// Stable registry key, e.g. `openai` — use it for persistence and settings.
    public let id: String
    /// Display name, e.g. `OpenAI`.
    public let provider: String
    /// Domains matched (all lowercase). First-party endpoints only, as Wiretap
    /// keeps it: no CDNs shared with unrelated apps.
    public let domains: [String]
    /// False for Egron's own entries, so the UI can say where a match came from.
    public let isWiretapEntry: Bool
    /// Domains added inside a Wiretap entry (empty when the row is pure parity).
    public let addedByEgron: [String]

    public init(id: String, provider: String, isWiretapEntry: Bool, domains: [String], addedByEgron: [String] = []) {
        self.id = id; self.provider = provider; self.domains = domains
        self.isWiretapEntry = isWiretapEntry; self.addedByEgron = addedByEgron
    }
}

public enum AIWatch {
    /// Wiretap `AI_SERVICES`, domain lists verbatim, in Wiretap's order, then
    /// Egron's additions. Provenance is explicit on every row.
    public static let registry: [AIContact] = [
        AIContact(id: "openai", provider: "OpenAI", isWiretapEntry: true,
                  domains: ["api.openai.com", "chatgpt.com", "openai.com", "oaiusercontent.com"]),
        AIContact(id: "anthropic", provider: "Anthropic", isWiretapEntry: true,
                  domains: ["api.anthropic.com", "claude.ai", "anthropic.com"]),
        // Egron added aistudio.google.com (AI Studio is the endpoint the task list
        // names and Wiretap's row pre-dates it).
        AIContact(id: "google_ai", provider: "Google AI", isWiretapEntry: true,
                  domains: ["generativelanguage.googleapis.com", "aiplatform.googleapis.com",
                            "gemini.google.com", "aistudio.google.com"],
                  addedByEgron: ["aistudio.google.com"]),
        AIContact(id: "mistral", provider: "Mistral", isWiretapEntry: true,
                  domains: ["api.mistral.ai", "mistral.ai"]),
        // Egron added x.ai and grok.com: Wiretap only carried the API host.
        AIContact(id: "xai", provider: "xAI", isWiretapEntry: true,
                  domains: ["api.x.ai", "x.ai", "grok.com"], addedByEgron: ["x.ai", "grok.com"]),
        AIContact(id: "deepseek", provider: "DeepSeek", isWiretapEntry: true,
                  domains: ["api.deepseek.com", "deepseek.com"]),
        AIContact(id: "cohere", provider: "Cohere", isWiretapEntry: true,
                  domains: ["api.cohere.com", "cohere.ai"]),
        AIContact(id: "groq", provider: "Groq", isWiretapEntry: true, domains: ["api.groq.com"]),
        AIContact(id: "together", provider: "Together", isWiretapEntry: true,
                  domains: ["api.together.xyz", "together.ai"]),
        AIContact(id: "fireworks", provider: "Fireworks", isWiretapEntry: true,
                  domains: ["api.fireworks.ai", "fireworks.ai"]),
        AIContact(id: "replicate", provider: "Replicate", isWiretapEntry: true,
                  domains: ["api.replicate.com", "replicate.com"]),
        AIContact(id: "huggingface", provider: "Hugging Face", isWiretapEntry: true,
                  domains: ["huggingface.co", "api-inference.huggingface.co", "hf.co"]),
        AIContact(id: "perplexity", provider: "Perplexity", isWiretapEntry: true,
                  domains: ["api.perplexity.ai", "perplexity.ai"]),
        AIContact(id: "copilot", provider: "Microsoft Copilot", isWiretapEntry: true,
                  domains: ["copilot.microsoft.com", "api.githubcopilot.com", "copilot-proxy.githubusercontent.com"]),
        AIContact(id: "cursor", provider: "Cursor", isWiretapEntry: true,
                  domains: ["api2.cursor.sh", "api3.cursor.sh", "cursor.sh", "repo42.cursor.sh"]),
        AIContact(id: "stability", provider: "Stability AI", isWiretapEntry: true,
                  domains: ["api.stability.ai", "stability.ai"]),
        AIContact(id: "elevenlabs", provider: "ElevenLabs", isWiretapEntry: true,
                  domains: ["api.elevenlabs.io", "elevenlabs.io"]),
        AIContact(id: "openrouter", provider: "OpenRouter", isWiretapEntry: true, domains: ["openrouter.ai"]),
        AIContact(id: "bedrock", provider: "AWS Bedrock", isWiretapEntry: true,
                  domains: ["bedrock-runtime.amazonaws.com"]),
        AIContact(id: "azure_openai", provider: "Azure OpenAI", isWiretapEntry: true, domains: ["openai.azure.com"]),
        AIContact(id: "cognition", provider: "Cognition", isWiretapEntry: true, domains: ["devin.ai", "api.devin.ai"]),

        // ── Egron additions (not in Wiretap) ───────────────────────────────
        // Curated the same way: vendor first-party domains only. These names are
        // agent platforms the user asked to watch; re-verify them when the
        // registry is next refreshed — vendors do move hosts.
        AIContact(id: "ollama", provider: "Ollama", isWiretapEntry: false, domains: ["ollama.com"]),
        AIContact(id: "windsurf", provider: "Windsurf", isWiretapEntry: false, domains: ["windsurf.com", "codeium.com"]),
        AIContact(id: "replit", provider: "Replit", isWiretapEntry: false, domains: ["replit.com", "replit.dev"]),
        AIContact(id: "lovable", provider: "Lovable", isWiretapEntry: false, domains: ["lovable.dev"]),
        AIContact(id: "bolt", provider: "Bolt", isWiretapEntry: false, domains: ["bolt.new"]),
        AIContact(id: "character_ai", provider: "Character.AI", isWiretapEntry: false, domains: ["character.ai"]),
        AIContact(id: "poe", provider: "Poe", isWiretapEntry: false, domains: ["poe.com"]),
        AIContact(id: "manus", provider: "Manus", isWiretapEntry: false, domains: ["manus.im", "manus.ai"]),
    ]

    /// Wiretap `KNOWN_AI_CLIENTS`: IDEs, agents and CLIs that are *expected* to
    /// talk to model providers. Anything else reaching an AI endpoint is the
    /// signal a supply-chain or prompt-injection incident produces.
    public static let knownAIClients: Set<String> = [
        "cursor", "code", "code - insiders", "windsurf", "zed", "copilot",
        "claude", "claude-code", "aider", "continue", "cody", "tabnine",
        "devin", "codeium", "supermaven", "kiro", "trae", "void",
    ]

    /// Wiretap `MCP_HINTS`: fragments of a lowercased name/path that make a
    /// process look like an MCP server. Local MCP servers run with user
    /// privileges and are the new plugin attack surface.
    public static let mcpHints: [String] = [
        "mcp-server", "mcp_server", "-mcp", "mcp@", "modelcontextprotocol", "/mcp/", "\\mcp\\",
    ]

    /// Registry key → row, and the registrable-domain index used by the fallback
    /// pass. Both are built on first use, so they reflect the Public Suffix List
    /// installed by then (`DomainName.install(publicSuffixList:)`) — install it at
    /// startup, before the first match, to get PSL-precise grouping.
    static let byKey: [String: AIContact] = Dictionary(uniqueKeysWithValues: registry.map { ($0.id, $0) })

    static let byRegistrableDomain: [String: String] = {
        var index: [String: String] = [:]
        for entry in registry {
            for domain in entry.domains {
                let registrable = DomainName.baseDomain(of: domain)
                // Insert-once: registry order wins, so an Egron row can never
                // steal a registrable domain a Wiretap row already owns.
                if index[registrable] == nil { index[registrable] = entry.id }
            }
        }
        return index
    }()

    // MARK: matching

    /// Registry key whose domains cover `host`, or nil. IP literals never match —
    /// a provider is a name, and an IP-only flow has no governance answer.
    public static func matchKey(host: String?) -> String? {
        guard let host, !host.isEmpty else { return nil }
        let h = DomainName.normalize(host)
        guard !h.isEmpty, IPAddress(h) == nil else { return nil }

        // Wiretap parity: exact or proper-subdomain match.
        for entry in registry where entry.domains.contains(where: { DomainName.matches(host: h, domain: $0) }) {
            return entry.id
        }
        // Egron fallback: the registrable domain (PSL-aware). A host under a
        // shared host provider resolves to its own registrable name, so this only
        // fires when the name really is the provider's.
        let registrable = DomainName.baseDomain(of: h)
        return registrable == h ? nil : byRegistrableDomain[registrable]
    }

    /// Display provider name for a host, or nil.
    public static func match(host: String?) -> String? {
        matchKey(host: host).flatMap { byKey[$0]?.provider }
    }

    /// Convenience over `Connection.endpoint.host` (Egron normalizes hosts, but
    /// connections restored from an older store may not be).
    public static func match(connection: Connection) -> String? {
        match(host: connection.endpoint.host)
    }

    public static func looksLikeMCPServer(processName: String, path: String? = nil) -> Bool {
        let haystack = "\(processName) \(path ?? "")".lowercased()
        return mcpHints.contains { haystack.contains($0) }
    }

    /// Wiretap's test: the name, or a prefix of it, is an expected AI client.
    public static func isExpectedAIClient(_ processName: String) -> Bool {
        let proc = processName.lowercased()
        return knownAIClients.contains(proc) || knownAIClients.contains { proc.hasPrefix($0) }
    }

    // MARK: accounting

    /// Process × provider byte row. Named tuple so callers can read `.provider`.
    public typealias MatrixRow = (process: String, provider: String, bytesOut: UInt64, bytesIn: UInt64, contacts: Int)

    /// "Cursor uploaded 2.3 MB to Anthropic today" as a fact, not a guess.
    ///
    /// Outgoing flows only: an incoming-initiated flow's `bytesSent` is a reply,
    /// not an upload, and mixing the two would invent uploads. Sorted by upload
    /// volume (Wiretap's `activity()` order), process as tie-break so a run is
    /// reproducible.
    public static func perProcessMatrix(connections: [Connection]) -> [MatrixRow] {
        struct Acc { var out: UInt64 = 0; var inb: UInt64 = 0; var contacts = 0 }
        var rows: [String: [String: Acc]] = [:]
        for c in connections where c.direction == .outgoing {
            guard let provider = match(host: c.endpoint.host) else { continue }
            var acc = rows[c.app.name, default: [:]][provider, default: Acc()]
            acc.out += c.bytesSent
            acc.inb += c.bytesReceived
            acc.contacts += 1
            rows[c.app.name, default: [:]][provider] = acc
        }
        var out: [MatrixRow] = []
        for (process, byProvider) in rows {
            for (provider, acc) in byProvider {
                out.append((process, provider, acc.out, acc.inb, acc.contacts))
            }
        }
        return out.sorted {
            if $0.bytesOut != $1.bytesOut { return $0.bytesOut > $1.bytesOut }
            if $0.process != $1.process { return $0.process < $1.process }
            return $0.provider < $1.provider
        }
    }

    /// The key set `firstContacts(previous:)` diffs against. Persist this and
    /// "first contact" survives relaunches.
    public static func contactKey(process: String, provider: String) -> String {
        "\(process.lowercased())|\(provider)"
    }

    public static func seenContacts(connections: [Connection]) -> Set<String> {
        var keys: Set<String> = []
        for c in connections where c.direction == .outgoing {
            guard let key = matchKey(host: c.endpoint.host) else { continue }
            keys.insert(contactKey(process: c.app.name, provider: key))
        }
        return keys
    }

    /// A (process, provider) pair seen for the first time.
    public struct NewContact: Sendable, Codable, Hashable {
        public let process: String
        /// Display provider name.
        public let provider: String
        /// Registry key (stable id).
        public let providerID: String
        public let host: String
        public let bytesOut: UInt64
        public let firstSeen: Date
        /// Wiretap's expectation flag: IDEs/agents/CLIs are normal AI clients.
        public let isExpectedClient: Bool
        public let looksLikeMCPServer: Bool

        public init(process: String, provider: String, providerID: String, host: String,
                    bytesOut: UInt64, firstSeen: Date, isExpectedClient: Bool, looksLikeMCPServer: Bool) {
            self.process = process; self.provider = provider; self.providerID = providerID; self.host = host
            self.bytesOut = bytesOut; self.firstSeen = firstSeen
            self.isExpectedClient = isExpectedClient; self.looksLikeMCPServer = looksLikeMCPServer
        }

        /// Wiretap's SHADOW_AI wording.
        public var message: String {
            "\(process) contacted \(provider) for the first time; verify this AI usage is expected"
        }
    }

    /// New (process, provider) pairs in `connections` given the keys in
    /// `previous`, and the keys to persist afterwards.
    ///
    /// `shadowAIOnly` mirrors Wiretap's gate: an expected AI client (Cursor, VS
    /// Code, claude, aider…) is not news unless it looks like an MCP server, so
    /// its contacts do not raise SHADOW_AI. Set it to false to enumerate every
    /// first contact for a table, regardless of expectation.
    /// Sorted by (process, provider) so the run is deterministic.
    public static func firstContacts(connections: [Connection], previous: Set<String>,
                                    shadowAIOnly: Bool = true) -> (new: [NewContact], keys: Set<String>) {
        struct Acc {
            var process: String
            var providerID: String
            var bytesOut: UInt64 = 0
            var firstSeen = Date.distantFuture
            var host = ""
            var mcp = false
        }
        var pairs: [String: Acc] = [:]     // contactKey → accounting
        for c in connections where c.direction == .outgoing {
            guard let providerID = matchKey(host: c.endpoint.host) else { continue }
            let key = contactKey(process: c.app.name, provider: providerID)
            var acc = pairs[key] ?? Acc(process: c.app.name, providerID: providerID)
            acc.bytesOut += c.bytesSent
            acc.firstSeen = min(acc.firstSeen, c.firstSeen)
            // Prefer a named host over an IP-only record.
            if acc.host.isEmpty, c.endpoint.host != nil { acc.host = c.endpoint.displayHost }
            // Wiretap tests name AND path — a local MCP server hides in either.
            acc.mcp = acc.mcp || looksLikeMCPServer(processName: c.app.name, path: c.app.path)
            pairs[key] = acc
        }

        var new: [NewContact] = []
        for (key, acc) in pairs where !previous.contains(key) {
            guard let row = byKey[acc.providerID] else { continue }
            let expected = isExpectedAIClient(acc.process)
            if shadowAIOnly && expected && !acc.mcp { continue }
            new.append(NewContact(process: acc.process, provider: row.provider, providerID: row.id,
                                  host: acc.host.isEmpty ? "unknown host" : acc.host,
                                  bytesOut: acc.bytesOut, firstSeen: acc.firstSeen,
                                  isExpectedClient: expected, looksLikeMCPServer: acc.mcp))
        }
        let keys = previous.union(Set(pairs.keys))
        let sorted = new.sorted {
            if $0.process != $1.process { return $0.process < $1.process }
            return $0.provider < $1.provider
        }
        return (sorted, keys)
    }

    // MARK: volume

    /// Wiretap `AI_UPLOAD_SPIKE`: bytes pushed to AI endpoints inside a window.
    /// Returns nil under the threshold. Wiretap's default is 50 MB / 3600 s.
    public struct AIUploadVolume: Sendable, Hashable {
        public let bytesOut: UInt64
        public let window: TimeInterval
        /// Provider display names involved, sorted.
        public let providers: [String]
        public var megabytes: Double { Double(bytesOut) / (1024 * 1024) }

        public var message: String {
            String(format: "%.0f MB uploaded to AI services in the last %d min, ", megabytes, Int(window / 60))
            + "mass export pattern (codebase/documents into a model?)"
        }
    }

    public static func uploadVolume(connections: [Connection], window: TimeInterval = 3600, now: Date) -> AIUploadVolume? {
        let cutoff = now.addingTimeInterval(-window)
        var total: UInt64 = 0
        var providers: Set<String> = []
        for c in connections where c.direction == .outgoing && c.lastSeen >= cutoff {
            guard let key = matchKey(host: c.endpoint.host), let name = byKey[key]?.provider else { continue }
            total += c.bytesSent
            providers.insert(name)
        }
        guard total > 0 else { return nil }
        return AIUploadVolume(bytesOut: total, window: window, providers: providers.sorted())
    }
}
