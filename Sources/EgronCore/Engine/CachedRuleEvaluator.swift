import Foundation

extension RuleEngine.Configuration {
    /// Cheap identity of a configuration: everything evaluation reads, and nothing it does not.
    ///
    /// Rules are hashed by the fields that decide a verdict, not their match statistics (`matchCount`, `lastMatchedAt`
    /// change with every connection and would throw the compiled engine away each time). Blocklists are hashed by
    /// identity, state and size only (entries can number in the hundreds of thousands).
    public var fingerprint: Int {
        var h = Hasher()
        for rule in rules {
            h.combine(rule.id); h.combine(rule.name); h.combine(rule.action); h.combine(rule.condition); h.combine(rule.isEnabled)
            h.combine(rule.createdAt); h.combine(rule.lifetime); h.combine(rule.groupID); h.combine(rule.isPriority)
            h.combine(rule.exceptionForBlocklistID); h.combine(rule.isUnapproved)
        }
        h.combine(groups); h.combine(appGroups); h.combine(profile); h.combine(mode); h.combine(filterEnabled)
        h.combine(allowIncomingFromLocalNetwork); h.combine(pause); h.combine(lockdown); h.combine(monitorOnly)
        h.combine(order); h.combine(hostGroups); h.combine(portGroups)
        for list in blocklists {
            h.combine(list.id); h.combine(list.name); h.combine(list.isEnabled); h.combine(list.entries.count); h.combine(list.updatedAt)
            h.combine(list.scope)
        }
        return h.finalize()
    }
}

/// The production `RuleEvaluating`: compiles a `RuleEngine` once per configuration and reuses it until the configuration changes. Thread-safe.
public final class CachedRuleEvaluator: RuleEvaluating, @unchecked Sendable {
    private let lock = NSLock()
    private var compiled: (fingerprint: Int, engine: RuleEngine)?
    /// Resolves remote IPs to country codes for geo rule conditions; nil keeps geo rules inert.
    private let countryLookup: (@Sendable (String) -> String?)?

    public init(countryLookup: (@Sendable (String) -> String?)? = nil) {
        self.countryLookup = countryLookup
    }

    public func engine(for configuration: FilterConfiguration) -> RuleEngine {
        let fingerprint = configuration.fingerprint
        lock.lock()
        let previous = compiled
        lock.unlock()
        if let previous, previous.fingerprint == fingerprint { return previous.engine }
        let engine = RuleEngine(configuration, reusing: previous?.engine, countryLookup: countryLookup)
        lock.lock()
        compiled = (fingerprint, engine)
        lock.unlock()
        return engine
    }

    public func evaluate(_ flow: FlowDescriptor, configuration: FilterConfiguration, now: Date) -> Verdict {
        engine(for: configuration).evaluate(flow, now: now)
    }
}
