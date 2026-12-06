//
//  AppModel+DNSResolver.swift
//  EgronUI
//
//  Wires the local DNS resolver (EgronCore/Net/DNSResolver.swift) to the
//  app: it starts when DNS protection is on, restarts when its settings change (the
//  resolver holds an immutable policy and upstream set) and stops when protection goes
//  off or the app shuts down.
//

import Foundation
import EgronCore

public enum DNSProxyState: Equatable, Sendable {
    case inactive, active
    case failed(String)
}

extension AppModel {
    /// Titles of the errors this file reports. A later successful start clears only these, never an
    /// unrelated error the user has not seen yet.
    static let dnsNotStartedTitle = "DNS protection not started"
    static let dnsStartFailedTitle = "DNS resolver failed to start"

    /// What the filter extension reports about its DNS proxy.
    public func setDNSProxyState(_ state: DNSProxyState) {
        guard dnsProxyState != state else { return }
        dnsProxyState = state
        refreshListener()
    }

    private var dnsProxySettings: DNSProxySettings {
        DNSProxySettings(blockedSuffixes: settings.dnsBlockedSuffixes + sentSinkholeDomains, overrides: settings.dnsOverrides,
                         sinkholeAddress: settings.dnsSinkholeAddress, upstream: settings.dnsUpstreamURL,
                         blockedTypes: settings.dnsBlockedTypes.compactMap(UInt16.init(exactly:)))
    }

    /// Applies the DNS settings: to the filter extension, and to the loopback listener when the extension does not
    /// answer DNS (a build without it, or a Mac that did not allow it).
    public func refreshDNSResolver() {
        sentSinkholeDomains = settings.dnsProtectionEnabled && settings.dnsSinkholeBlocklists ? sinkholeDomains() : []
        onDNSProxyChanged?(settings.dnsProtectionEnabled ? dnsProxySettings : nil)
        refreshListener()
    }

    /// Restarts the local DNS resolver to match the current settings.
    ///
    /// The resolver listens on 127.0.0.1:5354; applications reach it only when their DNS
    /// points there (system settings or the filter extension). When no valid upstream is
    /// configured the resolver could not answer anything, so it is not started and the
    /// reason surfaces through `lastError` instead of silently half-working.
    private func refreshListener() {
        dnsResolver?.stop()
        dnsResolver = nil
        dnsResolverRunning = false
        guard settings.dnsProtectionEnabled, dnsProxyState != .active else {
            clearDNSError()
            return
        }

        let policy = dnsProxySettings.policy
        let parsed = DNSUpstreamSet.parse(settings.dnsUpstreamURL)
        guard let upstreams = parsed.set else {
            // The filter extension needs no upstream: without one it asks the server each query was meant for.
            if onDNSProxyChanged != nil && parsed.rejected.isEmpty { clearDNSError(); return }
            lastError = ModelError(title: Self.dnsNotStartedTitle,
                                   message: parsed.rejected.isEmpty
                                       ? "No valid upstream resolver configured. Add one in Settings → Security → DNS Protection (for example 1.1.1.1 or https://cloudflare-dns.com/dns-query)."
                                       : "Rejected upstream entries: \(parsed.rejected.joined(separator: ", "))")
            return
        }

        let resolver = DNSResolver(policy: policy, upstreams: upstreams)
        do {
            let port = try resolver.start(port: dnsResolverPort)
            dnsResolver = resolver
            dnsResolverRunning = true
            clearDNSError()
            NSLog("Egron: DNS resolver listening on 127.0.0.1:%d, upstreams: %@", port, upstreams.description)
        } catch {
            lastError = ModelError(title: Self.dnsStartFailedTitle,
                                   message: "\(error)")
        }
    }

    /// Clears `lastError` only when it is one of the DNS errors above.
    private func clearDNSError() {
        guard let title = lastError?.title,
              title == Self.dnsNotStartedTitle || title == Self.dnsStartFailedTitle else { return }
        lastError = nil
    }
}
