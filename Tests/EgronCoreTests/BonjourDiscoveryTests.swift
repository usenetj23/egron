import Foundation
import Testing
@testable import EgronCore

// Classification, browse-plan bookkeeping and the LanDevice mapping are the parts that can
// be tested hermetically, and they are the parts with judgement in them. `BonjourWatcher`
// itself is deliberately untested here: it is dns_sd browsing against mDNSResponder, which
// would make the suite depend on whatever happens to be advertising on the machine running
// it. The dns_sd chain (browse → resolve → GetAddrInfo) was exercised by hand against the
// daemon instead — it reports an AirPlay receiver on this machine's LAN, resolves to its
// target host, and answers `127.0.0.1` / `::1` alongside the LAN address, which is why
// `usableAddresses` filters the way it does.

@Suite("Bonjour service classification")
struct BonjourClassificationTests {
    private let kinds: [(String, BonjourServiceKind)] = [
        // Printing.
        ("_printer._tcp", .printer), ("_ipp._tcp", .printer), ("_ipps._tcp", .printer),
        ("_ipp-tls._tcp", .printer), ("_pdl._tcp", .printer), ("_pdl-datastream._tcp", .printer),
        // Scanning.
        ("_scanner._tcp", .scanner), ("_uscan._tcp", .scanner), ("_scan._tcp", .scanner),
        ("_uscans._tcp", .scanner),
        // AirPlay / Apple TV.
        ("_airplay._tcp", .airplayTV), ("_raop._tcp", .airplayTV), ("_mediaremotetv._tcp", .airplayTV),
        // HomeKit.
        ("_hap._tcp", .homeKitHome), ("_hap._udp", .homeKitHome),
        // Casting and streaming endpoints.
        ("_googlecast._tcp", .castDevice), ("_spotify-connect._tcp", .spotifyConnect),
        // File services, remote control, remote shells.
        ("_smb._tcp", .fileShare), ("_afpovertcp._tcp", .fileShare), ("_webdav._tcp", .fileShare),
        ("_rfb._tcp", .remoteDesktop), ("_ssh._tcp", .ssh),
        // Cameras.
        ("_ptp._tcp", .camera),
    ]

    @Test("Every curated service type maps to its kind")
    func curatedTypes() {
        for (type, kind) in kinds {
            #expect(BonjourServiceKind.classify(serviceType: type) == kind, "classification of \(type)")
        }
    }

    @Test("The table and the classifier agree, so adding an entry cannot be ignored")
    func tableAgreesWithClassifier() {
        for (type, kind) in BonjourServiceKind.dnsServiceTypes {
            #expect(BonjourServiceKind.classify(serviceType: type) == kind, "table entry \(type)")
            // Keys must already be canonical browse strings, or dedupe silently misses.
            #expect(BonjourBrowsePlan.normalized(serviceType: type) == type, "key \(type) is not normalized")
        }
        #expect(BonjourBrowsePlan.defaultServiceTypes.count == BonjourServiceKind.dnsServiceTypes.count)
    }

    @Test("Wire, domain, sub-type and case spellings all classify the same way")
    func tolerantSpellings() {
        // dns_sd reports regtypes with a trailing dot.
        #expect(BonjourServiceKind.classify(serviceType: "_airplay._tcp.") == .airplayTV)
        // A caller that spelled the browse domain into the type.
        #expect(BonjourServiceKind.classify(serviceType: "_ipp._tcp.local.") == .printer)
        // Sub-type browse strings carry their labels after a comma.
        #expect(BonjourServiceKind.classify(serviceType: "_ipp._tcp,laserjet=._tcp") == .printer)
        #expect(BonjourServiceKind.classify(serviceType: " _SMB._TCP ") == .fileShare)
        #expect(BonjourServiceKind.classify(serviceType: "_HAP._UDP") == .homeKitHome)
    }

    @Test("Real types we have not labelled stay .other instead of being guessed")
    func unknownTypes() {
        // Present on a real LAN, no kind of their own yet — see the note on `dnsServiceTypes`.
        for type in ["_http._tcp", "_matterc._udp", "_miio._udp", "_androidtvremote2._tcp",
                     "_companion-link._tcp", "_workstation._tcp", "_home-sharing._tcp"] {
            #expect(BonjourServiceKind.classify(serviceType: type) == .other, "\(type) should stay .other")
        }
    }

    @Test("Not a service type at all is .other, never a guess")
    func malformedTypes() {
        for junk in ["", "   ", "http", "_ipp", "._tcp", "_ipp ._tcp", "_ipp.smb._tcp",
                     "_ipp._quic", "ipp._tcp", "_-ipp._tcp"] {
            #expect(BonjourServiceKind.classify(serviceType: junk) == .other, "\(junk) should be .other")
        }
    }

    @Test("kindHint labels every case, so a device list never renders an empty kind")
    func kindHints() {
        for kind in BonjourServiceKind.allCases {
            #expect(!kind.kindHint.isEmpty)
        }
        #expect(BonjourServiceKind.other.kindHint == "Bonjour service")
        // `_raop._tcp` is AirPlay audio, so the label must not claim "Apple TV".
        #expect(!BonjourServiceKind.airplayTV.kindHint.contains("TV"))
    }
}

@Suite("Bonjour browse plan")
struct BonjourBrowsePlanTests {
    @Test("The default plan is the curated list, valid and deduped")
    func defaultPlan() {
        let plan = BonjourBrowsePlan()
        #expect(plan.browsableServiceTypes == BonjourBrowsePlan.defaultServiceTypes.sorted())
        #expect(plan.rejectedServiceTypes.isEmpty)
        #expect(plan.browsableServiceTypes.contains("_ipp._tcp"))
        #expect(plan.browsableServiceTypes.contains("_googlecast._tcp"))
    }

    @Test("Types are normalized and deduped: one spelling, one browser")
    func dedupe() {
        let plan = BonjourBrowsePlan(serviceTypes: ["_IPP._TCP.", "_ipp._tcp", "_ipp._tcp.local",
                                                    "_hap._udp", "printer", "", "garbage", "_ssh._tcp"])
        #expect(plan.browsableServiceTypes == ["_ipp._tcp", "_hap._udp", "_ssh._tcp"])
        #expect(plan.rejectedServiceTypes == ["printer", "", "garbage"])
    }

    @Test("Browsers are bounded: the plan splits into windows, nothing is dropped")
    func windows() {
        let plan = BonjourBrowsePlan(serviceTypes: ["_ipp._tcp", "_smb._tcp", "_ssh._tcp",
                                                    "_airplay._tcp", "_raop._tcp"],
                                     maxSimultaneousBrowsers: 2)
        #expect(plan.browserWindows.count == 3)
        #expect(plan.windowCount == 3)
        #expect(plan.browserWindows.map(\.count) == [2, 2, 1])
        #expect(plan.browserWindows.flatMap { $0 } == plan.browsableServiceTypes)
        for window in plan.browserWindows {
            #expect(window.count <= plan.maxSimultaneousBrowsers)
        }
        #expect(plan.browserWindows[0] == ["_ipp._tcp", "_smb._tcp"])
    }

    @Test("The curated list fits the default cap in whole windows")
    func defaultWindows() {
        let plan = BonjourBrowsePlan()
        let types = plan.browsableServiceTypes
        #expect(plan.windowCount == (types.count + plan.maxSimultaneousBrowsers - 1) / plan.maxSimultaneousBrowsers)
        #expect(plan.browserWindows.dropLast().allSatisfy { $0.count == plan.maxSimultaneousBrowsers })
        #expect(plan.browserWindows.flatMap { $0 }.count == types.count)
    }

    @Test("A zero or negative browser cap is clamped, never an infinite window loop")
    func clampedCap() {
        for cap in [0, -5] {
            let plan = BonjourBrowsePlan(serviceTypes: ["_ipp._tcp"], maxSimultaneousBrowsers: cap)
            #expect(plan.maxSimultaneousBrowsers == 1)
            #expect(plan.windowCount == 1)
        }
    }

    @Test("An empty plan browses nothing rather than everything")
    func emptyPlan() {
        let plan = BonjourBrowsePlan(serviceTypes: [])
        #expect(plan.browsableServiceTypes.isEmpty)
        #expect(plan.browserWindows.isEmpty)
        #expect(plan.windowCount == 0)
    }

    @Test("Normalization keeps only what DNSServiceBrowse would accept")
    func normalization() {
        #expect(BonjourBrowsePlan.normalized(serviceType: "_GoogleCast._TCP") == "_googlecast._tcp")
        #expect(BonjourBrowsePlan.normalized(serviceType: "_printer._tcp.") == "_printer._tcp")
        #expect(BonjourBrowsePlan.normalized(serviceType: "_scanner._tcp.local.") == "_scanner._tcp")
        #expect(BonjourBrowsePlan.normalized(serviceType: "_scan._sub._ipp._tcp") == nil)  // sub-type form is not a browse type
        #expect(BonjourBrowsePlan.normalized(serviceType: "_airplay._tcp,live=._tcp") == "_airplay._tcp")
    }
}

@Suite("Bonjour answer → LanDevice")
struct BonjourDeviceMappingTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    @Test("A resolved printer becomes a .mdns device, trailing dot trimmed")
    func resolvedPrinter() throws {
        let device = try #require(bonjourDevice(hostName: "Brother DCP-T435W.local.",
                                                addresses: ["192.168.1.40"],
                                                serviceType: "_ipp._tcp", interfaceName: "en0", now: now))
        #expect(device.ip == "192.168.1.40")
        #expect(device.hostname == "Brother DCP-T435W.local")
        #expect(device.interface == "en0")
        #expect(device.source == .mdns)
        #expect(device.mac == nil)
        #expect(device.vendor == nil)
        #expect(device.flags.isEmpty)
        #expect(device.firstSeen == now && device.lastSeen == now)
        #expect(device.id == "192.168.1.40")
    }

    @Test("The instance name, not the wire full name, is the hostname")
    func instanceNameWins() throws {
        // dns_sd's browse callback unescapes the instance name; the full name
        // (`MacBook\032Pro._airplay._tcp.local.`) is not used.
        let device = try #require(bonjourDevice(hostName: "MacBook Pro", addresses: ["192.168.1.16"],
                                                serviceType: "_airplay._tcp", interfaceName: "en14", now: now))
        #expect(device.hostname == "MacBook Pro")
        #expect(device.displayName == "MacBook Pro")
    }

    @Test("No usable address means no device — an address is never invented")
    func unusableAddresses() {
        for addresses in [[], [""], ["127.0.0.1"], ["::1"], ["::1%lo0"], ["127.5.5.5"],
                          ["0.0.0.0"], ["224.0.0.251"], ["ff02::fb"], ["not an ip"], ["%en0"]] {
            #expect(bonjourDevice(hostName: "Printer.local.", addresses: addresses,
                                  serviceType: "_printer._tcp", interfaceName: "en0", now: now) == nil,
                    "no device expected from \(addresses)")
        }
    }

    @Test("Loopback and multicast answers are dropped, a real one alongside them is kept")
    func mixedAnswers() throws {
        // Exactly what resolving this machine's own Bonjour target name returns.
        let device = try #require(bonjourDevice(hostName: "MacBook Pro",
                                                addresses: ["::1", "127.0.0.1", "224.0.0.251", "192.168.1.16"],
                                                serviceType: "_airplay._tcp", interfaceName: "en14", now: now))
        #expect(device.ip == "192.168.1.16")
    }

    @Test("Address choice is deterministic: site-local IPv4 before link-local IPv6")
    func addressPreference() {
        #expect(BonjourDiscovery.usableAddresses(["fe80::82a:f97c:f002:eeb1%en14", "192.168.1.40", "10.0.0.5"])
                == ["10.0.0.5", "192.168.1.40", "fe80::82a:f97c:f002:eeb1"])
        // Reverse arrival order gives the same pick.
        let forwards = bonjourDevice(hostName: "p", addresses: ["fe80::1%en0", "192.168.1.40"],
                                     serviceType: "_ipp._tcp", interfaceName: "en0", now: now)?.ip
        let backwards = bonjourDevice(hostName: "p", addresses: ["192.168.1.40", "fe80::1%en0"],
                                      serviceType: "_ipp._tcp", interfaceName: "en0", now: now)?.ip
        #expect(forwards == "192.168.1.40" && backwards == "192.168.1.40")
    }

    @Test("Link-local only is still a device: a neighbour, not a phantom")
    func linkLocalOnly() throws {
        let device = try #require(bonjourDevice(hostName: "thread-border-router",
                                                addresses: ["fe80::2aa:bbff:fecc:dd01%en8"],
                                                serviceType: "_ptp._tcp", interfaceName: "en8", now: now))
        #expect(device.ip == "fe80::2aa:bbff:fecc:dd01")
        #expect(device.isLinkLocal)
        #expect(LanDevices.lanVisible(device))
    }

    @Test("A missing instance name leaves hostname nil, but keeps the address")
    func anonymousService() throws {
        let device = try #require(bonjourDevice(hostName: nil, addresses: ["192.168.1.9"],
                                                serviceType: "_ssh._tcp", interfaceName: "en0", now: now))
        #expect(device.hostname == nil)
        #expect(device.ip == "192.168.1.9")
        #expect(device.displayName == "192.168.1.9")
        let dotted = bonjourDevice(hostName: "   .", addresses: ["192.168.1.9"],
                                   serviceType: "_ssh._tcp", interfaceName: "en0", now: now)
        #expect(dotted?.hostname == nil)
    }

    @Test("Bonjour names an ARP-known device without outranking ARP")
    func mergeKeepsArp() throws {
        let arp = LanDevice(ip: "192.168.1.40", interface: "en0", mac: "3c:22:fb:1a:2b:3c",
                            source: .arp, firstSeen: now, lastSeen: now)
        let mdns = try #require(bonjourDevice(hostName: "Brother DCP-T435W", addresses: ["192.168.1.40"],
                                              serviceType: "_ipp._tcp", interfaceName: "en0",
                                              now: now.addingTimeInterval(60)))
        let merged = LanDevices.merge([arp], [mdns], at: now)
        #expect(merged.count == 1)
        let device = try #require(merged.first)
        #expect(device.source == .arp)
        #expect(device.hostname == "Brother DCP-T435W")
        #expect(device.mac == "3C:22:FB:1A:2B:3C")
    }

    @Test("Dedupe key is stable per instance/interface/address, and spellings do not matter")
    func hitKeys() {
        let base = BonjourDiscovery.hitKey(instance: "Brother DCP-T435W", serviceType: "_ipp._tcp",
                                           interfaceName: "en0", ip: "192.168.1.40")
        #expect(BonjourDiscovery.hitKey(instance: "Brother DCP-T435W", serviceType: "_IPP._TCP.local.",
                                        interfaceName: "en0", ip: "192.168.1.40") == base)
        // Different address, interface, instance or service type is different information.
        #expect(BonjourDiscovery.hitKey(instance: "Brother DCP-T435W", serviceType: "_ipp._tcp",
                                        interfaceName: "en0", ip: "192.168.1.41") != base)
        #expect(BonjourDiscovery.hitKey(instance: "Brother DCP-T435W", serviceType: "_scanner._tcp",
                                        interfaceName: "en0", ip: "192.168.1.40") != base)
        #expect(BonjourDiscovery.hitKey(instance: "Brother DCP-T435W", serviceType: "_ipp._tcp",
                                        interfaceName: "en8", ip: "192.168.1.40") != base)
        #expect(BonjourDiscovery.hitKey(instance: nil, serviceType: "_ipp._tcp",
                                        interfaceName: "en0", ip: "192.168.1.40") != base)
    }
}

#if canImport(dnssd)
@Suite("Bonjour watcher lifecycle")
struct BonjourWatcherTests {
    /// Not a network test: an empty plan opens no browser, so nothing is sent and nothing can
    /// answer. What it does check is the part that can hang — `stop()` tears down on the
    /// watcher's serial queue and finishes the stream, which fires
    /// `continuation.onTermination` on that same queue; if that handler ran its teardown
    /// synchronously it would deadlock. Also checks `start`/`advance`/`stop` in any order.
    @Test("start, advance and stop are idempotent, and the result stream terminates")
    func emptyPlanLifecycle() async {
        let watcher = BonjourWatcher(plan: BonjourBrowsePlan(serviceTypes: []))
        let results = watcher.results()
        watcher.start()
        watcher.advance()
        watcher.start()
        watcher.stop()
        watcher.stop()
        var collected: [BonjourWatcher.Observation] = []
        for await observation in results { collected.append(observation) }
        #expect(collected.isEmpty)
    }

    @Test("Everything the refresh loop passes around is Sendable")
    func sendable() {
        func requireSendable<T: Sendable>(_ value: T) { _ = value }
        requireSendable(BonjourServiceKind.printer)
        requireSendable(BonjourBrowsePlan())
        requireSendable(BonjourBrowsePlan.defaultServiceTypes)
        requireSendable(bonjourDevice(hostName: "x", addresses: ["192.168.1.2"],
                                      serviceType: "_ssh._tcp", interfaceName: "en0"))
        requireSendable(BonjourWatcher(plan: BonjourBrowsePlan(serviceTypes: [])))
    }
}
#endif
