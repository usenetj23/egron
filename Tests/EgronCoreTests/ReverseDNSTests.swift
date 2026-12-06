import Foundation
import Testing
@testable import EgronCore

@Suite("Reverse DNS")
struct ReverseDNSTests {
    @Test func socketAddressesCarryTheirOwnLength() throws {
        let v4 = try #require(ReverseDNS.socketAddress(for: "192.0.2.1"))
        #expect(Int(v4.length) == MemoryLayout<sockaddr_in>.size)
        #expect(v4.storage.ss_family == sa_family_t(AF_INET))
        #expect(v4.storage.ss_len == UInt8(MemoryLayout<sockaddr_in>.size))

        let v6 = try #require(ReverseDNS.socketAddress(for: "2001:db8::1"))
        #expect(Int(v6.length) == MemoryLayout<sockaddr_in6>.size)
        #expect(v6.storage.ss_family == sa_family_t(AF_INET6))
    }

    @Test func invalidAddressesAreRejected() {
        #expect(ReverseDNS.socketAddress(for: "not an ip") == nil)
        #expect(ReverseDNS.socketAddress(for: "") == nil)
    }

    @Test func loopbackResolvesWithoutCrashing() async {
        #expect(await ReverseDNS.lookup(ip: "127.0.0.1") != nil)
        _ = await ReverseDNS.lookup(ip: "::1")
    }
}
