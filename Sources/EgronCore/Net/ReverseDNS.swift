import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// Best-effort reverse DNS (PTR) for external IPs, used to label graph nodes,
/// classify traffic and score privacy when the kernel reported no hostname.
/// A PTR query only reveals the IP to its own owner's DNS zone — the same
/// infrastructure the connection already used — and results are cached.
public enum ReverseDNS: Sendable {
    /// Resolve one IP. Returns nil on any failure (no PTR record is normal).
    public static func lookup(ip: String) async -> String? {
        await withCheckedContinuation { continuation in
            // getnameinfo is blocking; hop off the cooperative pool via a
            // detached thread so we never stall the concurrency executor.
            Thread.detachNewThread {
                guard var address = socketAddress(for: ip) else {
                    continuation.resume(returning: nil); return
                }
                var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                let length = address.length
                let result: Int32 = withUnsafePointer(to: &address.storage) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        getnameinfo(sa, length,
                                    &host, socklen_t(NI_MAXHOST), nil, 0, NI_NAMEREQD)
                    }
                }
                let name = result == 0 ? String(decoding: host.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self).lowercased() : nil
                continuation.resume(returning: (name?.isEmpty ?? true) ? nil : name)
            }
        }
    }

    /// The socket address for a literal IPv4 or IPv6 address, with the length getnameinfo
    /// needs for that family. Nil when `ip` is not a literal address.
    static func socketAddress(for ip: String) -> (storage: sockaddr_storage, length: socklen_t)? {
        var storage = sockaddr_storage()
        if ip.contains(":") {
            var v6 = sockaddr_in6()
            guard inet_pton(AF_INET6, ip, &v6.sin6_addr) == 1 else { return nil }
            v6.sin6_family = sa_family_t(AF_INET6)
            v6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            copy(v6, into: &storage)
            return (storage, socklen_t(MemoryLayout<sockaddr_in6>.size))
        }
        var v4 = sockaddr_in()
        guard inet_pton(AF_INET, ip, &v4.sin_addr) == 1 else { return nil }
        v4.sin_family = sa_family_t(AF_INET)
        v4.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        copy(v4, into: &storage)
        return (storage, socklen_t(MemoryLayout<sockaddr_in>.size))
    }

    /// Copies a smaller socket address into the start of a `sockaddr_storage`.
    private static func copy<T>(_ value: T, into storage: inout sockaddr_storage) {
        withUnsafeBytes(of: value) { source in
            withUnsafeMutableBytes(of: &storage) { target in
                target.copyMemory(from: UnsafeRawBufferPointer(rebasing: source.prefix(target.count)))
            }
        }
    }
}
