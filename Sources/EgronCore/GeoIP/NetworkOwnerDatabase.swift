import Foundation

/// Who operates the network an address belongs to.
public struct NetworkOwner: Sendable, Equatable, Hashable {
    public var number: Int
    public var organization: String

    public init(number: Int, organization: String) {
        self.number = number; self.organization = organization
    }
}

/// Offline owner lookups in an ASN database (DB-IP ASN Lite or GeoLite2 ASN). No address leaves the Mac.
public final class NetworkOwnerDatabase: @unchecked Sendable {
    private let lock = NSLock()
    private var reader: MMDBReader?

    public init(contentsOf url: URL? = nil) { load(contentsOf: url) }

    public var isLoaded: Bool { lock.withLock { reader != nil } }

    public func load(contentsOf url: URL?) {
        let next = url.flatMap { try? MMDBReader(url: $0) }
        lock.withLock { reader = next }
    }

    public func owner(ip: String) -> NetworkOwner? {
        guard let address = IPAddress(ip), !MMDBGeoIP.isNonRoutable(address),
              let record = lock.withLock({ reader })?.lookup(ip),
              let organization = record["autonomous_system_organization"]?.stringValue else { return nil }
        return NetworkOwner(number: record["autonomous_system_number"]?.doubleValue.map(Int.init) ?? 0, organization: organization)
    }
}
