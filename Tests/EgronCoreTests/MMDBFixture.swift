import Foundation

/// A tiny MaxMind-format database in which every IPv4 address has the same record, so lookups can be tested
/// without shipping a second real database.
enum MMDBFixture {
    indirect enum Value {
        case string(String), uint(UInt32), map([(String, Value)])
    }

    static func database(type: String, record: Value, buildEpoch: UInt32 = 1_790_000_000) -> Data {
        var out = Data()
        // One node whose two records both point at the data section: node_count (1) + 16 + offset 0.
        for _ in 0..<2 { out.append(contentsOf: [0, 0, 17]) }
        out.append(Data(repeating: 0, count: 16))
        out.append(encode(record))
        out.append(Data([0xAB, 0xCD, 0xEF]) + Data("MaxMind.com".utf8))
        out.append(encode(.map([("node_count", .uint(1)), ("record_size", .uint(24)), ("ip_version", .uint(4)),
                                ("database_type", .string(type)), ("build_epoch", .uint(buildEpoch)),
                                ("binary_format_major_version", .uint(2))])))
        return out
    }

    private static func encode(_ value: Value) -> Data {
        func control(type: UInt8, size: Int) -> Data {
            size < 29 ? Data([type << 5 | UInt8(size)]) : Data([type << 5 | 29, UInt8(size - 29)])
        }
        switch value {
        case .string(let s): return control(type: 2, size: s.utf8.count) + Data(s.utf8)
        case .uint(let u): return control(type: 6, size: 4) + withUnsafeBytes(of: u.bigEndian) { Data($0) }
        case .map(let pairs):
            return pairs.reduce(control(type: 7, size: pairs.count)) { $0 + encode(.string($1.0)) + encode($1.1) }
        }
    }

    static func owners() -> Data {
        database(type: "DBIP-ASN-Lite (compat=GeoLite2-ASN)", record: .map([
            ("autonomous_system_number", .uint(64500)),
            ("autonomous_system_organization", .string("Example Networks Ltd")),
        ]))
    }
}
