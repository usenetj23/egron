import Foundation

/// CSV fields that are safe to open in a spreadsheet.
enum CSV {
    static func field(_ value: String) -> String {
        // A leading =, +, - or @ would run as a formula in a spreadsheet; remote hosts choose some of these strings.
        let safe = value.first.map { "=+-@\t\r".contains($0) } == true ? "'" + value : value
        guard safe.contains(where: { ",\"\r\n".contains($0) }) else { return safe }
        return "\"" + safe.replacingOccurrences(of: "\"", with: "\"\"") + "\""
    }

    static func line(_ fields: [String]) -> String { fields.map(field).joined(separator: ",") + "\r\n" }
}
