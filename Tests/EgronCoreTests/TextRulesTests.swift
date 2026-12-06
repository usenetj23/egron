import Foundation
import Testing

/// User-visible text never contains an em dash, an en dash, a middle dot or a bullet (docs/ARCHITECTURE.md, Text
/// rules). Strings live in every target, so this scans the source tree instead of rendered views: any of these
/// characters on a line of code (comments excluded) fails the test with its location.
@Suite("Text rules")
struct TextRulesTests {
    private static let banned: Set<Character> = ["\u{2014}", "\u{2013}", "\u{00B7}", "\u{2022}"]

    private static var sourceRoots: [URL] {
        let repo = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        return [repo.appendingPathComponent("Sources"), repo.appendingPathComponent("Extension")]
    }

    /// The part of a line that is code: nothing for comment lines, and the text before a trailing `// ` comment.
    static func codePart(of line: String) -> Substring {
        let trimmed = line.drop { $0 == " " || $0 == "\t" }
        if trimmed.hasPrefix("//") || trimmed.hasPrefix("/*") || trimmed.hasPrefix("*") { return "" }
        if let comment = line.range(of: " // ") { return line[..<comment.lowerBound] }
        return Substring(line)
    }

    @Test("No source line outside comments contains a banned character")
    func sourcesAreClean() throws {
        var offenders: [String] = []
        for root in Self.sourceRoots {
            guard let files = FileManager.default.enumerator(at: root, includingPropertiesForKeys: nil) else { continue }
            for case let url as URL in files where url.pathExtension == "swift" {
                let text = try String(contentsOf: url, encoding: .utf8)
                for (index, line) in text.components(separatedBy: "\n").enumerated()
                where Self.codePart(of: line).contains(where: Self.banned.contains) {
                    offenders.append("\(url.lastPathComponent):\(index + 1)")
                }
            }
        }
        #expect(offenders.isEmpty, "banned characters in user-visible text at \(offenders.joined(separator: ", "))")
    }

    @Test("Comments may use any punctuation")
    func commentsAreIgnored() {
        #expect(Self.codePart(of: "    /// A note \u{2014} with a dash").isEmpty)
        #expect(Self.codePart(of: "let x = 1 // trailing \u{2014} note") == "let x = 1")
        #expect(Self.codePart(of: "Text(\"a \u{00B7} b\")").contains("\u{00B7}"))
    }
}
