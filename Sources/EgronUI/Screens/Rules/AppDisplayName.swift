import AppKit
import EgronCore

/// Turns the identity a rule carries into the name a person recognises. Rule file imports store the
/// bundle identifier as the app's name — that was all the export contained — so the stored name is the
/// last resort, never the first choice: a rule about `com.googlecode.iterm2` should read "iTerm2" in the
/// list. Lookups consult running applications, then Launch Services, then the bundle on disk; the result
/// is cached for the session, so a freshly installed app appears under its real name after a relaunch.
enum AppDisplayName {
    private static var cache: [String: String] = [:]
    private static let lock = NSLock()

    static func resolve(_ matcher: AppMatcher, appGroups: [AppGroup]) -> String {
        switch matcher {
        case .any: "Any app"
        case .appleServices: "Apple Services"
        case .group(let id): (appGroups.first { $0.id == id }?.name).map { "\($0) (group)" } ?? "Missing app group"
        case .app(let ref): resolve(ref)
        }
    }

    static func resolve(_ ref: AppRef) -> String {
        let key: String
        if let bundleID = ref.bundleID, !bundleID.isEmpty { key = "bundle:\(bundleID)" }
        else if let path = ref.path, !path.isEmpty { key = "path:\(path)" }
        else { key = "name:\(ref.name)" }
        lock.lock()
        let cached = cache[key]
        lock.unlock()
        if let cached { return cached }
        let resolved = lookup(ref)
        lock.lock()
        cache[key] = resolved
        lock.unlock()
        return resolved
    }

    private static func lookup(_ ref: AppRef) -> String {
        if let bundleID = ref.bundleID, !bundleID.isEmpty {
            if let running = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID).first?.localizedName,
               !running.isEmpty {
                return running
            }
            if let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID),
               let name = displayName(at: url), !name.isEmpty {
                return name
            }
        }
        if let path = ref.path, !path.isEmpty {
            // Rule files store paths without the leading slash; try the path as stored and, when
            // that file is missing, the absolute form. Display only — rule matching is untouched.
            for candidate in [path, path.hasPrefix("/") ? path : "/" + path] {
                let url = URL(fileURLWithPath: candidate)
                guard FileManager.default.fileExists(atPath: url.path) else { continue }
                if let name = displayName(at: enclosingBundle(around: url) ?? url), !name.isEmpty { return name }
            }
        }
        return ref.name
    }

    /// The .app a path lives in: /Applications/X.app/Contents/MacOS/x → /Applications/X.app.
    private static func enclosingBundle(around url: URL) -> URL? {
        var candidate = url.deletingLastPathComponent()
        for _ in 0..<8 {
            if candidate.pathExtension == "app" { return candidate }
            let parent = candidate.deletingLastPathComponent()
            if parent.path == candidate.path { break }
            candidate = parent
        }
        return nil
    }

    private static func displayName(at url: URL) -> String? {
        guard let bundle = Bundle(url: url) else { return nil }
        let info = bundle.localizedInfoDictionary ?? bundle.infoDictionary
        return (info?["CFBundleDisplayName"] as? String) ?? (info?["CFBundleName"] as? String)
    }
}