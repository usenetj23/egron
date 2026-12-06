import Foundation

/// Which applications count as “browsers” for `BlocklistScope.browsersOnly`.
///
/// Bundle identifiers of the browsers shipping on macOS plus their common
/// helper/network processes. The name fallback exists because a filtered
/// connection is attributed to the process that opened it, and some browsers
/// report a helper name without a bundle identifier the set covers. Matching
/// is deliberately conservative: an unknown app is NOT a browser, so a
/// browsers-only list can never over-block.
public enum KnownBrowsers {
    public static let bundleIDs: Set<String> = [
        "com.apple.Safari",
        "com.apple.SafariTechnologyPreview",
        "com.google.Chrome",
        "com.google.Chrome.helper",
        "org.mozilla.firefox",
        "org.mozilla.firefoxdeveloperedition",
        "com.brave.Browser",
        "com.microsoft.edgemac",
        "company.thebrowser.Browser",          // Arc
        "com.operasoftware.Opera",
        "com.vivaldi.Vivaldi",
        "app.zen-browser.zen",
        "com.kagi.kagimacOS",                  // Orion
        "io.gitlab.librewolf-community",
        "net.waterfox.waterfox",
        "org.torproject.torbrowser",
    ]

    /// Substring markers for the name fallback (helper processes, un-bundled builds).
    /// Matched as whole words only, so “Arc” never matches “Archive Utility”.
    static let nameMarkers: [String] = [
        "Safari", "Chrome", "Firefox", "Brave", "Edge", "Arc", "Opera", "Vivaldi", "Chromium",
    ]

    public static func isBrowser(_ app: AppIdentity) -> Bool {
        if let bundleID = app.bundleID, bundleIDs.contains(bundleID) { return true }
        if let helper = app.helperBundleID, bundleIDs.contains(helper) { return true }
        let words = app.name.split(whereSeparator: { !$0.isLetter && !$0.isNumber }).map { $0.lowercased() }
        return words.contains { word in nameMarkers.contains { $0.lowercased() == word } }
    }
}