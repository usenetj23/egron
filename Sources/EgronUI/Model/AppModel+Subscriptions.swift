import Foundation
import EgronCore

extension AppModel {
    /// Fills each credentialed list's API key from `feedCredentials`. A key still stored in the list's JSON (saved by
    /// an earlier build) moves to the credential store, and the list is saved again without it.
    func restoreFeedCredentials() {
        for i in blocklists.indices {
            guard var auth = blocklists[i].feedAuth else { continue }
            let id = blocklists[i].id
            if !auth.apiKey.isEmpty {
                do {
                    try feedCredentials.setAPIKey(auth.apiKey, for: id)
                    persist(.blocklist(blocklists[i], withEntries: false))
                } catch {
                    log.error("Could not move a feed credential to the Keychain: \(error.localizedDescription, privacy: .public)")
                }
            } else {
                auth.apiKey = feedCredentials.apiKey(for: id) ?? ""
                blocklists[i].feedAuth = auth
            }
        }
    }

    /// Keeps a list's API key in `feedCredentials`; an empty key removes the stored one.
    func storeFeedCredential(_ auth: FeedAuth?, for id: UUID) {
        guard let key = auth?.apiKey, !key.isEmpty else { feedCredentials.removeAPIKey(for: id); return }
        do { try feedCredentials.setAPIKey(key, for: id) }
        catch { log.error("Could not save a feed credential to the Keychain: \(error.localizedDescription, privacy: .public)") }
    }

    /// Subscribes to the list at `url` (HTTPS only) and turns it on in the active profile. `feedAuth` carries
    /// Basic-auth credentials for feeds that demand them (a Sekoia IOC Collection, for example); they are stored
    /// with the list and sent on every refresh. `csvColumn` names the indicator column for CSV feeds and is
    /// stored with the list so refreshes read it the same way. Subscribing to an address that is already a list
    /// downloads that list again. Throws when the download cannot be used; nothing is created then.
    @discardableResult
    public func subscribeToBlocklist(url: URL, name: String? = nil, feedAuth: FeedAuth? = nil, csvColumn: Int? = nil) async throws -> Blocklist {
        let auth = feedAuth
        if let existing = blocklists.first(where: { $0.remoteURL == url }) {
            // Re-entering credentials for a list that is already subscribed updates them before the refresh.
            if let i = blocklists.firstIndex(where: { $0.id == existing.id }), let auth, !auth.isEmpty,
               blocklists[i].feedAuth != auth {
                blocklists[i].feedAuth = auth
                storeFeedCredential(auth, for: blocklists[i].id)
                persist(.blocklist(blocklists[i], withEntries: false))
            }
            await refreshBlocklist(existing.id)
            if let list = blocklists.first(where: { $0.id == existing.id }) {
                if let error = list.lastError { throw NSError(domain: "io.egron", code: 3, userInfo: [NSLocalizedDescriptionKey: error]) }
                return list
            }
        }
        let parsed = try await Task.detached(priority: .userInitiated) { try await BlocklistDownload.fetch(url, auth: auth, csvColumn: csvColumn) }.value
        // Looked up again after the await so two overlapping subscriptions to one address cannot both create a list.
        if let i = blocklists.firstIndex(where: { $0.remoteURL == url }) {
            apply(.success(parsed), toListAt: i, at: clock())
            return blocklists[i]
        }
        let now = clock()
        var list = Blocklist(name: name ?? Self.subscriptionName(for: url),
                             summary: "A list you subscribed to. Egron downloads it again as often as the list asks (every week by default) and keeps the last good copy if a download fails. It reads the list as data only: one domain, address or range per line.",
                             source: .remote(url: url), entries: parsed.entries, updatedAt: now,
                             sortOrder: (blocklists.map(\.sortOrder).max() ?? -1) + 1, feedAuth: auth,
                             feedCsvColumn: csvColumn)
        list.checkedAt = now
        list.skippedLines = parsed.rejectedLines
        list.subscriptionInterval = parsed.refreshInterval
        storeFeedCredential(auth, for: list.id)
        blocklists.append(list)
        if var p = activeProfile { p.enabledBlocklistIDs.insert(list.id); updateProfile(p) }
        persist(.blocklist(list, withEntries: true))
        pushConfiguration()
        return list
    }

    /// Downloads a subscribed list now and records the result with `apply`.
    public func refreshBlocklist(_ id: UUID) async {
        guard let url = blocklists.first(where: { $0.id == id })?.remoteURL, !refreshingBlocklistIDs.contains(id) else { return }
        refreshingBlocklistIDs.insert(id)
        defer { refreshingBlocklistIDs.remove(id) }
        let auth = blocklists.first(where: { $0.id == id })?.feedAuth
        let csvColumn = blocklists.first(where: { $0.id == id })?.feedCsvColumn
        let result = await Task.detached(priority: .utility) { () -> Result<BlocklistParser.Result, Error> in
            do { return .success(try await BlocklistDownload.fetch(url, auth: auth, csvColumn: csvColumn)) } catch { return .failure(error) }
        }.value
        if case .failure(let error) = result, error is CancellationError || (error as? URLError)?.code == .cancelled { return }
        // The list may have been removed, or its address changed, while it downloaded.
        guard let i = blocklists.firstIndex(where: { $0.id == id }), blocklists[i].remoteURL == url else { return }
        apply(result, toListAt: i, at: clock())
    }

    /// Starts a download for every subscribed list that is due (`BlocklistDownload.isDue`). Runs at launch and then once a minute.
    /// Does nothing while the user has turned automatic updates off (`AppSettings.autoUpdateBlocklists`).
    func refreshDueBlocklists(now: Date = Date()) {
        guard settings.autoUpdateBlocklists else { return }
        for list in blocklists where BlocklistDownload.isDue(list, now: now) && !refreshingBlocklistIDs.contains(list.id) {
            let id = list.id
            Task { [weak self] in await self?.refreshBlocklist(id) }
        }
    }

    /// Records a download. New entries replace the old ones only when they differ, so the filter is sent a list again
    /// only when its content changed; a failure leaves the entries as they were.
    func apply(_ result: Result<BlocklistParser.Result, Error>, toListAt i: Int, at now: Date) {
        blocklists[i].checkedAt = now
        switch result {
        case .success(let parsed):
            blocklists[i].lastError = nil
            blocklists[i].skippedLines = parsed.rejectedLines
            blocklists[i].subscriptionInterval = parsed.refreshInterval
            if Set(parsed.entries.map(\.value)) != Set(blocklists[i].entries.map(\.value)) {
                blocklists[i].entries = parsed.entries
                blocklists[i].updatedAt = now
                persist(.blocklist(blocklists[i], withEntries: true))
                pushConfiguration()
                return
            }
        case .failure(let error):
            blocklists[i].lastError = error.localizedDescription
            log.error("Blocklist download failed: \(error.localizedDescription, privacy: .public)")
        }
        persist(.blocklist(blocklists[i], withEntries: false))
    }

    /// "light.txt" from raw.githubusercontent.com reads poorly; the host and file name together say where a list is from.
    static func subscriptionName(for url: URL) -> String {
        let file = url.lastPathComponent
        let host = url.host() ?? url.absoluteString
        return file.isEmpty || file == "/" ? host : "\(file) (\(host))"
    }
}
