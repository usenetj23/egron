import Foundation
import Security

/// Where the API keys of credentialed blocklist feeds (`FeedAuth.apiKey`) are kept, keyed by list id. The key never
/// travels in a `Blocklist`'s JSON: not into the database, not to the filter extension.
public protocol FeedCredentialStore: Sendable {
    func apiKey(for listID: UUID) -> String?
    func setAPIKey(_ key: String, for listID: UUID) throws
    func removeAPIKey(for listID: UUID)
}

/// Production store: one generic password per list in the login Keychain, service `io.egron.app.feed`.
public struct KeychainFeedCredentialStore: FeedCredentialStore {
    public static let defaultService = "io.egron.app.feed"
    public let service: String

    /// The name the Keychain shows for the items.
    public let label: String

    public init(service: String = KeychainFeedCredentialStore.defaultService, label: String = "Egron blocklist feed") {
        self.service = service; self.label = label
    }

    private func query(_ listID: UUID) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
         kSecAttrAccount as String: listID.uuidString]
    }

    public func apiKey(for listID: UUID) -> String? {
        var q = query(listID)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess, let data = item as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    public func setAPIKey(_ key: String, for listID: UUID) throws {
        let data = Data(key.utf8)
        let update = SecItemUpdate(query(listID) as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if update == errSecSuccess { return }
        guard update == errSecItemNotFound else { throw KeychainLicenseVault.KeychainError(status: update) }
        var add = query(listID)
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        add[kSecAttrLabel as String] = label
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainLicenseVault.KeychainError(status: status) }
    }

    public func removeAPIKey(for listID: UUID) {
        _ = SecItemDelete(query(listID) as CFDictionary)
    }
}

/// Keeps keys in memory only: the default until the app installs the Keychain store, and the store tests use.
public final class InMemoryFeedCredentialStore: FeedCredentialStore, @unchecked Sendable {
    private let lock = NSLock()
    private var keys: [UUID: String] = [:]

    public init() {}

    public func apiKey(for listID: UUID) -> String? { lock.withLock { keys[listID] } }
    public func setAPIKey(_ key: String, for listID: UUID) throws { lock.withLock { keys[listID] = key } }
    public func removeAPIKey(for listID: UUID) { lock.withLock { _ = keys.removeValue(forKey: listID) } }
}
