import Foundation
import Network
import CoreWLAN
import CoreLocation
import EgronCore

/// Whether macOS lets Egron read the Wi-Fi network name, which it ties to Location access.
public enum WiFiNameAccess: Sendable, Hashable {
    case notDetermined, denied, authorised

    static func from(_ status: CLAuthorizationStatus) -> WiFiNameAccess {
        switch status {
        case .notDetermined: .notDetermined
        case .authorizedAlways: .authorised
        default: .denied
        }
    }
}

/// Reports the current network for automatic profile switching. Only the network name is read here, never the
/// location (`HomeLocator` reads that, only for the map and only when the user chose it). Location access is requested
/// only from `requestAccess()`, never at launch.
final class NetworkWatcher: NSObject, CLLocationManagerDelegate {
    private let monitor = NWPathMonitor()
    private let queue = DispatchQueue(label: "io.egron.network-watcher")
    private let manager = CLLocationManager()
    private let onChange: @MainActor (NetworkContext) -> Void
    private let onAccess: @MainActor (WiFiNameAccess) -> Void
    private var path: NWPath?

    /// Calls `onChange` and `onAccess` on the main actor, now and after every change.
    init(onChange: @escaping @MainActor (NetworkContext) -> Void, onAccess: @escaping @MainActor (WiFiNameAccess) -> Void) {
        self.onChange = onChange
        self.onAccess = onAccess
        super.init()
        manager.delegate = self
        onAccess(WiFiNameAccess.from(manager.authorizationStatus))
        monitor.pathUpdateHandler = { [weak self] path in
            Task { @MainActor in
                self?.path = path
                self?.report()
            }
        }
        monitor.start(queue: queue)
    }

    deinit { monitor.cancel() }

    func requestAccess() { manager.requestWhenInUseAuthorization() }

    private func report() {
        guard let path else { return }
        let authorised = WiFiNameAccess.from(manager.authorizationStatus) == .authorised
        onChange(NetworkContext(ssid: authorised && path.usesInterfaceType(.wifi) ? CWWiFiClient.shared().interface()?.ssid() : nil,
                                isEthernet: path.status == .satisfied && path.usesInterfaceType(.wiredEthernet)))
    }

    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        let status = manager.authorizationStatus
        Task { @MainActor in
            onAccess(WiFiNameAccess.from(status))
            report()
        }
    }
}

/// The current Wi-Fi access point. macOS returns nil unless Location access was granted
/// (the same permission the network name needs), so callers only ask once the name is known.
enum WiFiState {
    static func currentBSSID() -> String? {
        CWWiFiClient.shared().interface()?.bssid()
    }
}
