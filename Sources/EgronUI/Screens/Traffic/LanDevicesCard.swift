import SwiftUI
import EgronCore

/// The LAN map from the system's own ARP/NDP tables: who is on the network, who made them
/// (OUI vendor), and whether their MAC is a private/randomised one. No scanning is done —
/// Egron only reads neighbours macOS already saw.
struct LanDevicesCard: View {
    @Environment(AppModel.self) private var model
    /// A device not seen for this long is treated as gone and drops off the card.
    static let presenceWindow: TimeInterval = 6 * 3600

    private var shown: [LanDevice] {
        LanDevices.recent(model.lanDevices, within: LanDevicesCard.presenceWindow)
            .filter { LanDevices.lanVisible($0) }
            .sorted { ($0.displayName).lowercased() < ($1.displayName).lowercased() }
    }

    var body: some View {
        let devices = shown
        SectionCard("LAN devices", accessory: {
            Text(devices.isEmpty ? "none yet" : "\(devices.count)")
                .font(.caption).foregroundStyle(.secondary)
        }) {
            if devices.isEmpty {
                Text("No neighbours seen yet. Egron reads the system ARP and NDP tables every minute: devices appear once macOS has talked to them.")
                    .font(.callout).foregroundStyle(.secondary)
                    .padding(.vertical, Theme.Spacing.s)
            } else {
                VStack(spacing: 0) {
                    ForEach(devices.prefix(12)) { device in
                        row(device)
                        if device.id != devices.prefix(12).last?.id { Divider() }
                    }
                    if devices.count > 12 {
                        Text("+\(devices.count - 12) more").font(.caption).foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, alignment: .leading).padding(.top, Theme.Spacing.xs)
                    }
                }
            }
        }
        .collapsible()
    }

    private func row(_ device: LanDevice) -> some View {
        HStack(spacing: Theme.Spacing.s) {
            Image(systemName: device.isIPv6 ? "network" : "cable.connector")
                .foregroundStyle(.secondary).frame(width: 18)
            VStack(alignment: .leading, spacing: 2) {
                Text(device.displayName).font(.callout.weight(.medium))
                HStack(spacing: Theme.Spacing.xs) {
                    Text(device.ip).font(.caption.monospaced()).foregroundStyle(.secondary)
                    if let mac = device.mac {
                        Text(mac).font(.caption.monospaced()).foregroundStyle(.secondary)
                    }
                }
            }
            Spacer()
            if !device.isTrusted, Date().timeIntervalSince(device.firstSeen) <= LanBaselineStore.defaultUntrustedWindow {
                TagLabel("New", tone: .warning)
            }
            if device.isTrusted {
                TagLabel("Trusted", tone: .success)
            }
            Button(device.isTrusted ? "Untrust" : "Trust") {
                if device.isTrusted { model.unblessLANDevice(device.ip) } else { model.blessLANDevice(device.ip) }
            }
            .buttonStyle(.link)
            .font(.caption)
            if device.hasPrivateMAC {
                TagLabel(device.isRandomizedMAC ? "Private MAC" : "Local MAC", tone: .info)
            }
            if let vendor = device.vendor {
                TagLabel(vendor, tone: .neutral)
            }
            Text(Formatting.relativeTime(from: device.lastSeen))
                .font(.caption).foregroundStyle(.secondary).tabularNumbers()
        }
        .padding(.vertical, Theme.Spacing.xs)
    }
}
