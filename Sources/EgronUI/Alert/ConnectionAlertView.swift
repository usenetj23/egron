import SwiftUI
import AppKit
import EgronCore

/// The alert card for the current pending connection. The panel window draws the surface, corners and shadow.
struct ConnectionAlertView: View {
    static let cardWidth: CGFloat = 464

    @Environment(AppModel.self) private var model
    var titlebar = AlertTitlebar.standard
    var onCardSize: (CGSize) -> Void = { _ in }

    var body: some View {
        if let alert = model.currentAlert {
            // `.id` gives every alert fresh scope controls and a collapsed details section.
            AlertCard(alert: alert, settings: model.settings, titlebar: titlebar)
                .id(alert.id)
                // The header shares the title bar's row with the window buttons.
                .ignoresSafeArea()
                // Measure the ideal height, whatever the window's current height.
                .fixedSize(horizontal: false, vertical: true)
                .onGeometryChange(for: CGSize.self) { $0.size } action: { onCardSize($0) }
        }
    }
}

/// Where the panel's title bar and window buttons are, so the header can sit beside the buttons.
struct AlertTitlebar: Equatable {
    var height: CGFloat
    /// Right edge of the last window button, from the window's left edge.
    var buttonsMaxX: CGFloat

    static let standard = AlertTitlebar(height: 32, buttonsMaxX: 69)
}

private struct AlertCard: View {
    @Environment(AppModel.self) private var model
    let alert: PendingAlert
    let titlebar: AlertTitlebar

    @State private var serverScope: AlertDecision.ServerScope
    @State private var portScope: AlertDecision.PortScope = .one
    @State private var remember: AlertDecision.Remember
    @State private var showDetails = false
    @State private var isResolving = false
    @State private var confirmingAll: RuleAction?
    /// ⏎ and ⌘D answer only after a short delay, so a key held for another app cannot answer the alert.
    @State private var keyboardArmed = false

    init(alert: PendingAlert, settings: AppSettings, titlebar: AlertTitlebar) {
        self.alert = alert
        self.titlebar = titlebar
        let options = Self.serverScopes(for: alert)
        _serverScope = State(initialValue: options.contains(settings.defaultAlertScope) ? settings.defaultAlertScope : (options.first ?? .any))
        _remember = State(initialValue: settings.defaultAlertRemember)
    }

    // MARK: - Derived

    static func serverScopes(for alert: PendingAlert) -> [AlertDecision.ServerScope] {
        guard let host = alert.endpoint.host else { return [.host, .any] }
        let base = DomainName.baseDomain(of: host)
        if IPAddress(host) != nil { return [.host, .any] }
        // A bare registrable domain: `.domain` already covers it and its subdomains.
        return base == host ? [.domain, .any] : [.host, .domain, .any]
    }

    private var serverOptions: [(AlertDecision.ServerScope, String)] {
        Self.serverScopes(for: alert).map { scope in
            switch scope {
            case .host: (scope, alert.endpoint.displayHost)
            case .domain: (scope, alert.endpoint.host.map(DomainName.baseDomain(of:)) ?? alert.endpoint.displayHost)
            case .any: (scope, "Any server")
            }
        }
    }

    private var decision: AlertDecision {
        AlertDecision(action: .allow, serverScope: serverScope, portScope: portScope, remember: remember)
    }

    private func decision(_ action: RuleAction) -> AlertDecision {
        AlertDecision(action: action, serverScope: serverScope, portScope: portScope, remember: remember)
    }

    private var title: String {
        alert.direction == .incoming
            ? "\(alert.endpoint.displayHost) wants to connect to \(alert.app.name)"
            : "\(alert.app.name) wants to connect to \(alert.endpoint.displayHost)"
    }

    private var location: String? {
        guard model.settings.showLocations, let geo = alert.endpoint.geo else { return nil }
        return geo.longName
    }

    private var identifier: String? { alert.app.helperBundleID ?? alert.app.bundleID }

    // MARK: - Body

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            header
            subject
            changedProgramWarning
            detailsCard
            AlertInsightView(alert: alert)
            scopeControls
            footer
        }
        .padding(.horizontal, 20).padding(.bottom, 20)
        .frame(width: ConnectionAlertView.cardWidth)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("New connection alert")
        .task { await model.prepareAlertInsight(for: alert) }
    }

    // MARK: - Header

    private var header: some View {
        HStack(spacing: 6) {
            EgronAppIcon(size: 18)
            Text("Egron: new connection").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            Spacer(minLength: 0)
            if model.pendingAlerts.count > 1 {
                HStack(spacing: 4) {
                    Button { model.showPreviousAlert() } label: { Image(systemName: "chevron.left") }
                        .help("Previous alert").accessibilityLabel("Previous alert")
                    Text("\(model.alertIndex + 1) of \(model.pendingAlerts.count)")
                        .font(.caption.weight(.semibold)).foregroundStyle(.secondary).tabularNumbers()
                        .padding(.horizontal, 4)
                    Button { model.showNextAlert() } label: { Image(systemName: "chevron.right") }
                        .help("Next alert").accessibilityLabel("Next alert")
                }
                .glassButton().buttonBorderShape(.circle).controlSize(.small)
                answerAllMenu
            }
        }
        .frame(height: titlebar.height)
        // Clear of the window buttons; the card's own leading padding is 20.
        .padding(.leading, max(0, titlebar.buttonsMaxX + 12 - 20))
        .contentShape(Rectangle())
        .gesture(WindowDragGesture())
    }

    private var answerAllMenu: some View {
        let count = model.pendingAlerts.count
        return Menu {
            Button("Allow All \(count)…", systemImage: "checkmark") { confirmingAll = .allow }
            Button("Deny All \(count)…", systemImage: "nosign") { confirmingAll = .deny }
        } label: {
            Text("All")
        }
        .menuStyle(.button).glassButton().buttonBorderShape(.capsule).controlSize(.small)
        .fixedSize()
        .disabled(isResolving)
        .help("Answer all \(count) alerts with the Server, Port and Remember choices below")
        .accessibilityLabel("Answer all alerts")
    }

    // MARK: - Subject

    private var subject: some View {
        HStack(alignment: .top, spacing: 14) {
            AppIconTile(app: alert.app, size: 56)
                .overlay(alignment: .bottomTrailing) {
                    Image(systemName: alert.direction == .incoming ? "arrow.down.left" : "arrow.up.right")
                        .font(.system(size: 9, weight: .bold))
                        .foregroundStyle(alert.direction == .incoming ? Theme.incoming : Theme.outgoing)
                        .frame(width: 20, height: 20)
                        .background(Circle().fill(.background))
                        .overlay(Circle().strokeBorder(Theme.hairline.opacity(0.6)))
                        .offset(x: 5, y: 5)
                        .accessibilityHidden(true)
                }
            VStack(alignment: .leading, spacing: 4) {
                // Lines reserve their space so every alert has the same height and the panel does not jump.
                Text(title)
                    .font(.title3.weight(.bold))
                    .lineLimit(2, reservesSpace: true)
                    .truncationMode(.middle)
                Text(alert.detailLine).font(.callout).foregroundStyle(.secondary).lineLimit(1)
                Text(alert.attemptCount > 1 ? "Tried \(alert.attemptCount) times" : " ")
                    .font(.caption).foregroundStyle(.secondary).tabularNumbers()
                    .accessibilityHidden(alert.attemptCount <= 1)
            }
            Spacer(minLength: 0)
        }
        .contentShape(Rectangle())
        .gesture(WindowDragGesture())
    }

    // MARK: - Changed program

    @ViewBuilder private var changedProgramWarning: some View {
        if !model.changedProgramRules(for: alert.app).isEmpty {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Theme.attention).accessibilityHidden(true)
                Text("This program changed since your rule for it was made. Allow trusts the new version.")
                    .font(.callout).fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(.horizontal, 12).padding(.vertical, 8)
            .background(Theme.attention.opacity(0.12), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .accessibilityElement(children: .combine)
        }
    }

    // MARK: - Details

    private var detailsCard: some View {
        VStack(alignment: .leading, spacing: 6) {
            VStack(spacing: 0) {
                DetailRow("Address") { Text(alert.endpoint.ip).textSelection(.enabled).tabularNumbers().lineLimit(1) }
                if model.settings.showLocations {
                    Divider()
                    DetailRow("Location") {
                        if let location { Text("\(location) \(Text("(approx.)").foregroundStyle(.secondary))").lineLimit(1) }
                        else { Text("Unknown").foregroundStyle(.secondary) }
                    }
                }
                Divider()
                DetailRow("Interface") { Text(alert.interface.displayName).lineLimit(1) }
                Divider()
                DetailRow("Signed by") { signingLabel.lineLimit(1) }
                if showDetails {
                    Divider()
                    DetailRow("Path") { Text(alert.app.path).font(.egMonoSmall).textSelection(.enabled) }
                    if let identifier {
                        Divider()
                        DetailRow("Identifier") { Text(identifier).font(.egMonoSmall).textSelection(.enabled) }
                    }
                    if let pid = alert.pid {
                        Divider()
                        DetailRow("Process ID") { Text(String(pid)).textSelection(.enabled).tabularNumbers() }
                    }
                }
            }
            .padding(.horizontal, 12).padding(.vertical, 2)
            .background(.fill.quaternary, in: RoundedRectangle(cornerRadius: 14, style: .continuous))

            Button {
                withAnimation(.snappy(duration: 0.2)) { showDetails.toggle() }
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 9, weight: .bold))
                        .rotationEffect(.degrees(showDetails ? 90 : 0))
                    Text(showDetails ? "Hide details" : "Show details")
                }
                .font(.callout.weight(.semibold))
                .foregroundStyle(Theme.accent)
            }
            .buttonStyle(.plain)
            .accessibilityValue(showDetails ? "Expanded" : "Collapsed")
        }
    }

    private var signingLabel: some View {
        let signing = alert.app.signing
        return HStack(alignment: .firstTextBaseline, spacing: 6) {
            Image(systemName: signing.isVerified ? "checkmark.shield.fill" : "exclamationmark.shield.fill")
                .foregroundStyle(signing.isVerified ? Theme.allowed : Theme.attention)
                .accessibilityHidden(true)
            Text(signing.summary)
        }
    }

    // MARK: - Scope

    private var scopeControls: some View {
        VStack(alignment: .leading, spacing: 10) {
            // A menu, not segments: a segment is as wide as its label, and a host name can be wider than the card.
            ScopePicker(title: "Server", options: serverOptions, selection: $serverScope, style: .menu)
                .help(serverOptions.first { $0.0 == serverScope }?.1 ?? "")
            HStack(alignment: .top, spacing: 12) {
                ScopePicker(title: "Port", options: [(.one, String(alert.endpoint.port)), (.any, "Any")], selection: $portScope)
                ScopePicker(title: "Remember", options: AlertDecision.Remember.allCases.map { ($0, $0.title) }, selection: $remember, style: .menu)
            }
            Text(decision.summary(for: alert))
                .font(.callout).foregroundStyle(.secondary)
                .lineLimit(2, reservesSpace: true)
                .truncationMode(.middle)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 12).padding(.vertical, 8)
                .background(Theme.accent.opacity(0.1), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        }
    }

    // MARK: - Footer

    @ViewBuilder private var footer: some View {
        if let action = confirmingAll { confirmAllFooter(action) } else { answerFooter }
    }

    /// Replaces Allow and Deny while "Allow All" or "Deny All" is confirmed; the answer covers items not on this card.
    private func confirmAllFooter(_ action: RuleAction) -> some View {
        let alerts = model.pendingAlerts
        var seen = Set<String>()
        let apps = alerts.map(\.app).filter { seen.insert($0.id).inserted }.map(\.name)
        let named = apps.prefix(2).joined(separator: ", ") + (apps.count > 2 ? " and \(apps.count - 2) more" : "")
        return HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 1) {
                Text(action == .allow ? "Allow all \(alerts.count) alerts?" : "Deny all \(alerts.count) alerts?")
                    .font(.callout.weight(.semibold))
                Text("\(named), each with the choices above").font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 8)
            Button("Cancel") { confirmingAll = nil }
                .glassButton().buttonBorderShape(.capsule).controlSize(.large)
                .keyboardShortcut(.cancelAction)
            Button(action == .allow ? "Allow All" : "Deny All") { resolveAll(action) }
                .glassButton(prominent: true).buttonBorderShape(.capsule).controlSize(.large)
                .tint(action == .deny ? Theme.denied : nil)
        }
        .disabled(isResolving)
    }

    private var answerFooter: some View {
        HStack(spacing: 8) {
            Button("More Options…") {
                model.presentNewRuleEditor(for: alert, decision: decision)
            }
            .buttonStyle(.plain)
            .font(.callout.weight(.semibold))
            .foregroundStyle(Theme.accent)
            .help("Open the full rule editor")
            Spacer()
            Button { resolve(.deny) } label: {
                Label("Deny", systemImage: "nosign").frame(minWidth: 76)
            }
            .glassButton().buttonBorderShape(.capsule).controlSize(.large)
            .foregroundStyle(Theme.denied)
            .keyboardShortcut(keyboardArmed ? KeyboardShortcut("d", modifiers: .command) : nil)
            .help("Deny (⌘D)")
            Button { resolve(.allow) } label: {
                Label("Allow", systemImage: "checkmark").frame(minWidth: 76)
            }
            .glassButton(prominent: true).buttonBorderShape(.capsule).controlSize(.large)
            .keyboardShortcut(keyboardArmed ? KeyboardShortcut.defaultAction : nil)
            .help("Allow (Return)")
        }
        .disabled(isResolving)
        .task {
            try? await Task.sleep(for: .milliseconds(700))
            keyboardArmed = true
        }
    }

    private func resolve(_ action: RuleAction) {
        guard !isResolving else { return }
        isResolving = true
        let chosen = decision(action)
        Task {
            await model.resolveAlert(alert, decision: chosen)
            isResolving = false
        }
    }

    private func resolveAll(_ action: RuleAction) {
        guard !isResolving else { return }
        isResolving = true
        let chosen = decision(action)
        Task {
            await model.resolveAllAlerts(decision: chosen)
            isResolving = false
        }
    }
}

// MARK: - Pieces

private struct DetailRow<Value: View>: View {
    let label: String
    let value: Value
    init(_ label: String, @ViewBuilder value: () -> Value) { self.label = label; self.value = value() }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(label).foregroundStyle(.secondary).frame(width: 84, alignment: .leading)
            value.frame(maxWidth: .infinity, alignment: .leading)
        }
        .font(.callout)
        .padding(.vertical, 7)
        .accessibilityElement(children: .combine)
    }
}

private struct ScopePicker<Value: Hashable, Style: PickerStyle>: View {
    let title: String
    let options: [(Value, String)]
    @Binding var selection: Value
    var style: Style

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            Picker(title, selection: $selection) {
                ForEach(options, id: \.0) { value, label in
                    Text(label).tag(value)
                }
            }
            .pickerStyle(style)
            .labelsHidden()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

extension ScopePicker where Style == SegmentedPickerStyle {
    init(title: String, options: [(Value, String)], selection: Binding<Value>) {
        self.init(title: title, options: options, selection: selection, style: .segmented)
    }
}

#Preview("Alert (no pending alert renders nothing)") { ConnectionAlertView().environment(AppModel.preview).padding(40) }
