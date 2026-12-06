import SwiftUI
import EgronCore

struct NetworkMonitorScreen: View {
    @Environment(AppModel.self) private var model
    @State private var vm = MonitorViewModel()
    @AppStorage("egron.monitor.showInspector") private var showInspector = true

    var body: some View {
        @Bindable var vm = vm
        VStack(spacing: 0) {
            MonitorTrafficStrip()
                .padding([.horizontal, .top], Theme.Spacing.screen)
                .padding(.bottom, Theme.Spacing.s)
            if let focus = model.monitorFocusApp {
                MonitorFocusBanner(focus: focus)
            }
            MonitorTable(vm: vm, showInspector: $showInspector)
        }
        .navigationTitle(Route.networkMonitor.title)
        .navigationSubtitle(model.monitorSummary)
        .toolbar {
            ToolbarItem(placement: .primaryAction) { MonitorGroupingPicker() }
            ToolbarItem(placement: .primaryAction) { MonitorFiltersMenu() }
            ToolbarItem(placement: .primaryAction) { MonitorModeMenu() }
            ToolbarItem(placement: .primaryAction) {
                Button("Connection Log", systemImage: "list.bullet.rectangle") { model.openWindow(id: AppModel.logWindowID) }
                    .help("Connection Log")
            }
            ToolbarItem(placement: .primaryAction) {
                Button("Packet Captures", systemImage: "waveform.badge.magnifyingglass") { model.showCaptures() }
                    .help("Packet Captures")
            }
            ToolbarItem(placement: .primaryAction) {
                Button { showInspector.toggle() } label: { Label("Inspector", systemImage: "sidebar.trailing") }
                    .help(showInspector ? "Hide Inspector" : "Show Inspector")
                    .keyboardShortcut("i", modifiers: [.command, .option])
                    .accessibilityLabel(showInspector ? "Hide Inspector" : "Show Inspector")
            }
        }
        .inspector(isPresented: $showInspector) {
            MonitorInspector(vm: vm)
                // Acting on a row from the inspector must not move the rows: it is part of the hold region.
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .contentShape(Rectangle())
                .onHover { vm.pointer($0, over: .inspector) }
                // Hiding the inspector under the pointer ends no hover: let go of the rows explicitly.
                .onDisappear { vm.pointer(false, over: .inspector) }
                .inspectorColumnWidth(min: 280, ideal: 300, max: 380)
        }
        .confirmationDialog(vm.appDecision.map { DecisionText.title($0) } ?? "",
                            isPresented: Binding(get: { vm.appDecision != nil }, set: { if !$0 { vm.appDecision = nil } }),
                            titleVisibility: .visible, presenting: vm.appDecision) { request in
            Button(DecisionText.button(request), role: request.action == .deny ? .destructive : nil) {
                model.setAppWideDecision(request.action, for: request.app)
            }
            Button("Cancel", role: .cancel) {}
        } message: { request in
            Text(DecisionText.message(request, model: model))
        }
        .onChange(of: showInspector) { _, shown in
            if !shown { vm.pointer(false, over: .inspector) }
        }
        .onAppear { vm.start(model: model) }
        .onDisappear { vm.stop() }
        .onChange(of: model.selectedConnectionID) { _, id in
            if let id { vm.selectedGroupID = nil; vm.reveal(id) }
        }
        .onChange(of: vm.hasLoaded) { _, loaded in
            if loaded { vm.reveal(model.selectedConnectionID) }
        }
    }
}

private struct MonitorGroupingPicker: View {
    @Environment(AppModel.self) private var model
    var body: some View {
        @Bindable var model = model
        Picker("Group by", selection: $model.monitorGrouping) {
            // Grouping by country needs locations.
            ForEach(ConnectionGrouping.allCases.filter { $0 != .countries || model.settings.showLocations }) { Text($0.title).tag($0) }
        }
        .pickerStyle(.segmented)
        .help("Group connections by")
        .accessibilityLabel("Group by")
    }
}

private struct MonitorFiltersMenu: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        Menu {
            Section("Rule") {
                Picker("Rule", selection: $model.monitorFilter.decision) {
                    ForEach(MonitorDecision.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.inline).labelsHidden()
            }
            Section("Activity") {
                Toggle("Live Only", isOn: $model.monitorFilter.liveOnly)
            }
            Section("Direction") {
                Picker("Direction", selection: $model.monitorFilter.direction) {
                    ForEach(MonitorFilter.Direction.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.inline).labelsHidden()
            }
            Section("Protocol") {
                ForEach(TransportProtocol.allCases, id: \.self) { proto in
                    Toggle(proto.title, isOn: Binding(
                        get: { model.monitorFilter.transports.contains(proto) },
                        set: { if $0 { model.monitorFilter.transports.insert(proto) } else { model.monitorFilter.transports.remove(proto) } }))
                }
            }
            Divider()
            Button("Reset Filters") { model.monitorFilter = MonitorFilter() }.disabled(!model.monitorFilter.isActive)
        } label: {
            Label("Filters", systemImage: model.monitorFilter.isActive ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
        }
        .help("Filter connections")
        .accessibilityLabel(model.monitorFilter.isActive ? "Filters, active" : "Filters")
    }
}

private struct MonitorModeMenu: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Menu {
            Picker("Operating Mode", selection: Binding(get: { model.mode }, set: { model.setMode($0, by: .user) })) {
                ForEach(OperatingMode.allCases) { Label($0.longTitle, systemImage: $0.symbolName).tag($0) }
            }
            .pickerStyle(.inline).labelsHidden()
        } label: {
            Label(model.mode.longTitle, systemImage: model.mode.symbolName).labelStyle(.titleAndIcon)
        }
        .help(model.mode.summary)
        .accessibilityLabel("Operating mode: \(model.mode.longTitle)")
    }
}

/// Shown while the monitor is focused on one application — jumped to from the rules list via the
/// binoculars on an application section. "Show All Apps" lifts the focus again.
private struct MonitorFocusBanner: View {
    @Environment(AppModel.self) private var model
    let focus: AppRef

    var body: some View {
        HStack(spacing: Theme.Spacing.m) {
            Image(systemName: "binoculars")
                .foregroundStyle(Theme.accent)
                .accessibilityHidden(true)
            Text("Showing only \(AppDisplayName.resolve(focus))'s connections.")
                .font(.callout)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button("Show All Apps") { model.monitorFocusApp = nil }
        }
        .padding(.horizontal, Theme.Spacing.screen)
        .padding(.vertical, Theme.Spacing.s)
        .background(Theme.accent.opacity(0.10), in: RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
        .padding(.horizontal, Theme.Spacing.screen)
        .padding(.bottom, Theme.Spacing.s)
    }
}

#Preview("Network Monitor") {
    NetworkMonitorScreen().environment(AppModel.preview).frame(width: 1100, height: 720)
}
