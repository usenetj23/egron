import SwiftUI
import EgronCore

/// The main window: sidebar plus the screen for `AppModel.route`.
public struct RootView: View {
    @Environment(AppModel.self) private var model

    public init() {}

    public var body: some View {
        @Bindable var model = model
        NavigationSplitView {
            SidebarView()
                .navigationSplitViewColumnWidth(min: 210, ideal: 232, max: 300)
        } detail: {
            Group {
                if model.isLoaded {
                    RouteContent(route: model.route)
                        .modifier(RouteSearch(route: model.route))
                } else {
                    ProgressView("Loading…").frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
        }
        .frame(minWidth: 1100, minHeight: 700)
        .sheet(item: $model.ruleEditorRequest) { request in RuleEditorSheet(request: request) }
        .sheet(item: $model.proPrompt) { feature in ProUpgradeSheet(feature: feature) }
        // The first-run card waits until the other first-run questions are answered.
        .sheet(isPresented: Binding(get: { model.isLoaded && model.lastError == nil && !model.appleServicesOfferPending
                                           && !model.trackerListOfferPending && !model.settings.hasCompletedOnboarding },
                                    set: { shown in if !shown { model.updateSettings { $0.hasCompletedOnboarding = true } } })) {
            OnboardingSheet()
        }
        .sheet(isPresented: Binding(get: { model.blocklistSubscribeRequested }, set: { model.blocklistSubscribeRequested = $0 })) {
            BlocklistSubscribeSheet(onSubscribed: { id in model.selectedBlocklistID = id })
        }
        .alert(model.lastError?.title ?? "Error", isPresented: Binding(get: { model.lastError != nil }, set: { if !$0 { model.lastError = nil } }),
               presenting: model.lastError) { _ in Button("OK", role: .cancel) {} } message: { Text($0.message) }
        .alert("Allow Apple services?", isPresented: Binding(get: { model.isLoaded && model.lastError == nil && model.appleServicesOfferPending },
                                                             set: { if !$0 && model.appleServicesOfferPending { model.declineAppleServicesOffer() } })) {
            Button("Allow Apple Services") { model.acceptAppleServicesOffer() }
            Button("Don’t Allow", role: .cancel) { model.declineAppleServicesOffer() }
        } message: {
            Text("macOS connects in the background for iCloud, push notifications, time and software update. Egron can allow Apple and iCloud domains for any app, and DNS lookups by macOS, with built-in rule groups that you can turn off in Rules. Other servers still follow your mode.")
        }
        .alert("Block known trackers?", isPresented: Binding(get: { model.isLoaded && model.lastError == nil && !model.appleServicesOfferPending && model.trackerListOfferPending },
                                                             set: { if !$0 && model.trackerListOfferPending { model.declineTrackerListOffer() } })) {
            Button("Block Trackers") { model.acceptTrackerListOffer() }
            Button("Not Now", role: .cancel) { model.declineTrackerListOffer() }
        } message: {
            Text("Egron includes a list of known analytics, advertising and crash reporting servers. Turning it on blocks them for every app. Sign-in, update, payment and AI services are never on it. You can turn it off in Blocklists or Settings, and allow single servers as exceptions.")
        }
        .task { await model.start() }
    }
}

struct RouteContent: View {
    let route: Route
    var body: some View {
        switch route {
        case .networkMonitor: NetworkMonitorScreen()
        case .traffic: TrafficScreen()
        case .map: MapScreen()
        case .alerts: AlertsScreen()
        case .rules: RulesScreen()
        case .applications: ApplicationsScreen()
        case .hostGroups: HostGroupsScreen()
        case .portGroups: PortGroupsScreen()
        case .schedules: SchedulesScreen()
        case .hosts: HostsScreen()
        case .profiles: ProfilesScreen()
        case .blocklists: BlocklistsScreen()
        case .services: ServicesScreen()
        case .detections: DetectionsScreen()
        case .localServices: LocalServicesScreen()
        case .trackers: TrackersScreen()
        }
    }
}

struct RouteSearch: ViewModifier {
    @Environment(AppModel.self) private var model
    @FocusState private var focused: Bool
    let route: Route

    func body(content: Content) -> some View {
        @Bindable var model = model
        if let prompt = route.searchPrompt {
            content
                .searchable(text: $model.searchText, prompt: prompt)
                .searchSuggestions {
                    if route == .applications, model.searchText.isEmpty {
                        ForEach(model.appGroups) { group in
                            Label(group.name, systemImage: "square.stack.3d.up").searchCompletion(group.name)
                        }
                    }
                }
                .searchFocused($focused)
                .onChange(of: model.searchFocusToken) { focused = true }
        } else {
            content
        }
    }
}

#Preview("Root") {
    RootView().environment(AppModel.preview).frame(width: 1280, height: 800)
}
