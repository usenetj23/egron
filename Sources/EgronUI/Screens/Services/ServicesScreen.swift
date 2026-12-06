import SwiftUI
import EgronCore

/// Block whole internet services with one switch each. The switches add and remove ordinary rules.
struct ServicesScreen: View {
    @Environment(AppModel.self) private var model

    private var shown: [InternetService] {
        let needle = model.searchText.trimmingCharacters(in: .whitespaces)
        guard !needle.isEmpty else { return ServiceCatalog.all }
        return ServiceCatalog.all.filter { service in
            ([service.name, service.category.rawValue] + service.domains + service.hosts)
                .contains { $0.localizedCaseInsensitiveContains(needle) }
        }
    }

    private var blockedCount: Int { ServiceCatalog.all.count { model.isServiceBlocked($0) } }

    var body: some View {
        let services = shown
        List {
            ForEach(InternetService.Category.allCases) { category in
                let items = services.filter { $0.category == category }
                if !items.isEmpty {
                    Section {
                        ForEach(items) { row($0) }
                    } header: {
                        header(category, items)
                    }
                }
            }
        }
        .overlay {
            if services.isEmpty { ContentUnavailableView.search(text: model.searchText) }
        }
        .navigationTitle(Route.services.title)
        .navigationSubtitle(blockedCount == 1 ? "1 service blocked" : "\(blockedCount) services blocked")
        .toolbar {
            ToolbarItem {
                Button("Show Rules", systemImage: "list.bullet.rectangle") {
                    model.rulesScope = .group(ServiceCatalog.groupID)
                    model.navigate(to: .rules)
                }
                .help("Show the rules of blocked services")
                .disabled(model.group(id: ServiceCatalog.groupID) == nil)
            }
            ToolbarItem {
                Button("Online Lists…", systemImage: "shield.lefthalf.filled") { model.navigate(to: .blocklists) }
                    .help("Tor exit nodes, malicious addresses and other subscribed lists")
            }
        }
    }

    private func header(_ category: InternetService.Category, _ items: [InternetService]) -> some View {
        let all = items.allSatisfy { model.isServiceBlocked($0) }
        return HStack {
            Text(category.rawValue)
            Spacer()
            Button(all ? "Unblock All" : "Block All") {
                for service in items { model.setService(service, blocked: !all) }
            }
            .buttonStyle(.link)
        }
    }

    private func row(_ service: InternetService) -> some View {
        let blocked = model.isServiceBlocked(service)
        let exceptions = blocked ? model.serviceExceptions(service) : 0
        return Toggle(isOn: Binding(get: { blocked }, set: { model.setService(service, blocked: $0) })) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(service.name)
                    Text((service.domains + service.hosts).joined(separator: ", "))
                        .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                }
                Spacer()
                if exceptions > 0 {
                    Label(exceptions == 1 ? "1 allow rule still applies" : "\(exceptions) allow rules still apply",
                          systemImage: "exclamationmark.triangle")
                        .font(.caption).foregroundStyle(.orange)
                }
            }
        }
        .toggleStyle(.switch)
    }
}
