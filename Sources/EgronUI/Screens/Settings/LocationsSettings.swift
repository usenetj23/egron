import SwiftUI
import EgronCore

struct LocationsSettings: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Form {
            Section {
                Toggle("Show approximate locations", isOn: model.setting(\.showLocations))
                LabeledContent {
                    Picker("Your location on the map", selection: model.setting(\.homeLocationSource)) {
                        ForEach(HomeLocationSource.allCases, id: \.self) { Text($0.title).tag($0) }
                    }
                    .labelsHidden()
                    .fixedSize()
                } label: {
                    Text("Your location on the map")
                    if let status = homeLocationStatus { Text(status) }
                }
                if model.settings.homeLocationSource == .locationServices {
                    switch model.homeLocationState {
                    case .denied?:
                        LabeledContent("Location access is off") {
                            Button("Open Settings…") { model.openLocationPrivacySettings() }
                        }
                    case .failed?:
                        LabeledContent("Location unavailable") {
                            Button("Try Again") { model.refreshLocationServicesFix() }
                        }
                    default: EmptyView()
                    }
                }
            }
            Section {
                LabeledContent("Location database") {
                    Text(model.geoDatabaseDescription ?? "None loaded").foregroundStyle(.secondary)
                }
                if model.canDownloadCityDatabase {
                    LabeledContent {
                        HStack(spacing: Theme.Spacing.s) {
                            CityDatabaseActions()
                            if model.hasDownloadedCityDatabase && !model.isDownloadingCityDatabase {
                                Button("Remove") { model.removeCityDatabase() }
                            }
                        }
                    } label: {
                        Text("City database")
                        Text(cityDatabaseStatus)
                    }
                    Toggle("Update the city database monthly", isOn: model.setting(\.updateCityDatabaseMonthly))
                        .disabled(!model.hasDownloadedCityDatabase)
                }
                if model.canDownloadCityDatabase {
                    LabeledContent {
                        Button(model.isUpdatingCountryDatabase ? "Updating…" : "Update Now") {
                            Task { await model.updateCountryDatabase() }
                        }
                        .disabled(model.isUpdatingCountryDatabase)
                    } label: {
                        Text("Country and network owner databases")
                        Text(countryDatabaseStatus)
                    }
                    Toggle("Update these databases monthly", isOn: model.setting(\.updateCountryDatabaseMonthly))
                }
                LabeledContent {
                    Button("Reveal in Finder") { model.revealGeoIPFolder() }
                } label: {
                    Text("Your own database")
                    Text("Put a city-level .mmdb file in this folder")
                }
            } header: {
                Text("Database")
            } footer: {
                Text("IP geolocation by DB-IP (CC BY 4.0), map by Natural Earth, flags by flag-icons (MIT).").font(.caption)
            }
        }
        .formStyle(.grouped)
    }

    /// Nil while a row below shows the problem with its fix.
    private var homeLocationStatus: String? {
        switch model.settings.homeLocationSource {
        case .region:
            return model.regionHomeLocationName ?? "No country set in Language & Region"
        case .pinned:
            return model.settings.pinnedHomeLocation.map(Self.coordinates) ?? "Right-click the map to set your location"
        case .locationServices:
            switch model.homeLocationState {
            case .located?: return "Located"
            case .locating?, nil: return "Locating…"
            case .notDetermined?: return "Waiting for permission"
            case .denied?, .failed?: return nil
            }
        }
    }

    /// Always with a decimal point: a decimal comma would blur into the comma between latitude and longitude.
    private static func coordinates(_ p: GeoPoint) -> String {
        let lat = String(format: "%.2f° %@", abs(p.latitude), p.latitude >= 0 ? "N" : "S")
        let lon = String(format: "%.2f° %@", abs(p.longitude), p.longitude >= 0 ? "E" : "W")
        return "\(lat), \(lon)"
    }

    private var countryDatabaseStatus: String {
        if let reason = model.countryDatabaseError { return "Update failed: \(reason)" }
        guard let built = model.countryDatabaseDate else { return "None loaded, location rules match nothing" }
        return "\(built.formatted(.dateTime.month(.wide).year())) release"
    }

    private var cityDatabaseStatus: String {
        if case .failed(let reason) = model.cityDatabaseActivity { return reason }
        if let reason = model.cityDatabaseUpdateError, model.settings.updateCityDatabaseMonthly { return "Monthly update failed: \(reason)" }
        guard let db = model.geoDatabase, db.isDownloaded else {
            return model.geoDatabase?.isCityLevel == true ? "Using your own city database" : "Not downloaded, locations are by country"
        }
        return "Downloaded, \(db.buildDate.formatted(.dateTime.month(.wide).year())) release"
    }
}
