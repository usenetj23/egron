import SwiftUI
import EgronCore

/// The chosen countries as flag and name rows, and a searchable list to add or remove them.
struct CountryPicker: View {
    let selected: [String]
    let toggle: (String) -> Void

    @State private var isChoosing = false

    var body: some View {
        ForEach(selected, id: \.self) { code in
            HStack(spacing: Theme.Spacing.s) {
                CountryFlagImage(code: code)
                Text(CountryCatalog.name(of: code))
                Spacer()
                Button { toggle(code) } label: { Image(systemName: "minus.circle") }
                    .buttonStyle(.plain)
                    .help("Remove \(CountryCatalog.name(of: code))")
                    .accessibilityLabel("Remove \(CountryCatalog.name(of: code))")
            }
        }
        Button { isChoosing = true } label: {
            Label(selected.isEmpty ? "Choose Countries" : "Add or Remove Countries", systemImage: "chevron.up.chevron.down")
        }
        .popover(isPresented: $isChoosing, arrowEdge: .bottom) { CountryList(selected: selected, toggle: toggle) }
    }
}

private struct CountryList: View {
    let selected: [String]
    let toggle: (String) -> Void
    @State private var search = ""

    var body: some View {
        let shown = CountryCatalog.matching(search)
        VStack(spacing: 0) {
            TextField("Search countries", text: $search)
                .textFieldStyle(.roundedBorder)
                .padding(Theme.Spacing.s)
            List(shown) { country in
                Button { toggle(country.code) } label: {
                    HStack(spacing: Theme.Spacing.s) {
                        CountryFlagImage(code: country.code)
                        Text(country.name).lineLimit(1)
                        Spacer(minLength: 0)
                        if selected.contains(country.code) { Image(systemName: "checkmark").foregroundStyle(Theme.accent) }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(selected.contains(country.code) ? .isSelected : [])
            }
            .listStyle(.plain)
            .overlay { if shown.isEmpty { ContentUnavailableView.search(text: search) } }
        }
        .frame(width: 300, height: 380)
    }
}
