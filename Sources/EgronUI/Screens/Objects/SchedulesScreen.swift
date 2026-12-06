import SwiftUI
import EgronCore

/// Schedules under Objects: days and times that switch a profile on. Changes are saved as they are made.
struct SchedulesScreen: View {
    @Environment(AppModel.self) private var model
    @State private var selectedID: UUID?
    @State private var pendingDelete: Schedule?

    var body: some View {
        HStack(spacing: 0) {
            sidebar.frame(width: 260)
            Divider()
            detail.frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .navigationTitle(Route.schedules.title)
        .navigationSubtitle("\(model.schedules.count) \(model.schedules.count == 1 ? "schedule" : "schedules")")
        .onAppear { if selectedID == nil { selectedID = model.schedules.first?.id } }
        .confirmationDialog(pendingDelete.map { "Delete “\($0.name)”?" } ?? "",
                            isPresented: Binding(get: { pendingDelete != nil }, set: { if !$0 { pendingDelete = nil } }),
                            titleVisibility: .visible, presenting: pendingDelete) { schedule in
            Button("Delete Schedule", role: .destructive) {
                model.deleteSchedule(schedule.id)
                selectedID = model.schedules.first?.id
            }
            Button("Cancel", role: .cancel) {}
        } message: { schedule in
            let n = model.profiles(usingSchedule: schedule.id).count
            if n > 0 { Text("\(n) \(n == 1 ? "profile uses" : "profiles use") it and will switch only by network.") }
        }
    }

    private var sidebar: some View {
        VStack(spacing: 0) {
            List(model.schedules, selection: $selectedID) { schedule in
                VStack(alignment: .leading, spacing: 2) {
                    HStack {
                        Label(schedule.name, systemImage: "clock")
                        Spacer()
                        if schedule.isActive(at: Date()) { TagLabel("Open", tone: .success) }
                    }
                    Text(schedule.summary()).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                }
                .tag(schedule.id)
            }
            .overlay {
                if model.schedules.isEmpty { EmptyState("No Schedules", systemImage: "clock", message: "") }
            }
            Divider()
            HStack(spacing: Theme.Spacing.xs) {
                Button { selectedID = model.addSchedule(name: newName()).id } label: { Image(systemName: "plus") }
                    .help("New Schedule").accessibilityLabel("New schedule")
                Button { pendingDelete = model.schedules.first { $0.id == selectedID } } label: { Image(systemName: "minus") }
                    .help("Delete Schedule").accessibilityLabel("Delete selected schedule")
                    .disabled(selectedID == nil)
                Spacer()
            }
            .buttonStyle(.borderless)
            .padding(Theme.Spacing.s)
        }
    }

    @ViewBuilder private var detail: some View {
        if let schedule = model.schedules.first(where: { $0.id == selectedID }) {
            ScheduleDetail(schedule: schedule).id(schedule.id)
        } else {
            EmptyState("No Schedule Selected", systemImage: "clock", message: "")
        }
    }

    private func newName() -> String {
        let names = Set(model.schedules.map(\.name))
        if !names.contains("New Schedule") { return "New Schedule" }
        var n = 2
        while names.contains("New Schedule \(n)") { n += 1 }
        return "New Schedule \(n)"
    }
}

private struct ScheduleDetail: View {
    @Environment(AppModel.self) private var model
    let schedule: Schedule
    @State private var name: String
    @FocusState private var nameFocused: Bool

    init(schedule: Schedule) {
        self.schedule = schedule
        _name = State(initialValue: schedule.name)
    }

    private var current: Schedule { model.schedules.first { $0.id == schedule.id } ?? schedule }

    var body: some View {
        Form {
            Section {
                TextField("Name", text: $name).focused($nameFocused).onSubmit(commitName)
                LabeledContent("Now", value: current.isActive(at: Date()) ? "Open" : "Closed")
            }
            Section("Days") {
                HStack(spacing: Theme.Spacing.xs) {
                    ForEach(orderedWeekdays, id: \.self) { day in
                        Toggle(Calendar.current.shortWeekdaySymbols[day - 1], isOn: Binding(
                            get: { current.weekdays.contains(day) },
                            set: { on in change { if on { $0.weekdays.insert(day) } else { $0.weekdays.remove(day) } } }))
                            .toggleStyle(.button)
                    }
                }
            }
            Section("Times") {
                ForEach(Array(current.windows.enumerated()), id: \.offset) { index, window in
                    HStack {
                        DatePicker("From", selection: minutes(index, \.start), displayedComponents: .hourAndMinute)
                        DatePicker("To", selection: minutes(index, \.end), displayedComponents: .hourAndMinute)
                        Button { change { $0.windows.remove(at: index) } } label: { Image(systemName: "minus.circle.fill") }
                            .buttonStyle(.plain).foregroundStyle(.secondary).accessibilityLabel("Remove time")
                    }
                    if !window.isValid { Text("From and to must differ.").font(.caption).foregroundStyle(Theme.attention) }
                }
                Button("Add Time", systemImage: "plus") { change { $0.windows.append(.init(start: 8 * 60, end: 20 * 60)) } }
            }
            Section("Profiles") {
                let used = model.profiles(usingSchedule: schedule.id)
                if used.isEmpty {
                    Text("No profile uses this schedule. Choose it in a profile.").foregroundStyle(.secondary)
                } else {
                    ForEach(used) { Label($0.name, systemImage: $0.symbolName) }
                }
            }
        }
        .formStyle(.grouped)
        .onChange(of: nameFocused) { if !nameFocused { commitName() } }
        .onDisappear { commitName() }
    }

    private var orderedWeekdays: [Int] {
        let first = Calendar.current.firstWeekday
        return (0..<7).map { (first - 1 + $0) % 7 + 1 }
    }

    /// A time of day kept as minutes after midnight, shown by a picker.
    private func minutes(_ index: Int, _ key: WritableKeyPath<Schedule.Window, Int>) -> Binding<Date> {
        Binding(
            get: {
                guard current.windows.indices.contains(index) else { return Date() }
                let m = current.windows[index][keyPath: key]
                return Calendar.current.date(bySettingHour: m / 60 % 24, minute: m % 60, second: 0, of: Date()) ?? Date()
            },
            set: { date in
                let parts = Calendar.current.dateComponents([.hour, .minute], from: date)
                let value = (parts.hour ?? 0) * 60 + (parts.minute ?? 0)
                change { if $0.windows.indices.contains(index) { $0.windows[index][keyPath: key] = value } }
            })
    }

    private func change(_ transform: (inout Schedule) -> Void) {
        var updated = current
        transform(&updated)
        model.updateSchedule(updated)
    }

    private func commitName() {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { name = current.name } else { change { $0.name = trimmed } }
    }
}
