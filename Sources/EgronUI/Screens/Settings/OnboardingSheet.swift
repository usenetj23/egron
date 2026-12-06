import SwiftUI
import EgronCore

/// First-run card: what Egron does and the three things worth knowing before
/// the first alert pops up. Shown once; dismissed by setting hasCompletedOnboarding.
struct OnboardingSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.l) {
            HStack(spacing: Theme.Spacing.m) {
                EgronAppIcon(size: 44)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Welcome to Egron").font(.title2.weight(.semibold))
                    Text("Your Mac now knows who is talking to the internet.")
                        .font(.callout).foregroundStyle(.secondary)
                }
            }

            VStack(alignment: .leading, spacing: Theme.Spacing.m) {
                row("shield.lefthalf.filled", Theme.allowed,
                    "Every connection is decided by your rules",
                    "No rule matches and Egron asks you: allow or deny once, and the rule is yours. Monitoring mode watches without blocking until you are ready.")
                row("bell.badge", Theme.attention,
                    "You will be asked about new connections",
                    "Prompts appear as panels and, if you like, Notification Center messages. Answer once and Egron remembers.")
                row("lock.shield", Theme.denied,
                    "Lockdown and settings lock keep it honest",
                    "Lockdown allows nothing except explicit rules and the local network. The settings lock requires your password before anything can be changed.")
            }

            HStack {
                Spacer()
                Button("Get started") {
                    model.updateSettings { $0.hasCompletedOnboarding = true }
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(Theme.Spacing.xl)
        .frame(width: 480)
    }

    private func row(_ symbol: String, _ color: Color, _ title: String, _ detail: String) -> some View {
        HStack(alignment: .top, spacing: Theme.Spacing.m) {
            Image(systemName: symbol)
                .font(.title3)
                .foregroundStyle(color)
                .frame(width: 26)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.body.weight(.medium))
                Text(detail).font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

#Preview("Onboarding") {
    OnboardingSheet().environment(AppModel.preview).padding()
}