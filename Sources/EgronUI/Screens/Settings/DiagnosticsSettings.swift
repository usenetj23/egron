import SwiftUI
import EgronCore

struct DiagnosticsSettings: View {
    @Environment(AppModel.self) private var model
    @State private var running = false

    var body: some View {
        Form {
            Section("Checks") {
                ForEach(DiagnosticCheck.allCases, id: \.self) { check in
                    LabeledContent(check.title) {
                        HStack(spacing: Theme.Spacing.s) {
                            result(model.diagnostics[check])
                            if check == .prompt { Button("Show Test Prompt") { model.showTestAlert() } }
                        }
                    }
                }
            }
            Section {
                Button(running ? "Running…" : "Run All Checks") {
                    running = true
                    Task {
                        await model.runDiagnostics()
                        running = false
                    }
                }
                .disabled(running)
            }
        }
        .formStyle(.grouped)
    }

    @ViewBuilder private func result(_ outcome: DiagnosticOutcome?) -> some View {
        if let outcome {
            Label(outcome.detail, systemImage: outcome.passed ? "checkmark.circle.fill" : "xmark.octagon.fill")
                .foregroundStyle(outcome.passed ? Theme.allowed : Theme.attention)
                .accessibilityLabel("\(outcome.passed ? "Passed" : "Failed"): \(outcome.detail)")
        } else {
            Text("Not run").foregroundStyle(.secondary)
        }
    }
}
