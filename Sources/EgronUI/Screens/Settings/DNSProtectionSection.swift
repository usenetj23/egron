import SwiftUI
import EgronCore

/// The DNS Protection section of Settings.
///
/// The upstream field and the suffix editor edit a local draft and apply it on Return or when focus
/// leaves the field (or the section goes away). Every applied change restarts the resolver, so applying
/// per keystroke would restart it for each character typed.
struct DNSProtectionSection: View {
    @Environment(AppModel.self) private var model

    private enum Field: Hashable { case upstream, suffixes }

    @FocusState private var focus: Field?
    /// nil while the field shows the saved setting; non-nil while an edit is pending.
    @State private var upstreamDraft: String?
    @State private var suffixesDraft: String?

    var body: some View {
        Section {
            Toggle("Block DNS lookups locally", isOn: Binding(
                get: { model.settings.dnsProtectionEnabled },
                set: { on in
                    commitDrafts()
                    model.updateSettings(by: .user) { $0.dnsProtectionEnabled = on }
                }))
            if model.settings.dnsProtectionEnabled {
                if !model.dnsResolverRunning {
                    LabeledContent("Status") { DNSProtectionStatusText() }
                }
                TextField("Upstream resolver", text: upstreamBinding,
                          prompt: Text("1.1.1.1, dns.quad9.net:853 or https://cloudflare-dns.com/dns-query"))
                    .focused($focus, equals: .upstream)
                    .onSubmit(commitUpstream)
                LabeledContent("Blocked domain suffixes") {
                    TextEditor(text: suffixesBinding)
                        .font(.egMonoSmall)
                        .frame(height: 72)
                        .focused($focus, equals: .suffixes)
                }
            }
        } header: {
            Text("DNS Protection")
        }
        .onChange(of: focus) { old, _ in
            if old == .upstream { commitUpstream() }
            if old == .suffixes { commitSuffixes() }
        }
        .onDisappear(perform: commitDrafts)
    }

    private var upstreamBinding: Binding<String> {
        Binding(get: { upstreamDraft ?? model.settings.dnsUpstreamURL },
                set: { upstreamDraft = $0 })
    }

    private var suffixesBinding: Binding<String> {
        Binding(get: { suffixesDraft ?? model.settings.dnsBlockedSuffixes.joined(separator: "\n") },
                set: { suffixesDraft = $0 })
    }

    private func commitDrafts() {
        commitUpstream()
        commitSuffixes()
    }

    private func commitUpstream() {
        guard let draft = upstreamDraft else { return }
        upstreamDraft = nil
        model.updateSettings(by: .user) { $0.dnsUpstreamURL = draft }
    }

    private func commitSuffixes() {
        guard let draft = suffixesDraft else { return }
        suffixesDraft = nil
        let lines = draft.split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        model.updateSettings(by: .user) { $0.dnsBlockedSuffixes = lines }
    }
}

/// "On", "Off", or "Not running" when protection is switched on but the resolver is not listening.
struct DNSProtectionStatusText: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if !model.settings.dnsProtectionEnabled {
            Text("Off").foregroundStyle(.secondary)
        } else if model.dnsResolverRunning {
            Text("On").foregroundStyle(Theme.allowed)
        } else {
            Text("Not running").foregroundStyle(Theme.attention)
        }
    }
}
