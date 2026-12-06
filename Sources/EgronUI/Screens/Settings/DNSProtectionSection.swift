import SwiftUI
import EgronCore

/// The DNS Protection section of Settings.
///
/// The upstream field and the suffix editor edit a local draft and apply it on Return or when focus
/// leaves the field (or the section goes away). Every applied change restarts the resolver, so applying
/// per keystroke would restart it for each character typed.
struct DNSProtectionSection: View {
    @Environment(AppModel.self) private var model

    private enum Field: Hashable { case upstream, suffixes, overrides, sinkhole }

    @FocusState private var focus: Field?
    /// nil while the field shows the saved setting; non-nil while an edit is pending.
    @State private var upstreamDraft: String?
    @State private var suffixesDraft: String?
    @State private var overridesDraft: String?
    @State private var sinkholeDraft: String?

    var body: some View {
        Section {
            Toggle("Filter DNS lookups", isOn: Binding(
                get: { model.settings.dnsProtectionEnabled },
                set: { on in
                    commitDrafts()
                    model.updateSettings(by: .user) { $0.dnsProtectionEnabled = on }
                }))
            if model.settings.dnsProtectionEnabled {
                LabeledContent("Status") { DNSProtectionStatusText() }
                Toggle("Also answer blocklisted domains, for every app", isOn: model.setting(\.dnsSinkholeBlocklists))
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
                LabeledContent("Blocked record types") {
                    Menu(blockedTypesTitle) {
                        ForEach(DNSRecordType.blockable, id: \.code) { type in
                            Toggle(type.name, isOn: blockedType(Int(type.code)))
                        }
                    }
                    .fixedSize()
                }
                LabeledContent("Overrides (address and name per line)") {
                    TextEditor(text: draft($overridesDraft, saved: model.settings.dnsOverrides.joined(separator: "\n")))
                        .font(.egMonoSmall)
                        .frame(height: 56)
                        .focused($focus, equals: .overrides)
                }
                TextField("Sinkhole address", text: draft($sinkholeDraft, saved: model.settings.dnsSinkholeAddress),
                          prompt: Text("None, blocked names do not exist"))
                    .focused($focus, equals: .sinkhole)
                    .onSubmit(commitSinkhole)
            }
        } header: {
            Text("DNS Protection")
        }
        .onChange(of: focus) { old, _ in
            if old == .upstream { commitUpstream() }
            if old == .suffixes { commitSuffixes() }
            if old == .overrides { commitOverrides() }
            if old == .sinkhole { commitSinkhole() }
        }
        .onDisappear(perform: commitDrafts)
    }

    private var blockedTypesTitle: String {
        let chosen = DNSRecordType.blockable.filter { model.settings.dnsBlockedTypes.contains(Int($0.code)) }
        return chosen.isEmpty ? "None" : chosen.map(\.name).joined(separator: ", ")
    }

    private func blockedType(_ code: Int) -> Binding<Bool> {
        Binding(get: { model.settings.dnsBlockedTypes.contains(code) },
                set: { on in
                    commitDrafts()
                    model.updateSettings(by: .user) { settings in
                        settings.dnsBlockedTypes.removeAll { $0 == code }
                        if on { settings.dnsBlockedTypes.append(code) }
                    }
                })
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
        commitOverrides()
        commitSinkhole()
    }

    private func draft(_ value: Binding<String?>, saved: String) -> Binding<String> {
        Binding(get: { value.wrappedValue ?? saved }, set: { value.wrappedValue = $0 })
    }

    private func commitOverrides() {
        guard let draft = overridesDraft else { return }
        overridesDraft = nil
        model.updateSettings(by: .user) { $0.dnsOverrides = Self.lines(draft) }
    }

    private func commitSinkhole() {
        guard let draft = sinkholeDraft else { return }
        sinkholeDraft = nil
        model.updateSettings(by: .user) { $0.dnsSinkholeAddress = draft.trimmingCharacters(in: .whitespaces) }
    }

    private static func lines(_ text: String) -> [String] {
        text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    private func commitUpstream() {
        guard let draft = upstreamDraft else { return }
        upstreamDraft = nil
        model.updateSettings(by: .user) { $0.dnsUpstreamURL = draft }
    }

    private func commitSuffixes() {
        guard let draft = suffixesDraft else { return }
        suffixesDraft = nil
        model.updateSettings(by: .user) { $0.dnsBlockedSuffixes = Self.lines(draft) }
    }
}

/// Who answers DNS: the filter extension for every app, the loopback listener for whatever points at it, or nobody.
struct DNSProtectionStatusText: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if !model.settings.dnsProtectionEnabled {
            Text("Off").foregroundStyle(.secondary)
        } else if model.dnsProxyState == .active {
            Text("On for all apps").foregroundStyle(Theme.allowed)
        } else if model.dnsResolverRunning {
            Text("Only for apps using 127.0.0.1:\(String(model.dnsResolverPort))").foregroundStyle(Theme.attention)
        } else if case .failed(let reason) = model.dnsProxyState {
            Text("Not running (\(reason))").foregroundStyle(Theme.attention)
        } else {
            Text("Not running").foregroundStyle(Theme.attention)
        }
    }
}
