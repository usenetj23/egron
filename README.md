<p align="center">
  <img src=".github/assets/logo.png" width="128" height="128" alt="Egron logo">
</p>

<h1 align="center">Egron</h1>

<p align="center">
  <strong>An open source application firewall and network monitor for macOS.</strong><br>
  See every connection your Mac makes, and decide which ones go out.
</p>

<p align="center">
  <a href="https://github.com/Azzurriii/egron/releases/latest"><img src="https://img.shields.io/github/v/release/Azzurriii/egron?label=release" alt="Latest release"></a>
  <a href="https://github.com/Azzurriii/egron/actions/workflows/ci.yml"><img src="https://github.com/Azzurriii/egron/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/macOS-15%2B-black?logo=apple" alt="macOS 15+">
  <img src="https://img.shields.io/badge/Swift-SwiftUI-F05138?logo=swift&logoColor=white" alt="Swift and SwiftUI">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue" alt="License: AGPL-3.0-or-later"></a>
</p>

<p align="center">
  <a href="https://github.com/Azzurriii/egron/releases/latest"><strong>Download</strong></a> ·
  <a href="https://getegron.com">Website</a> ·
  <a href="docs/RULES.md">Rules guide</a> ·
  <a href="docs/ARCHITECTURE.md">Architecture</a> ·
  <a href="https://github.com/Azzurriii/egron/issues">Report a bug</a>
</p>

<p align="center">
  <img src=".github/assets/map.webp" width="900" alt="Egron Map: a 3D globe of the last 12 months of connections from the Mac, with the cities in the United States listed by connections and data">
</p>

---

Egron is a network monitor and application firewall for macOS, written in Swift and SwiftUI. It uses a Network Extension content filter to log outbound and inbound connections per process and to allow or deny them by rule.

The firewall is free: monitoring, alerts, rules, blocking and tracker protection have no limits and no trial. Egron Pro is a one-time purchase that adds tools for people who manage many rules or many networks, and it is how the project is funded. The whole app is open source under the AGPL, so every feature is also free when you build it yourself.

## Features

- **Network Monitor**: live connections grouped by app or server, with traffic, state and the matching rule. Connections no rule decides are marked, can be filtered and take a rule in one click.
- **Alerts**: in Alert mode, connections no rule covers are held until you allow or deny them (once, for 5, 15 or 30 minutes, an hour, a day or a week, until the app quits, until you log out or restart, or permanently). The prompt shows who operates the network, the host name, a known tracker behind it, a suggestion learned on your Mac from your own rules, and, if you set up a model, its explanation.
- **Rules**: match by app, app group, host, domain, IP range, port, protocol, direction and interface. Precedence is deterministic: the most specific rule wins. See [docs/RULES.md](docs/RULES.md).
- **Connection Log**: every connection as it was decided, kept as long as your history (at most 200,000 entries), with filters you can save, details and CSV export (Pro in the official app).
- **Detections**: every kind of finding Egron raises, each of which you can turn off, give your own priority, and let notify, post to your webhook or block the host it is about (never anything on your local network).
- **Packet rules**: import Suricata or Snort rule files and check saved captures against them, after the fact and without blocking. Supported: header, content with its positions, dsize, itype and icode; other rules are listed as not supported.
- **DNS record types**: DNS Protection can refuse chosen record types (TXT, NULL, ANY, HTTPS and others) for every name without a hosts override.
- **Capture analyzer**: a capture read as conversations with protocol filters and traffic over time, each packet opened layer by layer beside its bytes, suggestions on what to do with one click rules, and 20 ready packet rules. While capturing, the view refreshes every few seconds.
- **Local Services**: which of your programs listen on which port and who is connected (local AI model servers are named), every TCP and UDP socket, the MCP servers your AI tools are set up with, and which apps talk to AI providers.
- **Services**: block TeamViewer, AnyDesk, VPNs, social networks, messengers, AI assistants, encrypted DNS and more with one switch each. The list is built in, so blocking downloads nothing; for Tor exit nodes and malicious addresses there are online lists under Blocklists.
- **Packet Captures**: record packets with the system's `tcpdump` (macOS asks for an administrator password), filtered by interface, protocol, host and port, and read the conversations and payload signals in Egron. The files stay on your Mac.
- **Tidy Up**: finds redundant rules, rules that never match, and rules for apps that are no longer installed.
- **Known Trackers**: a built-in list of analytics, advertising and crash reporting servers. Egron asks once whether to turn it on.
- **Trackers report**: which apps contacted trackers and which companies run them, with one switch per app to block them.
- **Blocklists**: subscribe to lists on the web (updated weekly) or import text files of domains, addresses and ranges, with per-entry exceptions.
- **Profiles**: enable rule groups and blocklists per profile; switch automatically by Wi-Fi network.
- **Map and Traffic**: connections by destination country, or by city with the optional DB-IP city database, and per-app bytes sent and received over time.
- **Menu bar**: the item can show network speed, a traffic graph, the operating mode and the blocked count. Its panel has the last 5 minutes of traffic by app, recently denied connections, mode and pause controls.

## Install

**Requirements:** macOS 15 Sequoia or later. On macOS 26, Egron uses Liquid Glass; on macOS 15, the standard controls.

1. Download `Egron-<version>.dmg` from the [latest release](https://github.com/Azzurriii/egron/releases/latest).
2. Drag **Egron** into **Applications**. macOS only runs the filter extension from `/Applications`.
3. Open Egron, then allow the extension in **System Settings › General › Login Items & Extensions › Network Extensions**, and allow the content filter when prompted.

Until the extension is approved, Egron runs in monitor only mode: it shows connections but cannot block them. The status indicator shows the current mode.

To remove Egron, or to start again from a clean install, see [UNINSTALL.md](UNINSTALL.md).

### Verify your download

Each [release](https://github.com/Azzurriii/egron/releases) lists the commit it was built from and the SHA-256 of the DMG. Egron is signed with Developer ID team `2X8CQ6FBH2` and notarized by Apple:

```bash
shasum -a 256 Egron-*.dmg
codesign -dv --verbose=2 /Applications/Egron.app 2>&1 | grep TeamIdentifier
spctl --assess -vv /Applications/Egron.app
```

## How Egron compares

| | Egron | Little Snitch | LuLu |
|---|:---:|:---:|:---:|
| Open source | Yes (AGPL) | | Yes (GPL) |
| Price | Free, or one-time Pro | Paid | Free |
| Alerts for new connections | Yes | Yes | Yes |
| Blocklists from files or URLs | Yes | Yes | Yes |
| Map of destinations | Yes | Yes | |
| 12 months of traffic history | Yes | Yes | |
| Trackers report by app and company | Yes | | |
| Encrypted DNS | Planned ([#18](https://github.com/Azzurriii/egron/issues/18)) | Yes | |

Based on each project's own website and documentation in December 2026, not on testing. [#26](https://github.com/Azzurriii/egron/issues/26) tracks where Egron is still behind. If something here is wrong, please [open an issue](https://github.com/Azzurriii/egron/issues/new/choose).

## Privacy

- Rules, history and settings are stored locally.
- No account, no analytics, no Egron server.
- Egron makes only these connections itself, and none carries your data:
  - Polar (`api.polar.sh`), to activate and check an Egron Pro license. Builds without a license never make it.
  - GitHub (`github.com`, and `release-assets.githubusercontent.com` for the download), to check for and download updates in the official app. Egron asks before checking automatically, and Settings can turn it off. Builds from source never make it.
  - DB-IP (`download.db-ip.com`), only if you download the city database for the Map or press Update Now for the country and network owner databases (location rules and the owner shown on alerts), and once a month for each database whose monthly update you turn on. All lookups stay on your Mac.
  - The SANS Internet Storm Center (`isc.sans.edu`), only if you turn on Look up ports at SANS ISC in Settings and click Look Up Port. It receives the port number and nothing else. Its data is licensed for non-commercial use.
  - The address of each blocklist you subscribe to, once when you add it and then once a week. Egron never subscribes on its own.
- "You" on the Map is the country set in Language & Region, found offline. You can pin your own spot instead (right-click the map), or choose Location Services in Settings: macOS then works out the Mac's position, which Egron rounds to about a kilometer, uses only for the Map and never stores.
  - The threat-intelligence provider you enable in Settings (AbuseIPDB, OTX, VirusTotal or your own OpenCTI). Off by default; when on, only the remote address is sent for a verdict. Verdicts are kept on this Mac for 30 days, so an address is not sent again while its answer is fresh. With VirusTotal chosen, Check at VirusTotal sends the one address, host name or URL you picked, only when you click. With a Shodan key entered, Look Up at Shodan sends the one public address you picked, only when you click. With a Censys token entered, Look Up at Censys sends the one public address you picked, only when you click. Look Up at Tranco sends the one domain you picked to tranco-list.eu, only when you click, with no key and nothing else.
  - The AI you choose for explanations. Off by default, and used only when you click Explain: your own OpenAI compatible server, the Apple on-device model (macOS 26, nothing leaves the Mac), Ollama on this Mac, or OpenAI, Anthropic, Google Gemini or OpenRouter with your own key (kept in the Keychain). List Models asks that provider for its models. What is sent is the connection's description (app, signature, address, port, names and verdicts shown on it, or for a rule in Tidy Up its app, server, port, finding and up to five recorded destinations, or for a packet capture its digest: conversations and signals, plus readable text from the packets only when the model is on this Mac).
  - Your DNS resolver, for the host name behind an address, only with Look up host names turned on or when you click Look Up on a prompt.
  - The webhook address you enter in Settings (Discord, Slack or Telegram). Off by default; only the text of new critical findings, and of the kinds you switch Webhook on for in Detections, is posted.
  - Your DNS resolver, for `example.com`, when you run the checks in Settings > Diagnostics.
  - The syslog server you enter in Settings. Off by default; each new finding is sent to it unencrypted over UDP.
  - `http://127.0.0.1:<port>/v1/models` on this Mac, only when you click Ask for Models in Local Services.
  - The upstream DNS resolver you enter for DNS Protection. Off by default; when on, Egron forwards the lookups it does not block or override. With no upstream entered they go to the server your Mac would have asked anyway.
- The Map uses Apple Maps by default, which loads map imagery from Apple for the area on screen. Choose the Outlines style to keep the Map fully offline: Egron then draws it from bundled data.

Local Services reads, only while it is open, the output of `lsof` and `ps` and the MCP settings files of Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Codex, Gemini CLI, Zed and LM Studio. Environment values and headers are not read into the app, and arguments that look like keys are masked. Nothing of it is stored or sent anywhere.

## How it works

Egron has two parts: the app you interact with, and a content filter that runs as a system extension using Apple's [Network Extension](https://developer.apple.com/documentation/networkextension) framework. The filter sees each new connection, checks it against your rules and either allows it, blocks it, or holds it while the app asks you. Rule evaluation is deterministic, so the same connection always gets the same answer.

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) covers the components and how they talk to each other. [docs/RULES.md](docs/RULES.md) covers rule matching and precedence in detail.

## Free and Pro

Everything that protects your Mac is free. Pro is for organizing and moving rules at scale.

| | Free | Pro |
|---|:---:|:---:|
| Network Monitor with live connections per app and server | Yes | Yes |
| Alerts for new connections, with Allow and Deny once, until quit or forever | Yes | Yes |
| Unlimited rules by app, host, domain, IP range, port, protocol and direction | Yes | Yes |
| Rule groups and Tidy Up | Yes | Yes |
| Known Trackers list and the Trackers report | Yes | Yes |
| Alert, Silent Allow and Silent Deny modes, and Pause protection | Yes | Yes |
| What Was Blocked, to find and undo a block | Yes | Yes |
| Map by country, or by city with the free DB-IP database | Yes | Yes |
| Traffic per app with 12 months of history | Yes | Yes |
| Menu bar with live traffic, mode and pause controls | Yes | Yes |
| Profiles | 1 | Unlimited, switching by Wi-Fi network |
| Blocklists, subscribed or imported | | Yes |
| Application groups | | Yes |
| Rules import and export, traffic export as CSV | | Yes |

Egron Pro is a one-time purchase for up to 5 Macs, with no subscription and no account. The license key is sent by email and entered in Settings.

Removing or losing a license does not change what Egron enforces: existing profiles, blocklists and application groups keep working.

Building from source unlocks all features. A license provides the signed, notarized app with updates, and keeps Egron maintained.

## FAQ

<details>
<summary><strong>Why does Egron have to be in /Applications?</strong></summary>

macOS only loads system extensions, including network content filters, from apps in `/Applications`. If Egron runs from anywhere else, it can monitor but not filter.
</details>

<details>
<summary><strong>Egron says "monitor only". What do I do?</strong></summary>

The content filter hasn't been approved yet. Go to System Settings › General › Login Items & Extensions › Network Extensions, enable Egron, and allow the content filter.
</details>

<details>
<summary><strong>Can I use every feature without paying?</strong></summary>

Yes. Building from source unlocks all features.
</details>

<details>
<summary><strong>What happens if my license expires or I remove it?</strong></summary>

Pro licenses don't expire. If one is removed, Egron keeps enforcing existing profiles, blocklists and application groups.
</details>

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for building from source, the project layout and how to send changes. For larger changes, open an issue first. Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md). Issues labeled [good first issue](https://github.com/Azzurriii/egron/labels/good%20first%20issue) are a good place to start.

Bug reports should include your macOS version, Egron version and steps to reproduce.

Report security issues privately as described in [SECURITY.md](SECURITY.md), not in public issues.

## Support development

Egron is maintained by one developer. Buying [Egron Pro](https://getegron.com) is the most direct way to support it.

## Credits

- IP geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0)
- Optional list presets: [CERT Polska](https://cert.pl) domains, [HaGeZi](https://github.com/hagezi/dns-blocklists) (GPL-3.0), [KADhosts](https://github.com/FiltersHeroes/KADhosts), [Tor Project](https://check.torproject.org) exit nodes, [Feodo Tracker](https://feodotracker.abuse.ch) (CC0)
- Map outlines from [Natural Earth](https://www.naturalearthdata.com) 1:110m and 1:50m (public domain)
- [Public Suffix List](https://publicsuffix.org) (MPL 2.0, unmodified)
- Country flags from [flag-icons](https://github.com/lipis/flag-icons) 7.2.3 (MIT), drawn to PNG by `scripts/render-flags.swift`
- Detection ideas, traffic classification lists and C2 fingerprints from [Wiretap](https://github.com/aixisstudio/Wiretap) (AGPL-3.0; the C2 fingerprint table is CC0)
- Known trackers derived from the [Exodus Privacy](https://reports.exodus-privacy.eu.org/en/trackers/) tracker database (ODbL 1.0) by `scripts/build-trackers` (Rust)

## License

Egron is licensed under the [GNU Affero General Public License v3.0 or later](LICENSE). The Egron name and icon are not covered by that license; see [TRADEMARKS.md](TRADEMARKS.md).