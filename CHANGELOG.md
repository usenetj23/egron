# Changelog

All notable changes to Egron. Each version links to its GitHub release, where the DMG and checksums live.

## [Unreleased]

### Added

- **A menu bar item you can compose.** Settings turns on network speed, a traffic graph (bars or line), the operating
  mode and the blocked count, in place of the earlier "Menu bar shows" picker. Network speed was started by NginxL.
- **More ways to remember an answer.** 5 and 30 minutes, 1 week, Until Restart and Until Logout, in the alert, the
  rule editor and the default setting. Timed rules show the time they have left.
- **AI providers.** Explanations can use the Apple on-device model, Ollama, OpenAI, Anthropic, Google Gemini or
  OpenRouter, beside any OpenAI compatible server. Keys live in the Keychain. Readable packet text is no longer sent to
  a model that is not on this Mac.
- **Local Services screen.** Listening ports with their current clients, a socket list, configured MCP servers and
  connections to AI providers. Block incoming connections to a program from its details.
- **Capture analyzer.** Packet Captures now lists files in a sidebar and shows conversations, a packet inspector,
  advice with ready block rules and 20 built in packet rules. Toolbar buttons have tooltips. The layout follows the idea
  of Tracexy (session first); the code is Egron's own.
- **Blocked DNS record types.** DNS Protection can answer chosen record types with no data.
- **Suricata and Snort rules for saved captures.** A new Rules tab in Packet Captures. Only the packet by packet subset
  is run (no pcre, no application layer, no stream reassembly, `flow` ignored); other rules are skipped with the reason.
- **Detections screen.** Each kind of finding can be turned off, given your own priority, and made to notify, post to
  the webhook or deny its host for 24 hours or for good. Hosts on the local network are never blocked this way, and
  such rules are marked unapproved.
- **Services screen.** Block whole services (remote access, VPNs, social networks, messengers, AI assistants,
  encrypted DNS, file sharing, cryptocurrency) with one switch each. It adds ordinary rules to a Blocked Services
  group, denies the service's installed app, and shows allow rules that still let it through.
- **More list presets:** Tor exit nodes, Feodo Tracker botnet servers and HaGeZi's DoH, VPN and proxy bypass list.
- **More statistics on Traffic.** Top downloading and top uploading applications, allowed and blocked connections
  over time, and the domains each browser loaded from.
- **More browsers recognized** (Zen, Orion, LibreWolf, Waterfox, Tor Browser), so browser only blocklists now apply
  to them.
- **Connection Log window.** Every connection opening with its time, verdict, application, destination and reason,
  filtered by time, verdict and text, with saved filters, details, blocking from an entry and CSV export (Pro). Open
  it with Shift Command L. It follows the history retention setting and keeps at most 200,000 entries.
- **Packet Captures window.** Start a capture with an interface, a time, packet and size limit and a filter by
  protocol, host, port or MAC address, stop it without a second password, and keep every capture and flow export in
  one list with its conversations, payload signals and readable text. Open it with Shift Command P.
- **Tidy Up window.** Findings open in their own window: the rule next to the rule covering it, the app's details,
  its recorded connections, what your other rules suggest and, if a model is set up, its explanation.
- **Diagnostics.** A Settings tab shows a test prompt and checks the filter extension, lockdown, tripwires, DNS
  blocking, the databases and the audit log. `docs/MANUAL_TESTS.md` lists what only a person can check.
- **egronctl.** With command line access turned on, `egronctl` reads status, rules, findings and verifies the audit
  log over a socket only your user can open; its one change is a deny rule that expires (`block ... --ttl`).
- **Configuration profiles.** Export the policy as a `.mobileconfig` file and install one on another Mac.
  Installing only ever tightens. Pushing profiles through MDM is not supported.
- **DNS sinkhole for blocked domains.** DNS protection can also answer the domains of enabled blocklists and blanket
  deny rules, for every app; a name an allow rule mentions is left alone.
- **Hand-off to an analyzer.** A finding's recorded flows (headers and timings, no payload) can be saved as a pcap
  and given to a program you choose, which runs without a shell for at most two minutes.
- **Alert export and forwarding.** Findings export as CSV, JSON, STIX 2.1, ECS or YARA-L, and can be sent to a
  syslog server (RFC 3164 or CEF, unencrypted UDP).
- **Audit log.** Rule changes, lockdown and findings are kept in a hash-chained log that Settings can verify. It
  detects edited or removed entries, not entries cut off the end or a file rewritten as a whole.
- **Extension health.** Settings shows whether the filter extension answers its heartbeat and holds the current
  rules. When its rules differ, Egron sends them again; a button does it on demand.
- **Richer connection prompts.** The prompt names the network owner (DB-IP ASN Lite, offline), the host name, a
  known tracker behind it and a suggestion learned on the Mac from your own rules. With a model configured it can
  explain the connection. Answers can now last 15 minutes, 1 hour or 24 hours.
- **Location rules.** Rules can apply to chosen countries, or to every country except them, picked from a list with
  flags. The filter enforces them with the DB-IP Country Lite database, which Settings > Locations can update, by
  hand or monthly. Local network addresses are never matched by a location condition.
- **Connection alerts without the filter extension.** In monitoring-only mode Egron now asks about connections no
  rule decides. It sees them only after they open, so your answer decides the next connection; connections that
  were already open when Egron started are never asked about.
- **Suggested actions on alerts.** Each alert shows a suggested next step: the local model's recommendation when
  one is configured, otherwise the detector's own first step. Only threat intelligence or correlated findings ever
  suggest blocking, and no alert suggests allowing.
- **Escalating automatic blocks.** A pattern that keeps coming back from the same app or host is blocked for
  longer each time. Offenses that involve a critical pattern or a watchlist country never decay below the first
  tier, and the anomaly detector uses a lower threshold for flows to watchlist countries. Offense history stays on
  this Mac for 7 days.
- **False positives.** An alert can be marked as a false positive. After three marks the same detector stops
  alerting about that host or app, marks expire after 30 days, and Settings shows which detectors are the loudest.
- **Volume deviation.** Egron learns each app's own per-minute data volume and reports a minute far above it,
  which catches backup storms and bulk uploads that a fixed threshold misses. On by default, with a switch in
  Settings. The baseline stays on this Mac.
- **Security alerts.** A new Alerts section finds beaconing, backdoor ports, port scans, upload spikes, cleartext
  protocols, watchlist countries, possible DNS tunnels, repeatedly retried blocks, generated domain names (DGA),
  statistical outliers (isolation forest) and threat-intelligence hits in the last 24 hours of Egron's own history,
  with no network calls. Every alert explains itself in plain language and offers Block, Show and Ignore.
- **Correlation and behavior.** A kill-chain alert fires when three independent detector families hit one process
  within 15 minutes. Egron also learns each process's own traffic shape and reports when it changes, flags dual-use
  tools (ngrok, chisel, mimikatz and others) that carry traffic, the first contact of a process with a hosted AI
  service, large uploads to AI services, and uploads while nobody has touched the keyboard or mouse.
- **Your own alert rules.** Conditions over recorded flows (process, host, domain, address, port, size, protocol,
  direction, JA3) with live hit counts. Sigma files import their supported subset, and the import lists what it
  skipped.
- **Security audit and privacy score.** A hardening score with its findings and recommendations on the Alerts
  screen, and an exposure score on the Traffic screen, both computed locally.
- **Lockdown.** A switch in the menu bar and in Settings blocks every connection except Allow rules, the local
  network and system essentials, and stays on across restarts until you lift it.
- **Traffic graph.** This Mac at the center, LAN devices on an inner ring and remote hosts sized by traffic, with
  filters, search, a legend and live links. Scroll or pinch to zoom about the pointer, drag to pan.
- **Threat intelligence (opt-in).** New remote addresses can be checked against AbuseIPDB, AlienVault OTX,
  VirusTotal or your own OpenCTI with your key. Only the address is sent.
- **AI explanations (opt-in).** Any OpenAI-compatible server (loopback by default) can explain a connection or an
  alert and suggest an action. Only the connection's description is sent, and only when you ask.
- **Packet captures.** Export a connection as a pcap file, or capture 60 seconds of real packets with the system
  tcpdump and analyze them in Egron: TLS fingerprints checked against known C2 frameworks, high-entropy cleartext,
  protocol and port mismatches and ICMP tunnels.
- **LAN devices.** Neighbours from the system ARP and NDP tables, the default gateway, hosts Egron filtered traffic
  to and Bonjour names, with the vendor from the MAC address. Egron sends no probes of its own.
- **Online blocklists.** Presets for CERT Polska, HaGeZi, AbuseIPDB, abuse.ch, blocklistproject and others, lists
  of URLs (matched by host name), CSV feeds with a column choice, and feeds that need a user name and API key.
  Credentials are only sent to the list's own host.
- **Rules screen.** Smart lists (Active, Denied, Recent Changes, Recently Used, Temporary, Unapproved), rule groups
  in the sidebar, rules grouped by application, traffic and match columns, a Catch-All rule, and subscribed
  blocklists shown in the list.
- **Monitoring mode.** Rules are evaluated and their matches counted, but nothing is blocked; each verdict says what
  the matching rule would have done.
- **Import JSON rule files.** `.lsrules` files become rules and blocklists. What Egron cannot express is
  skipped with a warning instead of widened to any.
- **DNS protection.** The filter extension's DNS proxy answers every app's lookups: it blocks the names you list
  (as not existing, or pointing at a sinkhole address), serves your own overrides and forwards the rest to the
  upstream you choose (plain, DNS over TLS or DNS over HTTPS) or to your usual server. Where the proxy is not
  available, a local listener on 127.0.0.1:5354 does the same for apps pointed at it. Settings shows which is true.
- **Outbound alert webhooks.** New critical findings can be posted to Discord, Slack or Telegram.
- **Tripwire.** Optional canary files in Documents and Desktop report ransomware-like tampering, an optional decoy
  port on this Mac reports local probing, and the router answering from a new MAC or a known Wi-Fi network from a new
  access point raises a finding. Canary files and the decoy port are off by default.
- **Security checkup.** Checks SIP, FileVault, Gatekeeper, the application firewall, software updates, listening
  services, Wi-Fi security and DNS settings.
- **Menu bar display.** The menu bar item can show the mark, the outgoing rate or recent blocks, and turns into a
  padlock during Lockdown.

### Changed

- **New menu bar panel.** The last 5 minutes as an upload and download chart, the apps that moved the most data in
  that time, Recently Denied, totals for 24 hours and DNS encryption state. The app list keeps its rows while the
  panel is open instead of reshuffling every second.

- Known Trackers is off on a new install until you say yes to the question on first launch.
- **The Alerts screen stays responsive** with hundreds of findings: the list updates only when its contents change.
- **Protection Health rows open the setting they describe.**
- **The Network Monitor shows a host name** wherever one is known from reverse DNS.

### Fixed

- Starting the command line socket no longer narrows the permissions of files created at the same moment.
- Grouping the Network Monitor by country no longer quits the app.
- Tidy Up no longer calls a rule redundant when deleting it would change a decision: the covering rule must be on
  in every profile that uses it, last as long, cover the same countries, and no other rule or blocklist may take over.
- “Capture live packets” ends after its 60 seconds and offers the file: a tcpdump that ignores the request to stop
  is killed. Only one capture runs at a time.
- The sidebar indents the Rules sub-list, and Active and Denied use the same marks as the rule list.
- Monitoring only mode no longer keeps more than a processor core busy: `nettop` is given an idle input.

## [1.6.0] - 2026-12-05

### Added

- **Ask before quitting.** ⌘Q and Quit in the menu bar panel ask first and say what keeps working while Egron is
  closed: rules always apply, and in Alert mode connections that would show an alert are allowed. Turn it off with
  Don’t ask again or in Settings › General. Quitting from the Dock, at logout or for an update does not ask.

### Changed

- **Settings has tabs.** General, Protection, Alerts, Locations, Privacy & Data and Egron Pro, in the Settings
  window. The sidebar button opens it.
- Settings no longer shows explanatory text under controls.

## [1.5.1] - 2026-12-05

### Added

- **Your location on the map.** Settings › Locations › Your location on the map chooses where "You" is drawn:
  the country from Language & Region (the default, as before), Location Services, or a spot you pin by
  right-clicking the map and choosing **Set My Location Here**. Location Services is opt in: Egron asks macOS for
  the Mac's position at about a kilometer of accuracy, uses it only for the map and never stores it
  ([#30](https://github.com/Azzurriii/egron/issues/30)).
- **Report a Problem** in the Help menu and the menu bar panel's menu opens a GitHub issue or an email with the app
  version, macOS version, Mac model and filter state filled in. **Copy Diagnostics** copies the same facts and the
  last 30 minutes of the app's log. Egron sends nothing itself.

## [1.5.0] - 2026-12-04

### Added

- **Known Trackers blocklist.** A built-in list of tracker domains from [Exodus Privacy](https://exodus-privacy.eu.org)
  (ODbL). New installs have it on, and existing users are asked once
  ([#28](https://github.com/Azzurriii/egron/pull/28)).
- **Blocklists by address.** Subscribe to any blocklist by its HTTPS address. Egron downloads it again every week and
  keeps the last good copy when a download fails. Hosts files with several names per line and adblock domain rules
  are read; cosmetic rules are skipped, and a list stops at 1,000,000 entries.
- **Trackers screen.** Shows which apps contacted trackers, by app or by company, with a switch per app that blocks
  them.
- **Show Dock icon** in Settings keeps the Dock icon all the time. It is off by default.

### Changed

- **Egron stays out of the Dock.** While the menu bar icon is shown, Egron has no Dock icon. The Dock icon comes back
  while an Egron window is open or minimized, so Cmd+Tab and the app menus work, and whenever the menu bar icon is
  hidden, so Egron can always be reached ([#10](https://github.com/Azzurriii/egron/issues/10)).

### Fixed

- The Settings window can be resized again. It opens at 640 by 640 points and can't shrink below 560 by 420.

## [1.4.3] - 2026-12-03

### Changed

- The connection alert shows the standard window buttons, with its header on the same row, so it is shorter.
  Close puts the waiting alerts aside until a new one arrives; they are denied when they time out. Minimize sends
  the alert to the Dock.
- The alert header shows the Egron app icon.

## [1.4.2] - 2026-12-03

### Fixed

- **No alert in Ask mode right after an update or install.** The app could send its settings before the filter
  was ready to apply them, and they were dropped, so the filter kept running on its older saved settings and
  allowed new connections without asking. The filter now holds what arrives early and applies it once it starts.

### Changed

- The connection alert is a standard macOS panel: system corners, shadow and background, so it draws faster.
  Drag it by its header or the app row, and later alerts open where you left it.

## [1.4.1] - 2026-12-03

### Fixed

- **Filter stuck in "Monitoring only" after an update.** During an in-place update macOS starts the new filter
  extension while the old one still holds its message service, and the new one never gets it until the Mac
  restarts. Rules, mode changes and alerts then never reached the filter. The service name now carries the build
  number, so old and new builds never compete for it. **If you are on 1.4, restart your Mac once after updating.**

### Changed

- Country flags are flat artwork from [flag-icons](https://github.com/lipis/flag-icons) instead of emoji, on the Map,
  in the Network Monitor and on the Traffic screen.
- Settings: About and the Egron Pro sheet show the app icon, and the notes under each section are shorter.
- Inspector actions are regrouped: Allow All and Deny All form one control, with New Rule and Show Related as quiet
  buttons below.

## [1.4] - 2026-12-03

### Added

- **Apple Services rule group.** A new built-in group with one rule, "Allow Apple services to any server"
  (outgoing only), so macOS background traffic no longer floods a new user with alerts
  ([#14](https://github.com/Azzurriii/egron/pull/14), closes [#12](https://github.com/Azzurriii/egron/issues/12)).
  - It covers only executables that validate as Apple system software and live under `/usr/libexec`,
    `/usr/sbin`, `/System/Library` or `/Library/Apple`.
  - Apps, command line tools in any `bin` folder, interpreters, servers and relays, WebKit Networking,
    Safari's cryptex and `/Library/Developer` are left out, so they still ask.
  - Rules for a specific app, rules naming a server and blocklist entries all win over it.
  - New installs get the group enabled in every profile. Existing users are asked once.
  - It is an ordinary group: turn it off, delete it, or narrow it in the rule editor, which gains an
    "Apple Services" option.

### Fixed

- **Long host names in the connection alert.** The Server choice is now a menu that truncates inside the card,
  instead of segments that pushed the card past the panel edge. The full host name is in the tooltip and the menu
  ([#13](https://github.com/Azzurriii/egron/pull/13), fixes [#9](https://github.com/Azzurriii/egron/issues/9)).
- **Square frame behind the alert.** The alert panel no longer draws a window shadow. The card draws its own, so
  macOS stops drawing a rectangular rim around the rounded card ([#13](https://github.com/Azzurriii/egron/pull/13)).

## [1.3] - 2026-11-30

### Added

- Egron updates itself in place with Sparkle.

## [1.2] - 2026-11-30

### Added

- The Map shows connections by city, with Apple Maps styles
  ([#8](https://github.com/Azzurriii/egron/pull/8)).
- Incoming connections from the local network are allowed by default.

### Fixed

- System DHCP is always allowed, so the filter cannot block IPv4 addressing.
- UDP replies from recently contacted servers count as outgoing, not incoming.

[1.6.0]: https://github.com/Azzurriii/egron/compare/v1.5.1...v1.6.0
[1.5.1]: https://github.com/Azzurriii/egron/compare/v1.5.0...v1.5.1
[1.5.0]: https://github.com/Azzurriii/egron/compare/v1.4.3...v1.5.0
[1.4.3]: https://github.com/Azzurriii/egron/compare/v1.4.2...v1.4.3
[1.4.2]: https://github.com/Azzurriii/egron/compare/v1.4.1...v1.4.2
[1.4.1]: https://github.com/Azzurriii/egron/compare/v1.4...v1.4.1
[1.4]: https://github.com/Azzurriii/egron/compare/v1.3...v1.4
[1.3]: https://github.com/Azzurriii/egron/releases/tag/v1.3
[1.2]: https://github.com/Azzurriii/egron/releases/tag/v1.2
