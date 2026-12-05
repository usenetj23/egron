# Roadmap and open decisions

Decisions deliberately deferred, features not built yet, and known limits.

## Open decision: TLS decryption

URL filtering works for listed **hosts**: a `url` entry blocks connections to its host name. Filtering by *path* over
HTTPS would mean terminating TLS, which `NEFilterDataProvider` alone cannot do. The options:

- **A. Local proxy that decrypts.** `NETransparentProxyProvider`, a locally generated CA in the system keychain and
  routing by SNI. Gives full URL and path visibility. Costs: a CA in the system trust store (security critical, breaks
  certificate pinning in some apps, needs a clean removal path), proxy complexity and overhead. A project of several
  weeks on its own.
- **B. Match the SNI or certificate host, no decryption (built).** The host name from the TLS ClientHello is matched
  against URL list hosts. No CA, and it works with the existing flow engine. The limit: a listed
  `https://evil.example/phish/login` blocks all of `evil.example`. Egron sees flows, not request paths.
- **C. Both.** B by default, A as an opt-in advanced setting with an explicit trust warning.

Recommendation: keep B, and decide on A or C only when there is demand for path-level filtering, because the trust
store cost of A is real and hard to undo.

## Not built yet

| Feature | Status |
|---|---|
| Localization and theming: translations and a light or dark override | Not built. The UI is English only and follows the system appearance. |
| Active LAN sweep: an opt-in scan that wakes every host on the subnet | Not built. `ArpSweeper` exists; the LAN map and spoof detection use the tables macOS already keeps. |
| Pushing configuration profiles through MDM (managed preferences) | Not built. Profiles are exported and installed as files from Settings. |
| `egronctl` inside the app bundle | Not built. The tool builds with `swift build` and is not shipped by the Xcode project. |
| Syslog over TCP or TLS | Not built. Findings are sent unencrypted over UDP. |
| Automatic capture and analysis when a finding appears | Not built. The hand-off to an analyzer is a button on the finding. |

## Needs a signed build to be confirmed

These are written and type-checked but were never run, because no signing identity was available:

- The DNS proxy in the filter extension. Both App IDs need the Network Extensions capability with DNS Proxy.
- Location rules, the extension heartbeat and re-sync inside the running extension.
- `docs/MANUAL_TESTS.md` as a whole.

## Known limits (not bugs)

- **The filter extension needs approval** in System Settings. Until then Egron runs monitoring only, and DNS
  protection falls back to a listener on 127.0.0.1:5354 that only apps pointed at it use.
- **Feeds that cannot be subscribed to as plain addresses** are not offered as presets: URLhaus (a form that returns
  HTML), CISA CM0035, dan.me.uk filtergen, Kaggle (sign-in), the OTX export (API key), and
  blocklistproject `malware.txt` (72 MB, over the 64 MiB download limit). Egron does not scrape.
- **URL entries match by host name**; see the TLS decision above.
