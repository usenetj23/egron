# Rule evaluation

`RuleEngine` (EgronCore/Engine/RuleEngine.swift) is deterministic: no I/O, no clock reads (time is a parameter), no randomness.
Order of rules in a list never matters.

## 1. Which rules apply
A rule is considered only if all of these hold:
1. the rule is enabled and its group is enabled;
2. its group is enabled in the **active profile** (no active profile = every enabled group applies);
3. it is not expired (`RuleLifetime.until(date)` in the past is skipped; `untilQuit` / `untilRestart` / `untilLogout` rules are removed by `AppModel`:
   an `untilQuit` rule ends when the app's last watched process exits, command-line tools included (`ProcessExitWatcher`));
   An `untilRestart` or `untilLogout` rule is removed when the app next starts and sees a new boot time or login
   session; until the app has started, the filter keeps enforcing the configuration it saved.
4. all of its conditions match: app (signature or path, app group, or Apple services), server (host, domain, CIDR/IP), port, protocol (QUIC counts as UDP), direction, interface, geographic scope (see section 8).

App by signature: the bundle identifier must match **and** the running code's signature must validate and belong to the rule's
team. A rule without a team is for Apple's own software (Apple platform code has no team identifier), so it needs Apple's signature;
another developer's app claiming `com.apple.Safari` does not inherit Safari's rules. The filter checks the running process named by
the flow's audit token, not the file now at its path.

App by path: a rule made for a program identified by its path (tools without a Developer ID, such as Homebrew builds) is pinned to
that program's code directory hash (`AppRef.pinnedHash`), taken from the kernel for the process that connected. A different
program at the same path (replaced, rebuilt or updated) does not match; the connection then falls to the next rule or the mode, and
the verdict says the program changed. Allowing it from an alert moves the rule to the new build; Tidy Up lists such rules with
**Update Rule**. A rule with **Allow updates at this path** has no pin and matches whatever is at the path, which is how rules made
before pinning behave. Application group members are never pinned.

Host names: the name a process connects by, and answers it gets from its own DNS server, are claims. Only the system resolver's
answers are evidence (`HostAttribution`). When evidence contradicts a claim (the name resolved, but not to this address) or names the
address differently, the connection is judged both ways and the stricter verdict (deny, then ask, then allow) wins. A claim nothing
contradicts is used as is, so host rules keep working with encrypted system DNS.

Domain matching: `slack.com` matches `slack.com` and `a.b.slack.com`, never `notslack.com`. Names are lowercased, trailing dot ignored.
CIDR works for IPv4 and IPv6 (IPv4-mapped IPv6 is normalised to IPv4; v4 never matches a v6 range). Hostname-only requests cannot match address rules.

## 2. Which applicable rule wins (first difference decides)
0. **Priority.** A priority rule (`Rule.isPriority`) beats every rule that is not one, and every blocklist entry. Between priority
   rules the steps below apply. Alerts never create priority rules; **Allow** in What Was Blocked makes one only when an ordinary
   rule would still lose.
1. **Specificity**, more specific beats broader. Compared lexicographically in this order:
   server (host or single IP > domain, more labels first > CIDR, longer prefix first > any),
   then port (single > range > any), then application (specific app > app group or Apple services > any app),
   then the number of non-wildcard protocol / direction / interface conditions.
2. **User rule beats blocklist** at equal specificity (see below).
3. **Deny beats ask beats allow.**
4. Newest `createdAt`, then rule id (total order).

## 3. Blocklists
Entries of enabled blocklists (enabled in the active profile) act like deny rules for outgoing connections with any app and any port,
at the specificity of the entry (`host`/IP = host rank, `*.domain` = domain rank, CIDR = CIDR rank). Consequences:
* a user rule of equal specificity wins whether allow or deny, which is how "exceptions" to a list work
  (`Allow Safari → cdn.adserver.example` beats `*.adserver.example`);
* a broader user rule loses (`Allow Safari → any server` does not override a blocklisted domain), unless it is a priority rule.
`*.example.com` matches `example.com` and every subdomain. Blocklists never apply to incoming connections.

The built-in Known Trackers list (`TrackerCatalog.listID`) and subscribed lists are ordinary blocklists here. The
Trackers report's per-app switch adds ordinary deny rules (`App → any server in tracker domain`, outgoing) to the
"Blocked Trackers" group (`AppModel.blockedTrackersGroupID`). Being app-specific, they beat the same entry on a
blocklist and an any-app exception for the same domain. A host exception (what "Allow Exception" creates) is more
specific than the domain, so it still lets that one host through, and a priority rule beats them.

The Services screen adds deny rules (any app → a service's domain or host, and the service's installed app → any
server, outgoing) to the "Blocked Services" group (`ServiceCatalog.groupID`), with stable identifiers. They are ordinary
rules: because the server is compared first, they beat an app's `→ any server` allow, while an allow rule naming one of
the service's hosts for one app still wins. The screen counts such rules.

## 4. Apple Services
`AppMatcher.appleServices` matches macOS background services (`AppleServices.contains`, EgronCore/Models/AppleServices.swift):
the code signature validates as Apple system software (`CodeSigning.Kind.appleSystem`) **and** the executable is under
`/usr/libexec`, `/usr/sbin`, `/System/Library` or `/Library/Apple` (also inside the OS cryptex). Excluded even when Apple signed:
anything in an `Applications` folder (Safari, Mail, Messages, their widgets), `/usr/bin`, `/bin` and `/sbin` tools (`curl`, `ssh`,
interpreters), Safari's cryptex (`Cryptexes/App`), WebKit's networking process (it carries web traffic for every app),
`nsurlsessiond` (it runs background transfers for any app) and `/Library/Developer` (Simulator runtimes). An ad hoc or unsigned binary at a system path never matches.

New installs get a built-in group **Apple Services** (fixed id `AppleServices.groupID`) with one rule,
`Allow Apple services → any server`, outgoing only, enabled in every profile. It is an ordinary group and rule: it can be turned off,
deleted, or edited to narrow it. Existing users are asked once (`StoreKey.appleServicesOffered`); a load that failed never counts as a new install.
Because the rule names no server, any blocklist entry and any user rule naming a server or a specific app is more specific and wins.

## 5. Pause
While protection is paused (`FilterPause` in the configuration), every connection is allowed with `Verdict.Source.paused` and still
logged. The filter switch comes first; the pause comes before rules and blocklists. A timed pause ends at its time in the extension
even when the app is not running; a pause until restart ends when `kern.boottime` changes.

## 6. No match
Outgoing: the operating mode decides (Alert = ask, Silent Allow = allow, Silent Deny = deny).
Incoming: the active profile's incoming default (deny if there is no profile). Filter switched off: everything is allowed,
`Verdict.Source.filterDisabled`.

## 7. Verdict
`Verdict { action, source (.rule / .blocklist / .modeDefault / .incomingDefault / .oneTimeDecision / .filterDisabled / .paused), reason }`.
`reason` is human readable, e.g. `Allow Slack → any server in slack.com`.

## 8. Geographic scope (geo)
`RuleCondition.geo` restricts a rule to remote addresses whose country (ISO 3166-1 alpha-2) is in `GeoMatcher.countries`
(or not in `GeoMatcher.except`; `.any` skips the check). A rule with a geo condition is *more specific* than one without
(geo counts among the non-wildcard extras in section 2's specificity order), so `Allow Slack → any server in RU` cannot
leak to non-Russian addresses while `Allow any app → any server` still wins elsewhere.

The filter extension and the app evaluate the condition with the same offline country database (DB-IP Country
Lite or the user's own): the app hands it to the extension over XPC and the extension keeps its own copy, so rules
apply with the app closed. Local network addresses have no country, so neither form of the condition catches them.
Until the extension has received a database, a geo condition matches nothing. Nothing is sent to a third party to
evaluate a rule.

Countries are picked from a list in the rule editor; the engine does not silently
normalize or drop them.

## Note on the design artboards
The Rules artboard says an app-specific allow for a domain "would still be overridden" by an any-app deny at equal specificity.
With the order above an app-specific rule is *more* specific, so it wins. The product spec was followed; artboard copy differs.
