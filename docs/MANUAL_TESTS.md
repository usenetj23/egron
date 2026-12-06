# Manual tests

What the automatic tests and Settings > Diagnostics cannot check. Run these on a build signed with your team,
installed in `/Applications`, after Diagnostics passes.

## Filter extension

- [ ] First launch asks to allow the extension; after allowing it, the status reads "Filter active".
- [ ] In Alert mode, `curl https://example.com` from Terminal shows a prompt and waits for the answer.
- [ ] Deny blocks it; Allow for 15 minutes lets it through, and the rule disappears after 15 minutes.
- [ ] With the app quit, existing deny rules still block.
- [ ] A location rule (deny a country) blocks a server in that country, with the app open and with it quit.
- [ ] Settings > Protection shows "Answering, rules in sync"; "Resync Rules" keeps it so.

## Connection prompt

- [ ] A connection to a bare address offers "Look Up" and shows the name after clicking it.
- [ ] With the network owner database downloaded, the prompt names the owner.
- [ ] With a model configured, "Explain" answers and the panel stays on screen.

## DNS protection

- [ ] Turning it on shows "On for all apps".
- [ ] `dig` of a blocked name answers NXDOMAIN, or the sinkhole address when one is set.
- [ ] An override resolves to its address; other names still resolve.
- [ ] Names still resolve after a restart, a network change, and with a DoH upstream.
- [ ] Turning it off, or turning the filter off, restores normal lookups.

## Traffic graph

- [ ] Zooming with the trackpad and the scroll wheel is smooth with a few hundred nodes.
- [ ] Panning and selecting a node stay responsive while traffic arrives.

## Live capture

- [ ] Capture a connection that closes right away: after about a minute the dialog offering the file appears, and
      `pgrep tcpdump` prints nothing.
- [ ] Starting a second capture while one runs is refused.
- [ ] Window > Packet Captures: a new capture asks for the password once, shows progress and ends in the list with a
      packet count.
- [ ] Stop ends a running capture within a few seconds with no second password, and the file opens.
- [ ] A capture on one interface with a port and a host filter records only that traffic.
- [ ] Repeat opens the form with the same settings. Delete moves the file to the Trash.

## Traffic statistics

- [ ] Top Download and Top Upload follow the range and application filters.
- [ ] Sites by Browser lists domains for each browser that was used; without the filter extension many connections
      only have an address.

## Blocked services (needs a signed build with the filter extension)

- [ ] Blocking a service in Services stops its site in a browser and its app; unblocking restores both.
- [ ] A narrower allow rule is reported on the service's row.
- [ ] Subscribing to Tor exit nodes loads addresses.

## Detections

- [ ] Turning a detection off removes its findings; a priority changes their badge on the Alerts screen.
- [ ] With Block Host set, a new finding adds one unapproved deny rule; deleting it does not bring it back at once.
- [ ] Notify and Webhook announce a warning finding once.

## Packet rules

- [ ] Packet Captures, Rules tab: import a rules file, see loaded and not supported counts and matches.
- [ ] Remove Rules empties the tab; the rules stay after a restart until removed.

## DNS record types

- [ ] With TXT blocked, `dig TXT example.com` through Egron's resolver returns no answers; `dig A` still does.

## Capture analyzer

- [ ] During a capture the conversations appear and grow without reopening it.
- [ ] Protocol filters and search narrow the table; a chosen packet shows layers and hex.
- [ ] Add Rule and the Block button in Advice create rules that show up on the Rules screen.
- [ ] Ready rules switched on stay on after a restart and report matches.
- [ ] Hovering each toolbar button shows what it does.

## Local services

- [ ] A local model server shows under Listening with its clients; Ask for Models lists its models.
- [ ] Sockets: TCP and UDP filters, Hide listening and Hide loopback narrow the table.
- [ ] MCP Servers lists the configured servers, none of them showing a key.
- [ ] Leaving the screen stops the periodic `lsof` runs.

## AI providers

- [ ] Apple on-device model shows its status and answers on a Mac with Apple Intelligence.
- [ ] A hosted provider: save a key, List Models, choose one, Explain; Remove deletes the Keychain item.
- [ ] A wrong key says to check the key.

## First launch

- [ ] A new install asks about known trackers; Not Now leaves the list off and it is not asked again.

## Rule lifetimes

- [ ] A timed answer shows its time left in Rules and disappears when it runs out.
- [ ] An Until Logout rule is gone after logging out and in again; it stays after quitting and reopening Egron.

## Connection log

- [ ] Window > Connection Log lists new connections while open; with Live off the list stays still.
- [ ] The range, verdict and search filters narrow the list; a saved filter comes back after a restart.
- [ ] Block This Destination creates a deny rule; Capture Packets opens the capture form filled in.
- [ ] Clear History empties the log.

## Tidy Up and sidebar

- [ ] Review on the Rules screen opens the Tidy Up window; selecting several findings allows turning off or deleting them.
- [ ] Show in Rules brings the main window forward with the rule selected.
- [ ] With a model set up, Explain answers in the window.
- [ ] The Rules sub-list and the groups sit one level in; collapsing and expanding works.

## Menu bar and appearance

- [ ] The menu bar panel keeps its height in every state.
- [ ] Settings, General, Menu Bar: each part appears on and leaves the item at once, in light and dark menu bars.
- [ ] With the panel open, the app list keeps its rows while traffic changes; closing and reopening ranks it again.
- [ ] Lockdown shows a padlock in the item whatever parts are on.
- [ ] Prompts and screens read well in light and dark appearance.

## Tripwire, forwarding and command line

- [ ] Editing a canary file raises a critical finding within a minute.
- [ ] A new finding reaches the syslog server entered in Settings.
- [ ] With command line access on, `swift run egronctl status` answers; with it off, it does not.
- [ ] An exported profile installs on another account and changes nothing that was already stricter.
