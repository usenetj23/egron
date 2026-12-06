//! Deterministic rule evaluation, the same decisions as `RuleEngine` in EgronCore. See docs/RULES.md for the precedence.

use crate::blocklist::{Hit, Index as BlocklistIndex};
use crate::model::*;
use crate::net::{domain_matches, normalize, Cidr, Ip};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    Rule(Id),
    Blocklist { list: Id, entry: u32 },
    ModeDefault(Mode),
    IncomingDefault,
    FilterDisabled,
    SystemEssential,
    LocalNetworkIncoming,
    Paused,
    Lockdown,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Verdict {
    pub action: Action,
    pub source: Source,
}

#[derive(Clone, Copy)]
enum Kind {
    Rule(usize),
    Blocklist(Hit),
}

#[derive(Clone, Copy)]
struct Candidate {
    kind: Kind,
    spec: Spec,
}

pub struct Engine {
    cfg: Config,
    /// Enabled rules of an active group.
    rules: Vec<usize>,
    all: Vec<Rule>,
    hosts: HashMap<String, Vec<u32>>,
    domains: HashMap<String, Vec<u32>>,
    ranges: Vec<(Cidr, u32)>,
    applications: HashMap<String, Vec<u32>>,
    remainder: Vec<u32>,
    blocklist: BlocklistIndex,
    browsers_only: HashMap<Id, bool>,
}

const BROWSER_IDS: [&str; 16] = [
    "com.apple.Safari", "com.apple.SafariTechnologyPreview", "com.google.Chrome", "com.google.Chrome.helper", "org.mozilla.firefox",
    "org.mozilla.firefoxdeveloperedition", "com.brave.Browser", "com.microsoft.edgemac", "company.thebrowser.Browser",
    "com.operasoftware.Opera", "com.vivaldi.Vivaldi", "app.zen-browser.zen", "com.kagi.kagimacOS", "io.gitlab.librewolf-community",
    "net.waterfox.waterfox", "org.torproject.torbrowser",
];
const BROWSER_WORDS: [&str; 9] = ["safari", "chrome", "firefox", "brave", "edge", "arc", "opera", "vivaldi", "chromium"];

fn is_browser(r: &Request) -> bool {
    if r.bundle_id.as_deref().is_some_and(|b| BROWSER_IDS.contains(&b)) || r.helper_bundle_id.as_deref().is_some_and(|b| BROWSER_IDS.contains(&b)) {
        return true;
    }
    r.name.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).any(|w| BROWSER_WORDS.contains(&w.to_lowercase().as_str()))
}

const SYSTEM_LOCATIONS: [&str; 4] = ["/usr/libexec/", "/usr/sbin/", "/System/Library/", "/Library/Apple/"];
const CRYPTEX_ROOTS: [&str; 2] = ["/System/Volumes/Preboot/Cryptexes/OS", "/System/Cryptexes/OS"];
const EXCLUDED_FRAGMENTS: [&str; 9] = [
    "/WebKit.framework/", "/JavaScriptCore.framework/", "/Tcl.framework/", "/Ruby.framework/", "/Python.framework/", "/System/Library/Perl/",
    "/System/Library/Tcl/", "/usr/libexec/postfix/", "/usr/libexec/apache2/",
];
const EXCLUDED_EXECUTABLES: [&str; 14] = [
    "sshd", "sshd-session", "sshd-auth", "sftp-server", "ssh-keysign", "httpd", "httpd-wrapper", "apachectl", "sendmail", "postfix", "ftp-proxy",
    "tftpd", "slapd", "qlmanage",
];

fn is_apple_service(r: &Request) -> bool {
    if r.signing != Signing::AppleSystem {
        return false;
    }
    let mut path = r.path.as_str();
    for root in CRYPTEX_ROOTS {
        if let Some(rest) = path.strip_prefix(root) {
            if rest.starts_with('/') {
                path = rest;
                break;
            }
        }
    }
    let components: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
    let Some(name) = components.last() else { return false };
    SYSTEM_LOCATIONS.iter().any(|l| path.starts_with(l))
        && !components.contains(&"..")
        && !components.contains(&"Applications")
        && !components.contains(&"bin")
        && !EXCLUDED_EXECUTABLES.contains(name)
        && *name != "nsurlsessiond"
        && !EXCLUDED_FRAGMENTS.iter().any(|f| path.contains(f))
}

impl AppRef {
    fn matches(&self, r: &Request) -> bool {
        if !self.by_path {
            let (Some(bundle), Some(app_bundle)) = (&self.bundle_id, &r.bundle_id) else { return false };
            if !(bundle == app_bundle || r.helper_bundle_id.as_ref() == Some(bundle)) {
                return false;
            }
            if !matches!(r.signing, Signing::DeveloperId | Signing::AppleSystem) {
                return false;
            }
            return match &self.team_id {
                Some(team) => r.team_id.as_ref() == Some(team),
                None => r.signing == Signing::AppleSystem,
            };
        }
        match &self.path {
            Some(path) if *path == r.path => match &self.pinned_hash {
                None => true,
                Some(hash) => r.cdhash.as_ref() == Some(hash),
            },
            _ => false,
        }
    }

    /// The reference names the application this tool sits inside. Deny and Ask rules only.
    fn contains_tool_in(&self, r: &Request) -> bool {
        !self.by_path && self.bundle_id.is_some() && self.bundle_id == r.container_bundle_id
    }
}

struct Ctx<'a> {
    r: &'a Request,
    ip: Option<Ip>,
}

impl Engine {
    pub fn new(j: ConfigJ) -> Option<Engine> {
        let profile = j.profile.as_ref();
        let profile_groups: Option<HashSet<Id>> = profile.map(|p| p.enabled_group_ids.iter().map(|s| id(s)).collect());
        let active_groups: HashSet<Id> = j
            .groups
            .iter()
            .filter(|g| g.enabled && profile_groups.as_ref().map(|set| set.contains(&id(&g.id))).unwrap_or(true))
            .map(|g| id(&g.id))
            .collect();
        let positions = j.order.as_ref().map(|order| {
            let mut m = HashMap::new();
            for (i, s) in order.iter().enumerate() {
                m.entry(id(s)).or_insert(i);
            }
            m
        });
        let mut app_groups = HashMap::new();
        for g in &j.app_groups {
            app_groups.entry(id(&g.id)).or_insert_with(|| g.members.iter().map(AppRef::from).collect());
        }
        let mut host_groups: HashMap<Id, Vec<ServerM>> = HashMap::new();
        for g in &j.host_groups {
            host_groups.entry(id(&g.id)).or_insert_with(|| g.matchers.iter().filter_map(ServerM::compile).collect());
        }
        let profile_blocklists: Option<HashSet<Id>> = profile.map(|p| p.enabled_blocklist_ids.iter().map(|s| id(s)).collect());
        let mut lists: Vec<&BlocklistJ> = j
            .blocklists
            .iter()
            .filter(|l| l.enabled && profile_blocklists.as_ref().map(|set| set.contains(&id(&l.id))).unwrap_or(true))
            .collect();
        if let Some(pos) = &positions {
            lists.sort_by_key(|l| pos.get(&id(&l.id)).copied().unwrap_or(usize::MAX));
        }
        let browsers_only = j.blocklists.iter().map(|l| (id(&l.id), l.browsers_only)).fold(HashMap::new(), |mut m, (k, v)| {
            m.entry(k).or_insert(v);
            m
        });
        let blocklist = BlocklistIndex::new(&lists);
        let all: Vec<Rule> = j.rules.iter().map(Rule::compile).collect::<Option<_>>()?;
        let cfg = Config {
            active_groups,
            app_groups,
            host_groups,
            profile_incoming_deny: profile.map(|p| p.incoming_deny),
            mode: Mode::parse(&j.mode),
            filter_enabled: j.filter_enabled,
            allow_incoming_local: j.allow_incoming_from_local_network,
            pause: j.pause.as_ref().map(|p| p.until),
            lockdown: j.lockdown,
            monitor_only: j.monitor_only,
            positions,
        };
        let mut e = Engine {
            cfg,
            rules: vec![],
            all,
            hosts: HashMap::new(),
            domains: HashMap::new(),
            ranges: vec![],
            applications: HashMap::new(),
            remainder: vec![],
            blocklist,
            browsers_only,
        };
        e.build_rule_index();
        Some(e)
    }

    fn build_rule_index(&mut self) {
        for (i, rule) in self.all.iter().enumerate() {
            if !(rule.enabled && self.cfg.active_groups.contains(&rule.group)) {
                continue;
            }
            let position = self.rules.len() as u32;
            self.rules.push(i);
            match &rule.server {
                ServerM::Host(h) => self.hosts.entry(normalize(h).into_owned()).or_default().push(position),
                ServerM::Domain(d) => self.domains.entry(normalize(d).into_owned()).or_default().push(position),
                ServerM::Cidr(c) => self.ranges.push((*c, position)),
                ServerM::Any | ServerM::Group(_) => match &rule.app {
                    AppM::App(r) => match (r.by_path, &r.bundle_id, &r.path) {
                        (false, Some(b), _) => self.applications.entry(format!("b:{b}")).or_default().push(position),
                        (true, _, Some(p)) => self.applications.entry(format!("p:{p}")).or_default().push(position),
                        _ => self.remainder.push(position),
                    },
                    _ => self.remainder.push(position),
                },
            }
        }
    }

    fn candidates(&self, c: &Ctx) -> Vec<u32> {
        let r = c.r;
        let mut positions: Vec<u32> = self.remainder.clone();
        if let Some(host) = &r.host {
            let name = normalize(host);
            if let Some(v) = self.hosts.get(&*name) {
                positions.extend_from_slice(v);
            }
            let mut rest: &str = &name;
            loop {
                if let Some(v) = self.domains.get(rest) {
                    positions.extend_from_slice(v);
                }
                match rest.find('.') {
                    Some(i) => rest = &rest[i + 1..],
                    None => break,
                }
            }
        }
        if !self.ranges.is_empty() {
            if let Some(ip) = &c.ip {
                for (range, position) in &self.ranges {
                    if range.contains(ip) {
                        positions.push(*position);
                    }
                }
            }
        }
        if !self.applications.is_empty() {
            let mut keys: Vec<String> = Vec::with_capacity(4);
            for id in [&r.bundle_id, &r.helper_bundle_id, &r.container_bundle_id].into_iter().flatten() {
                let key = format!("b:{id}");
                if !keys.contains(&key) {
                    keys.push(key);
                }
            }
            keys.push(format!("p:{}", r.path));
            for key in &keys {
                if let Some(v) = self.applications.get(key) {
                    positions.extend_from_slice(v);
                }
            }
        }
        positions.sort_unstable();
        positions
    }

    fn server_matches(&self, server: &ServerM, c: &Ctx) -> bool {
        match server {
            ServerM::Any => true,
            ServerM::Host(h) => c.r.host.as_deref().map(|r| *normalize(h) == *r).unwrap_or(false),
            ServerM::Domain(d) => c.r.host.as_deref().map(|r| domain_matches(r, d)).unwrap_or(false),
            ServerM::Cidr(range) => c.ip.as_ref().map(|ip| range.contains(ip)).unwrap_or(false),
            ServerM::Group(g) => self.cfg.host_groups.get(g).map(|m| m.iter().any(|s| self.server_matches(s, c))).unwrap_or(false),
        }
    }

    fn geo_matches(&self, geo: &GeoM, c: &Ctx) -> bool {
        match geo {
            GeoM::Any => true,
            GeoM::Countries(list) | GeoM::Except(list) => {
                if list.is_empty() || c.r.ip_text.is_none() {
                    return false;
                }
                let Some(code) = c.r.country.as_ref().map(|s| s.to_uppercase()) else { return false };
                let contains = list.iter().any(|x| x.to_uppercase() == code);
                if matches!(geo, GeoM::Countries(_)) { contains } else { !contains }
            }
        }
    }

    fn matches(&self, rule: &Rule, c: &Ctx) -> bool {
        let r = c.r;
        let covers = |a: &AppRef| a.matches(r) || (rule.action != Action::Allow && a.contains_tool_in(r));
        match &rule.app {
            AppM::Any => {}
            AppM::App(a) => {
                if !covers(a) {
                    return false;
                }
            }
            AppM::Group(g) => match self.cfg.app_groups.get(g) {
                Some(members) if members.iter().any(covers) => {}
                _ => return false,
            },
            AppM::AppleServices => {
                if !is_apple_service(r) {
                    return false;
                }
            }
        }
        if !self.server_matches(&rule.server, c) || !self.geo_matches(&rule.geo, c) {
            return false;
        }
        let transport = match rule.transport {
            Transport::Any => true,
            Transport::Tcp => r.wire_transport() == "tcp",
            Transport::Udp => r.wire_transport() == "udp",
            Transport::Icmp => r.wire_transport() == "icmp",
        };
        let direction = match rule.direction {
            Direction::Both => true,
            Direction::Incoming => r.incoming,
            Direction::Outgoing => !r.incoming,
        };
        let interface = match &rule.interface {
            InterfaceM::Any => true,
            InterfaceM::Kind(k) => r.interface_kind == *k,
            InterfaceM::Named(n) => r.interface_name == *n,
        };
        rule.port.matches(r.service_port()) && transport && direction && interface
    }

    /// A rule for a host group ranks as the same rule written for the narrowest entry that matched.
    fn specificity(&self, rule: &Rule, c: &Ctx) -> Spec {
        let ServerM::Group(g) = &rule.server else { return rule.spec };
        let best = self
            .cfg
            .host_groups
            .get(g)
            .into_iter()
            .flatten()
            .filter(|s| self.server_matches(s, c))
            .map(|s| spec_with(server_spec(s), rule))
            .max();
        best.unwrap_or(rule.spec)
    }

    /// Indices into `all` of the rules that apply, in the configuration's order.
    fn applicable<'a>(&'a self, c: &'a Ctx, now: f64) -> impl Iterator<Item = usize> + 'a {
        self.candidates(c).into_iter().filter_map(move |p| {
            let index = self.rules[p as usize];
            let rule = &self.all[index];
            (rule.until.map(|u| u > now).unwrap_or(true) && self.matches(rule, c)).then_some(index)
        })
    }

    fn rule_of(&self, k: Kind) -> Option<&Rule> {
        match k {
            Kind::Rule(i) => Some(&self.all[i]),
            Kind::Blocklist(_) => None,
        }
    }

    fn beats(&self, a: &Candidate, b: &Candidate) -> bool {
        let (ra, rb) = (self.rule_of(a.kind), self.rule_of(b.kind));
        let priority = |r: Option<&Rule>| r.map(|r| r.priority).unwrap_or(false);
        if priority(ra) != priority(rb) {
            return priority(ra);
        }
        if a.spec != b.spec {
            return a.spec > b.spec;
        }
        if ra.is_some() != rb.is_some() {
            return ra.is_some();
        }
        let rank = |r: Option<&Rule>| r.map(|r| r.action.rank()).unwrap_or(2);
        if rank(ra) != rank(rb) {
            return rank(ra) > rank(rb);
        }
        let created = |r: Option<&Rule>| r.map(|r| r.created).unwrap_or(f64::MIN);
        if created(ra) != created(rb) {
            return created(ra) > created(rb);
        }
        ra.map(|r| r.id).unwrap_or(0) > rb.map(|r| r.id).unwrap_or(0)
    }

    /// With `rank`, the highest list among those that apply. Without, the narrowest entry whatever its list, and only
    /// then is its list's scope looked at, as `RuleEngine.strongest` does.
    fn blocklist_hit(&self, c: &Ctx, rank: Option<&HashMap<Id, usize>>) -> Option<Hit> {
        let r = c.r;
        let host = if r.incoming { None } else { r.host.as_deref() };
        let mut best: Option<Hit> = None;
        let mut browser: Option<bool> = None;
        self.blocklist.visit(host, c.ip, |hit| {
            if rank.is_some() && self.browsers_only.get(&hit.source.list).copied().unwrap_or(false) && !*browser.get_or_insert_with(|| is_browser(r)) {
                return;
            }
            if let Some(current) = best {
                match rank {
                    Some(pos) => {
                        let of = |h: &Hit| pos.get(&h.source.list).copied().unwrap_or(usize::MAX);
                        if of(&hit) >= of(&current) {
                            return;
                        }
                    }
                    None => {
                        let spec = |h: &Hit| (h.rank, h.detail);
                        if spec(&hit) <= spec(&current) {
                            return;
                        }
                    }
                }
            }
            best = Some(hit);
        });
        best
    }

    fn blocklist_candidate(hit: Hit) -> Candidate {
        Candidate { kind: Kind::Blocklist(hit), spec: Spec { server_rank: hit.rank, server_detail: hit.detail, port_rank: 0, app_rank: 0, extras: 0 } }
    }

    fn strongest(&self, c: &Ctx, now: f64) -> Option<Candidate> {
        let mut best: Option<Candidate> = None;
        for index in self.applicable(c, now).filter(|&i| self.all[i].action != Action::Pass) {
            let cand = Candidate { kind: Kind::Rule(index), spec: self.specificity(&self.all[index], c) };
            if best.as_ref().map(|b| self.beats(&cand, b)).unwrap_or(true) {
                best = Some(cand);
            }
        }
        if let Some(hit) = self.blocklist_hit(c, None).filter(|h| !self.browsers_only.get(&h.source.list).copied().unwrap_or(false) || is_browser(c.r)) {
            let cand = Self::blocklist_candidate(hit);
            if best.as_ref().map(|b| self.beats(&cand, b)).unwrap_or(true) {
                best = Some(cand);
            }
        }
        best
    }

    fn first(&self, c: &Ctx, now: f64, positions: &HashMap<Id, usize>) -> Option<Candidate> {
        let mut best: Option<(usize, Candidate)> = None;
        let mut consider = |cand: Candidate, position: usize, this: &Engine| {
            if let Some((p, current)) = &best {
                if position > *p || (position == *p && !this.beats(&cand, current)) {
                    return;
                }
            }
            best = Some((position, cand));
        };
        for index in self.applicable(c, now).filter(|&i| self.all[i].action != Action::Pass) {
            let rule = &self.all[index];
            let cand = Candidate { kind: Kind::Rule(index), spec: self.specificity(rule, c) };
            consider(cand, positions.get(&rule.id).copied().unwrap_or(usize::MAX), self);
        }
        if let Some(hit) = self.blocklist_hit(c, Some(positions)) {
            consider(Self::blocklist_candidate(hit), positions.get(&hit.source.list).copied().unwrap_or(usize::MAX), self);
        }
        best.map(|(_, c)| c)
    }

    fn is_system_dhcp(r: &Request) -> bool {
        r.path == "/usr/libexec/configd" && r.signing == Signing::AppleSystem && r.transport == "udp" && (r.port == 67 || r.port == 547)
    }

    pub fn evaluate(&self, r: &Request, now: f64) -> Verdict {
        let verdict = self.decide(r, now);
        if self.cfg.monitor_only && !self.cfg.lockdown && verdict.action != Action::Allow {
            return Verdict { action: Action::Allow, source: verdict.source };
        }
        verdict
    }

    pub fn entry(&self, index: u32) -> &std::ffi::CStr {
        &self.blocklist.entries[index as usize]
    }

    fn decide(&self, r: &Request, now: f64) -> Verdict {
        let cfg = &self.cfg;
        let v = |action, source| Verdict { action, source };
        if !cfg.filter_enabled {
            return v(Action::Allow, Source::FilterDisabled);
        }
        if Self::is_system_dhcp(r) {
            return v(Action::Allow, Source::SystemEssential);
        }
        if let Some(until) = cfg.pause {
            if !cfg.lockdown && until.map(|u| now < u).unwrap_or(true) {
                return v(Action::Allow, Source::Paused);
            }
        }
        let c = Ctx { r, ip: r.ip_text.as_deref().and_then(Ip::parse) };
        let best = match &cfg.positions {
            Some(p) => self.first(&c, now, p),
            None => self.strongest(&c, now),
        };
        if let Some(best) = best {
            return match best.kind {
                Kind::Rule(i) => {
                    let rule = &self.all[i];
                    if cfg.lockdown && rule.action != Action::Allow {
                        v(Action::Deny, Source::Lockdown)
                    } else {
                        v(rule.action, Source::Rule(rule.id))
                    }
                }
                Kind::Blocklist(hit) => v(Action::Deny, Source::Blocklist { list: hit.source.list, entry: hit.source.entry }),
            };
        }
        if r.incoming {
            if cfg.allow_incoming_local && r.is_from_local_network(c.ip) {
                return v(Action::Allow, Source::LocalNetworkIncoming);
            }
            if cfg.lockdown {
                return v(Action::Deny, Source::Lockdown);
            }
            let deny = cfg.profile_incoming_deny.unwrap_or(false);
            return v(if deny { Action::Deny } else { Action::Allow }, Source::IncomingDefault);
        }
        if cfg.lockdown {
            return if r.is_from_local_network(c.ip) { v(Action::Allow, Source::Lockdown) } else { v(Action::Deny, Source::Lockdown) };
        }
        v(cfg.mode.default_action(), Source::ModeDefault(cfg.mode))
    }
}
