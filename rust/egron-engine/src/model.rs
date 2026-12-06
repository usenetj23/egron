//! The configuration and the request as the Swift side hands them over (JSON), and what the engine compiles them to.

use crate::net::{label_count, Cidr, Ip};
use serde::Deserialize;
use std::collections::HashMap;

pub type Id = u128;

pub fn id(text: &str) -> Id {
    let hex: String = text.chars().filter(|c| *c != '-').collect();
    u128::from_str_radix(&hex, 16).unwrap_or(0)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    Allow = 0,
    Deny = 1,
    Ask = 2,
    Pass = 3,
}

impl Action {
    fn parse(s: &str) -> Action {
        match s {
            "deny" => Action::Deny,
            "ask" => Action::Ask,
            "pass" => Action::Pass,
            _ => Action::Allow,
        }
    }
    /// Deny 2, ask 1, allow 0.
    pub fn rank(self) -> i32 {
        match self {
            Action::Deny => 2,
            Action::Ask => 1,
            _ => 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Alert = 0,
    SilentAllow = 1,
    SilentDeny = 2,
}

impl Mode {
    pub fn parse(s: &str) -> Mode {
        match s {
            "silentAllow" => Mode::SilentAllow,
            "silentDeny" => Mode::SilentDeny,
            _ => Mode::Alert,
        }
    }
    pub fn default_action(self) -> Action {
        match self {
            Mode::Alert => Action::Ask,
            Mode::SilentAllow => Action::Allow,
            Mode::SilentDeny => Action::Deny,
        }
    }
}

// MARK: JSON

#[derive(Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct AppRefJ {
    pub bundle_id: Option<String>,
    pub team_id: Option<String>,
    pub path: Option<String>,
    pub by_path: bool,
    pub pinned_hash: Option<String>,
}

#[derive(Deserialize, Clone)]
pub struct MatcherJ {
    pub kind: String,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub a: u16,
    #[serde(default)]
    pub b: u16,
    #[serde(default)]
    pub app: Option<AppRefJ>,
    #[serde(default)]
    pub codes: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleJ {
    pub id: String,
    pub action: String,
    pub app: MatcherJ,
    pub server: MatcherJ,
    pub port: MatcherJ,
    pub transport: String,
    pub direction: String,
    pub interface: MatcherJ,
    pub geo: MatcherJ,
    pub enabled: bool,
    pub created_at: f64,
    pub until: Option<f64>,
    pub group_id: String,
    pub priority: bool,
}

#[derive(Deserialize)]
pub struct GroupJ {
    pub id: String,
    pub enabled: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlocklistJ {
    pub id: String,
    pub browsers_only: bool,
}

#[derive(Deserialize)]
pub struct AppGroupJ {
    pub id: String,
    pub members: Vec<AppRefJ>,
}

#[derive(Deserialize)]
pub struct HostGroupJ {
    pub id: String,
    pub matchers: Vec<MatcherJ>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileJ {
    pub enabled_group_ids: Vec<String>,
    pub incoming_deny: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigJ {
    pub rules: Vec<RuleJ>,
    pub groups: Vec<GroupJ>,
    pub blocklists: Vec<BlocklistJ>,
    pub app_groups: Vec<AppGroupJ>,
    pub profile: Option<ProfileJ>,
    pub mode: String,
    pub filter_enabled: bool,
    pub allow_incoming_from_local_network: bool,
    /// `Some(None)` pauses until restart.
    pub pause: Option<PauseJ>,
    pub lockdown: bool,
    pub monitor_only: bool,
    pub order: Option<Vec<String>>,
    pub host_groups: Vec<HostGroupJ>,
}

#[derive(Deserialize)]
pub struct PauseJ {
    pub until: Option<f64>,
}

// MARK: Compiled

#[derive(Clone)]
pub struct AppRef {
    pub bundle_id: Option<String>,
    pub team_id: Option<String>,
    pub path: Option<String>,
    pub by_path: bool,
    pub pinned_hash: Option<String>,
}

impl From<&AppRefJ> for AppRef {
    fn from(j: &AppRefJ) -> AppRef {
        AppRef { bundle_id: j.bundle_id.clone(), team_id: j.team_id.clone(), path: j.path.clone(), by_path: j.by_path, pinned_hash: j.pinned_hash.clone() }
    }
}

#[derive(Clone)]
pub enum AppM {
    Any,
    App(AppRef),
    Group(Id),
    AppleServices,
}

#[derive(Clone)]
pub enum ServerM {
    Any,
    Host(String),
    Domain(String),
    Cidr(Cidr),
    Group(Id),
}

impl ServerM {
    pub fn compile(j: &MatcherJ) -> Option<ServerM> {
        let v = j.value.as_deref().unwrap_or("");
        Some(match j.kind.as_str() {
            "any" => ServerM::Any,
            "host" => ServerM::Host(v.to_string()),
            "domain" => ServerM::Domain(v.to_string()),
            "cidr" => ServerM::Cidr(Cidr::parse(v)?),
            "group" => ServerM::Group(id(v)),
            _ => return None,
        })
    }
}

#[derive(Clone, Copy)]
pub enum PortM {
    Any,
    Single(u16),
    Range(u16, u16),
}

impl PortM {
    pub fn matches(self, port: u16) -> bool {
        match self {
            PortM::Any => true,
            PortM::Single(p) => p == port,
            PortM::Range(a, b) => (a.min(b)..=a.max(b)).contains(&port),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Any,
    Tcp,
    Udp,
    Icmp,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Outgoing,
    Incoming,
    Both,
}

#[derive(Clone)]
pub enum InterfaceM {
    Any,
    Kind(IfaceKind),
    Named(String),
}

#[derive(Clone)]
pub enum GeoM {
    Any,
    Countries(Vec<String>),
    Except(Vec<String>),
}

/// How narrowly a condition targets a connection; compared field by field, in this order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Spec {
    pub server_rank: i32,
    pub server_detail: i32,
    pub port_rank: i32,
    pub app_rank: i32,
    pub extras: i32,
}

pub struct Rule {
    pub id: Id,
    pub action: Action,
    pub app: AppM,
    pub server: ServerM,
    pub port: PortM,
    pub transport: Transport,
    pub direction: Direction,
    pub interface: InterfaceM,
    pub geo: GeoM,
    pub enabled: bool,
    pub created: f64,
    pub until: Option<f64>,
    pub group: Id,
    pub priority: bool,
    pub spec: Spec,
}

pub fn server_spec(server: &ServerM) -> (i32, i32) {
    match server {
        ServerM::Any => (0, 0),
        ServerM::Host(_) => (4, 0),
        ServerM::Cidr(c) => if c.is_single_address() { (4, 0) } else { (2, c.prefix as i32) },
        ServerM::Domain(d) => (3, label_count(d)),
        ServerM::Group(_) => (3, 0),
    }
}

/// Everything but the server part of the specificity, which the engine may take from a host group's entry.
pub fn spec_with(server: (i32, i32), rule: &Rule) -> Spec {
    let port_rank = match rule.port {
        PortM::Any => 0,
        PortM::Range(..) => 1,
        PortM::Single(_) => 2,
    };
    let app_rank = match rule.app {
        AppM::Any => 0,
        AppM::Group(_) | AppM::AppleServices => 1,
        AppM::App(_) => 2,
    };
    let extras = (rule.transport != Transport::Any) as i32
        + (rule.direction != Direction::Both) as i32
        + !matches!(rule.interface, InterfaceM::Any) as i32
        + !matches!(rule.geo, GeoM::Any) as i32;
    Spec { server_rank: server.0, server_detail: server.1, port_rank, app_rank, extras }
}

impl Rule {
    pub fn compile(j: &RuleJ) -> Option<Rule> {
        let app = match j.app.kind.as_str() {
            "any" => AppM::Any,
            "app" => AppM::App(AppRef::from(j.app.app.as_ref()?)),
            "group" => AppM::Group(id(j.app.value.as_deref()?)),
            "appleServices" => AppM::AppleServices,
            _ => return None,
        };
        let port = match j.port.kind.as_str() {
            "any" => PortM::Any,
            "single" => PortM::Single(j.port.a),
            "range" => PortM::Range(j.port.a, j.port.b),
            // Groups are read as one rule per entry before they get here.
            _ => return None,
        };
        let interface = match j.interface.kind.as_str() {
            "kind" => InterfaceM::Kind(IfaceKind::parse(j.interface.value.as_deref()?)?),
            "named" => InterfaceM::Named(j.interface.value.clone()?),
            _ => InterfaceM::Any,
        };
        let geo = match j.geo.kind.as_str() {
            "countries" => GeoM::Countries(j.geo.codes.clone()),
            "except" => GeoM::Except(j.geo.codes.clone()),
            _ => GeoM::Any,
        };
        let mut rule = Rule {
            id: id(&j.id),
            action: Action::parse(&j.action),
            app,
            server: ServerM::compile(&j.server)?,
            port,
            transport: match j.transport.as_str() {
                "tcp" => Transport::Tcp,
                "udp" => Transport::Udp,
                "icmp" => Transport::Icmp,
                _ => Transport::Any,
            },
            direction: match j.direction.as_str() {
                "incoming" => Direction::Incoming,
                "both" => Direction::Both,
                _ => Direction::Outgoing,
            },
            interface,
            geo,
            enabled: j.enabled,
            created: j.created_at,
            until: j.until,
            group: id(&j.group_id),
            priority: j.priority,
            spec: Spec { server_rank: 0, server_detail: 0, port_rank: 0, app_rank: 0, extras: 0 },
        };
        rule.spec = spec_with(server_spec(&rule.server), &rule);
        Some(rule)
    }
}

pub struct Config {
    pub active_groups: std::collections::HashSet<Id>,
    pub app_groups: HashMap<Id, Vec<AppRef>>,
    pub host_groups: HashMap<Id, Vec<ServerM>>,
    pub profile_incoming_deny: Option<bool>,
    pub mode: Mode,
    pub filter_enabled: bool,
    pub allow_incoming_local: bool,
    pub pause: Option<Option<f64>>,
    pub lockdown: bool,
    pub monitor_only: bool,
    pub positions: Option<HashMap<Id, usize>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Signing {
    DeveloperId,
    AppleSystem,
    AdHoc,
    Unsigned,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Wire {
    Tcp,
    Udp,
    Quic,
    Icmp,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum IfaceKind {
    Wifi,
    Ethernet,
    Vpn,
    Loopback,
    Other,
}

impl IfaceKind {
    pub fn parse(s: &str) -> Option<IfaceKind> {
        Some(match s {
            "wifi" => IfaceKind::Wifi,
            "ethernet" => IfaceKind::Ethernet,
            "vpn" => IfaceKind::Vpn,
            "loopback" => IfaceKind::Loopback,
            "other" => IfaceKind::Other,
            _ => return None,
        })
    }
}

/// A connection attempt, borrowing its text from the caller's buffer.
pub struct Request<'a> {
    pub name: &'a str,
    pub bundle_id: Option<&'a str>,
    pub helper_bundle_id: Option<&'a str>,
    pub container_bundle_id: Option<&'a str>,
    pub path: &'a str,
    pub signing: Signing,
    pub team_id: Option<&'a str>,
    pub cdhash: Option<&'a str>,
    pub host: Option<&'a str>,
    pub ip_text: Option<&'a str>,
    pub port: u16,
    pub transport: Wire,
    pub incoming: bool,
    pub interface_kind: IfaceKind,
    pub interface_name: &'a str,
    pub on_local_subnet: bool,
    pub local_port: Option<u16>,
    pub country: Option<&'a str>,
}

impl<'a> Request<'a> {
    /// The flat layout the Swift side writes: six flag bytes, two ports, then eleven length-prefixed strings
    /// (a length of 0xFFFF is "none").
    pub fn from_bytes(b: &'a [u8]) -> Option<Request<'a>> {
        if b.len() < 10 {
            return None;
        }
        let signing = match b[0] {
            0 => Signing::DeveloperId,
            1 => Signing::AppleSystem,
            2 => Signing::AdHoc,
            _ => Signing::Unsigned,
        };
        let transport = match b[1] {
            0 => Wire::Tcp,
            1 => Wire::Udp,
            2 => Wire::Quic,
            _ => Wire::Icmp,
        };
        let interface_kind = match b[3] {
            0 => IfaceKind::Wifi,
            1 => IfaceKind::Ethernet,
            2 => IfaceKind::Vpn,
            3 => IfaceKind::Loopback,
            _ => IfaceKind::Other,
        };
        let port = u16::from_le_bytes([b[6], b[7]]);
        let local = u16::from_le_bytes([b[8], b[9]]);
        let mut at = 10;
        let mut next = || -> Option<Option<&'a str>> {
            let len = u16::from_le_bytes([*b.get(at)?, *b.get(at + 1)?]);
            at += 2;
            if len == 0xFFFF {
                return Some(None);
            }
            let end = at + len as usize;
            let text = std::str::from_utf8(b.get(at..end)?).ok()?;
            at = end;
            Some(Some(text))
        };
        Some(Request {
            name: next()??,
            bundle_id: next()?,
            helper_bundle_id: next()?,
            container_bundle_id: next()?,
            path: next()??,
            team_id: next()?,
            cdhash: next()?,
            host: next()?,
            ip_text: next()?,
            interface_name: next()??,
            country: next()?,
            signing,
            transport,
            incoming: b[2] != 0,
            interface_kind,
            on_local_subnet: b[4] != 0,
            local_port: (b[5] != 0).then_some(local),
            port,
        })
    }

    pub fn service_port(&self) -> u16 {
        if self.incoming { self.local_port.unwrap_or(0) } else { self.port }
    }

    pub fn is_from_local_network(&self, ip: Option<Ip>) -> bool {
        self.on_local_subnet || ip.map(|ip| ip.is_local_network()).unwrap_or(false)
    }

    /// quic travels as udp.
    pub fn wire_is(&self, t: Transport) -> bool {
        match t {
            Transport::Any => true,
            Transport::Tcp => self.transport == Wire::Tcp,
            Transport::Udp => matches!(self.transport, Wire::Udp | Wire::Quic),
            Transport::Icmp => self.transport == Wire::Icmp,
        }
    }
}
