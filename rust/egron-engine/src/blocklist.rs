//! The same lookups as `BlocklistIndex`: exact hosts, domains with their subdomains, addresses and ranges.

use crate::model::{id, BlocklistJ, Id};
use crate::net::{normalize, Cidr, Ip};
use std::collections::HashMap;

#[derive(Clone, Copy)]
pub struct Source {
    pub list: Id,
    /// Index into `Index::entries`.
    pub entry: u32,
}

#[derive(Clone, Copy)]
pub struct Hit {
    pub source: Source,
    pub rank: i32,
    pub detail: i32,
}

pub struct Index {
    pub entries: Vec<std::ffi::CString>,
    hosts: HashMap<String, Source>,
    domains: HashMap<String, Source>,
    addresses: HashMap<Ip, Source>,
    ranges: Vec<(Cidr, Source)>,
}

/// The host of a URL, the way `URL.host` gives it (no port, user or brackets).
fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?;
    let host = if let Some(inner) = host.strip_prefix('[') { inner.split(']').next()? } else { host.split(':').next()? };
    (!host.is_empty()).then(|| host.to_string())
}

impl Index {
    pub fn new(lists: &[&BlocklistJ]) -> Index {
        let mut index = Index { entries: vec![], hosts: HashMap::new(), domains: HashMap::new(), addresses: HashMap::new(), ranges: vec![] };
        for list in lists {
            let list_id = id(&list.id);
            for e in &list.entries {
                let src = Source { list: list_id, entry: index.entries.len() as u32 };
                let mut used = true;
                match e.kind.as_str() {
                    "host" => {
                        index.hosts.entry(e.value.clone()).or_insert(src);
                    }
                    "domain" => {
                        index.domains.entry(e.value.get(2..).unwrap_or("").to_string()).or_insert(src);
                    }
                    "ip" => {
                        if let Some(ip) = Ip::parse(&e.value) {
                            index.addresses.entry(ip).or_insert(src);
                        }
                    }
                    "cidr" => {
                        if let Some(c) = Cidr::parse(&e.value) {
                            index.ranges.push((c, src));
                        }
                    }
                    "url" => match url_host(&e.value) {
                        Some(host) => match Ip::parse(&host) {
                            Some(ip) => {
                                index.addresses.entry(ip).or_insert(src);
                            }
                            None => {
                                index.hosts.entry(normalize(&host).into_owned()).or_insert(src);
                            }
                        },
                        None => used = false,
                    },
                    _ => used = false,
                }
                if used {
                    index.entries.push(std::ffi::CString::new(e.value.as_str()).unwrap_or_default());
                } else {
                    index.entries.push(std::ffi::CString::default());
                }
            }
        }
        index
    }

    /// Every entry that matches, narrowest sources first as the Swift index visits them; `consider` picks among them.
    pub fn visit(&self, host: Option<&str>, ip: Option<Ip>, mut consider: impl FnMut(Hit)) {
        if let Some(host) = host {
            let h = normalize(host);
            if let Some(s) = self.hosts.get(&*h) {
                consider(Hit { source: *s, rank: 4, detail: 0 });
            }
            let labels: Vec<&str> = h.split('.').filter(|l| !l.is_empty()).collect();
            if labels.len() == h.split('.').count() {
                // No empty label: every suffix is a slice of the name.
                let mut rest: &str = &h;
                let mut count = labels.len();
                while count >= 2 {
                    if let Some(s) = self.domains.get(rest) {
                        consider(Hit { source: *s, rank: 3, detail: count as i32 });
                    }
                    match rest.find('.') {
                        Some(i) => rest = &rest[i + 1..],
                        None => break,
                    }
                    count -= 1;
                }
            } else {
                for start in 0..labels.len().saturating_sub(1) {
                    let candidate = labels[start..].join(".");
                    if let Some(s) = self.domains.get(&candidate) {
                        consider(Hit { source: *s, rank: 3, detail: (labels.len() - start) as i32 });
                    }
                }
            }
        }
        if let Some(ip) = ip {
            if let Some(s) = self.addresses.get(&ip) {
                consider(Hit { source: *s, rank: 4, detail: 0 });
            }
            for (cidr, s) in &self.ranges {
                if cidr.contains(&ip) {
                    consider(Hit { source: *s, rank: 2, detail: cidr.prefix as i32 });
                }
            }
        }
    }
}
