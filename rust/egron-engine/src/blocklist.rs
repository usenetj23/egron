//! The same lookups as `BlocklistIndex`: exact hosts, domains with their subdomains, addresses and ranges.
//!
//! A list of hundreds of thousands of names is the biggest thing the engine holds, so it is kept compact: every name
//! lives once in one text buffer, and the tables hold offsets into it, not strings of their own.

use crate::model::{id, Id};
use crate::net::{normalize, Cidr, Ip};
use std::collections::HashMap;

/// Which list holds an entry, and which entry it is.
#[derive(Clone, Copy)]
pub struct Source {
    pub list: u32,
    pub entry: u32,
}

#[derive(Clone, Copy)]
pub struct Hit {
    pub source: Source,
    pub rank: i32,
    pub detail: i32,
}

#[derive(Clone, Copy)]
struct Item {
    start: u32,
    len: u32,
    source: Source,
}

/// Names to the first source that holds them: open addressing over offsets into the text buffer.
#[derive(Default)]
struct Table {
    slots: Vec<u32>,
    items: Vec<Item>,
}

fn hash(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for chunk in bytes.chunks(8) {
        let mut word = [0u8; 8];
        word[..chunk.len()].copy_from_slice(chunk);
        h = (h ^ u64::from_le_bytes(word)).wrapping_mul(0x100000001b3).rotate_left(29);
    }
    (h ^ (h >> 32)).wrapping_mul(0x9e3779b97f4a7c15) ^ bytes.len() as u64
}

impl Table {
    fn find(&self, text: &str, key: &str) -> Option<usize> {
        if self.slots.is_empty() {
            return None;
        }
        let mask = self.slots.len() - 1;
        let mut at = hash(key.as_bytes()) as usize & mask;
        loop {
            match self.slots[at] {
                0 => return None,
                n => {
                    let item = &self.items[n as usize - 1];
                    if &text[item.start as usize..(item.start + item.len) as usize] == key {
                        return Some(n as usize - 1);
                    }
                }
            }
            at = (at + 1) & mask;
        }
    }

    fn get(&self, text: &str, key: &str) -> Option<Source> {
        self.find(text, key).map(|i| self.items[i].source)
    }

    /// Keeps the first source that names `key`; `start`/`len` say where the key sits in `text`.
    fn insert(&mut self, text: &str, start: u32, len: u32, source: Source) {
        let key = &text[start as usize..(start + len) as usize];
        if self.find(text, key).is_some() {
            return;
        }
        if (self.items.len() + 1) * 2 > self.slots.len() {
            self.grow(text);
        }
        self.items.push(Item { start, len, source });
        self.place(text, self.items.len() - 1);
    }

    fn place(&mut self, text: &str, index: usize) {
        let item = self.items[index];
        let mask = self.slots.len() - 1;
        let mut at = hash(text[item.start as usize..(item.start + item.len) as usize].as_bytes()) as usize & mask;
        while self.slots[at] != 0 {
            at = (at + 1) & mask;
        }
        self.slots[at] = index as u32 + 1;
    }

    fn grow(&mut self, text: &str) {
        let size = (self.slots.len() * 2).max(16);
        self.slots = vec![0; size];
        for i in 0..self.items.len() {
            self.place(text, i);
        }
    }
}

pub struct Index {
    /// Every entry as published, one after the other (and the odd host a URL names that is not written that way).
    text: String,
    spans: Vec<(u32, u32)>,
    lists: Vec<Id>,
    hosts: Table,
    domains: Table,
    addresses: HashMap<Ip, Source>,
    ranges: Vec<(Cidr, Source)>,
}

/// The host of a URL, the way `URL.host` gives it (no port, user or brackets).
fn url_host(url: &str) -> Option<&str> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?;
    let host = if let Some(inner) = host.strip_prefix('[') { inner.split(']').next()? } else { host.split(':').next()? };
    (!host.is_empty()).then_some(host)
}

impl Index {
    pub fn new() -> Index {
        Index { text: String::new(), spans: vec![], lists: vec![], hosts: Table::default(), domains: Table::default(), addresses: HashMap::new(), ranges: vec![] }
    }

    /// Makes room for this many entries of this many bytes together, so nothing grows by doubling.
    pub fn reserve(&mut self, bytes: usize, entries: usize) {
        self.text.reserve_exact(bytes);
        self.spans.reserve_exact(entries);
    }

    /// Reads blocklist text, in the order that decides which list an entry is credited to. One line each: `L<uuid>`
    /// starts a list, then `h<host>`, `d<*.domain>`, `i<address>`, `c<range>` or `u<url>` for its entries. A call
    /// carries whole lines, so a long list can arrive in pieces.
    pub fn add(&mut self, input: &str) {
        let index = self;
        for line in input.split('\n') {
            let Some(kind) = line.chars().next() else { continue };
            let value = &line[1..];
            if kind == 'L' {
                index.lists.push(id(value));
                continue;
            }
            let list = index.lists.len().saturating_sub(1) as u32;
            let entry = index.spans.len() as u32;
            let start = index.text.len() as u32;
            index.text.push_str(value);
            index.spans.push((start, value.len() as u32));
            let source = Source { list, entry };
            match kind {
                'h' => index.hosts.insert(&index.text, start, value.len() as u32, source),
                'd' => {
                    let skip = value.len().min(2) as u32;
                    index.domains.insert(&index.text, start + skip, value.len() as u32 - skip, source)
                }
                'i' => {
                    if let Some(ip) = Ip::parse(value) {
                        index.addresses.entry(ip).or_insert(source);
                    }
                }
                'c' => {
                    if let Some(c) = Cidr::parse(value) {
                        index.ranges.push((c, source));
                    }
                }
                'u' => {
                    if let Some(host) = url_host(value) {
                        match Ip::parse(host) {
                            Some(ip) => {
                                index.addresses.entry(ip).or_insert(source);
                            }
                            None => {
                                let name = normalize(host);
                                if name == host {
                                    // The host sits inside the URL as written.
                                    let offset = host.as_ptr() as usize - value.as_ptr() as usize;
                                    index.hosts.insert(&index.text, start + offset as u32, host.len() as u32, source);
                                } else {
                                    let at = index.text.len() as u32;
                                    index.text.push_str(&name);
                                    index.hosts.insert(&index.text, at, name.len() as u32, source);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    pub fn finish(&mut self) {
        self.text.shrink_to_fit();
        self.spans.shrink_to_fit();
        self.hosts.items.shrink_to_fit();
        self.domains.items.shrink_to_fit();
    }

    pub fn parse(input: &str) -> Index {
        let mut index = Index::new();
        index.add(input);
        index.finish();
        index
    }

    pub fn entry(&self, index: u32) -> &str {
        let (start, len) = self.spans[index as usize];
        &self.text[start as usize..(start + len) as usize]
    }

    pub fn list_id(&self, list: u32) -> Id {
        self.lists[list as usize]
    }

    /// Every entry that matches, in the order the Swift index visits them; `consider` picks among them.
    pub fn visit(&self, host: Option<&str>, ip: Option<Ip>, mut consider: impl FnMut(Hit)) {
        if let Some(host) = host {
            let h = normalize(host);
            if let Some(s) = self.hosts.get(&self.text, &h) {
                consider(Hit { source: s, rank: 4, detail: 0 });
            }
            let labels: Vec<&str> = h.split('.').filter(|l| !l.is_empty()).collect();
            if labels.len() == h.split('.').count() {
                // No empty label: every suffix is a slice of the name.
                let mut rest: &str = &h;
                let mut count = labels.len();
                while count >= 2 {
                    if let Some(s) = self.domains.get(&self.text, rest) {
                        consider(Hit { source: s, rank: 3, detail: count as i32 });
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
                    if let Some(s) = self.domains.get(&self.text, &candidate) {
                        consider(Hit { source: s, rank: 3, detail: (labels.len() - start) as i32 });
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
