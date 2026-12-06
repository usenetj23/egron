//! Addresses, ranges and names, with the same answers as `IPAddress`, `CIDR` and `DomainName` in EgronCore.

use std::borrow::Cow;
use std::net::IpAddr;

/// An address in network byte order. An IPv4-mapped IPv6 address is the IPv4 address.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Ip {
    bytes: [u8; 16],
    len: u8,
}

impl Ip {
    pub fn parse(text: &str) -> Option<Ip> {
        let trimmed = text.trim_matches(|c| c == ' ' || c == '\t');
        match trimmed.parse::<IpAddr>().ok()? {
            IpAddr::V4(a) => Some(Ip::v4(a.octets())),
            IpAddr::V6(a) => match a.to_ipv4_mapped() {
                Some(v4) => Some(Ip::v4(v4.octets())),
                None => Some(Ip { bytes: a.octets(), len: 16 }),
            },
        }
    }

    fn v4(o: [u8; 4]) -> Ip {
        let mut bytes = [0; 16];
        bytes[..4].copy_from_slice(&o);
        Ip { bytes, len: 4 }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    fn is_v4(&self) -> bool {
        self.len == 4
    }

    pub fn is_local_network(&self) -> bool {
        let b = self.bytes();
        let local = if self.is_v4() {
            b[0] == 10 || b[0] == 127 || (b[0] == 172 && (16..=31).contains(&b[1])) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254)
        } else {
            b[..15].iter().all(|&x| x == 0) && b[15] == 1 || (b[0] & 0xfe) == 0xfc || (b[0] == 0xfe && (b[1] & 0xc0) == 0x80)
        };
        let multicast = if self.is_v4() { (b[0] & 0xf0) == 0xe0 } else { b[0] == 0xff };
        local || multicast || b == [255, 255, 255, 255]
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Cidr {
    network: Ip,
    pub prefix: u32,
}

impl Cidr {
    pub fn parse(text: &str) -> Option<Cidr> {
        let mut parts = text.split('/');
        let address = Ip::parse(parts.next()?)?;
        let width = address.len as u32 * 8;
        let prefix = match parts.next() {
            None => width,
            Some(p) => {
                let p: u32 = p.parse().ok()?;
                if p > width {
                    return None;
                }
                p
            }
        };
        if parts.next().is_some() {
            return None;
        }
        let mut network = address;
        for (i, byte) in network.bytes[..address.len as usize].iter_mut().enumerate() {
            let bits = (prefix as i32 - i as i32 * 8).clamp(0, 8) as u32;
            *byte &= (0xffu32 << (8 - bits)) as u8;
        }
        Some(Cidr { network, prefix })
    }

    pub fn is_single_address(&self) -> bool {
        self.prefix == self.network.len as u32 * 8
    }

    pub fn contains(&self, a: &Ip) -> bool {
        if a.len != self.network.len {
            return false;
        }
        let full = (self.prefix / 8) as usize;
        if a.bytes[..full] != self.network.bytes[..full] {
            return false;
        }
        let rest = self.prefix % 8;
        if rest > 0 {
            let mask = (0xffu32 << (8 - rest)) as u8;
            if a.bytes[full] & mask != self.network.bytes[full] & mask {
                return false;
            }
        }
        true
    }
}

/// Lowercases, strips surrounding spaces and tabs and one trailing dot.
pub fn normalize(host: &str) -> Cow<'_, str> {
    let trimmed = host.trim_matches(|c| c == ' ' || c == '\t');
    let body = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if body.bytes().any(|b| b.is_ascii_uppercase()) || !body.is_ascii() {
        Cow::Owned(body.to_lowercase())
    } else {
        Cow::Borrowed(body)
    }
}

/// `slack.com` matches `slack.com` and `a.b.slack.com`, but not `notslack.com`.
pub fn domain_matches(host: &str, domain: &str) -> bool {
    let (h, d) = (normalize(host), normalize(domain));
    if d.is_empty() {
        return false;
    }
    h == d || (h.len() > d.len() && h.ends_with(&*d) && h.as_bytes()[h.len() - d.len() - 1] == b'.')
}

pub fn label_count(domain: &str) -> i32 {
    normalize(domain).split('.').filter(|l| !l.is_empty()).count() as i32
}
