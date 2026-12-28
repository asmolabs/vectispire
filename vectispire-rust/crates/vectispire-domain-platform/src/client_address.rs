//! Whose address a request is counted and recorded under — Java's `TrustedProxies` and `AddressLiterals`.
//!
//! **`X-Forwarded-For` is worth what the peer that sent it is worth.** Anyone can write the header, so it
//! is read only from a peer the deployment declared a proxy of its own (`VECTISPIRE_TRUSTED_PROXIES`):
//! believed from anyone, it would let a client choose its throttle bucket and its audit address. Empty —
//! the shipped default — trusts nobody, and the peer is the client.
//!
//! **Behind a proxy, the client is the leftmost hop a trusted proxy wrote that is not itself trusted**:
//! the list is walked from the right, every line of the header in order (RFC 9110 §5.3 — a proxy may
//! append its hop as a line of its own, and the client's line then comes first). A hop that is no address
//! at all (`unknown`, an obfuscated identifier) identifies nobody, and the trusted proxy that wrote it
//! stands for it — one bucket for what it cannot name, rather than one per value a client invents.
//!
//! **The setting is read as Spring's `IpAddressMatcher` reads it**, and a value Java refuses at start is
//! refused here at start — the JVM's answers are in `tests/java_parity_client_address.rs`, the copied
//! matcher checked against the real Spring Security 7.1 jar (`parity/ClientAddress.java`). Two
//! departures, both stated in `ARCHITECTURE.md`: a range of one address family never trusts an address
//! of the other (Spring compares an IPv4 address's bytes with an IPv6 prefix's), and a prefix length is
//! read in ASCII digits only.

use crate::net::{parse_host_literal, parse_literal};
use std::net::IpAddr;
use vectispire_kernel::text::java_trim;

/// The literal a forwarded hop names — `AddressLiterals.of`: trimmed as `String.trim`, without brackets
/// or a port, otherwise as written (`2001:DB8::7` keeps its case: it is what the audit records) — or
/// `None` when the hop is no IP address literal (`unknown`, a host name, junk). A port is read only off a
/// bracketed literal or a value with exactly one colon, so a bare IPv6 address keeps its last group.
#[must_use]
pub fn address_literal(hop: &str) -> Option<String> {
    let value = java_trim(hop);
    if let Some(bracketed) = value.strip_prefix('[') {
        let close = bracketed.find(']')?;
        let rest = &bracketed[close + 1..];
        if !rest.is_empty() && !is_port(rest) {
            return None;
        }
        let inner = &bracketed[..close];
        // Brackets hold an IPv6 literal and nothing else (RFC 3986, RFC 7239).
        return (inner.contains(':') && parse_literal(inner).is_some()).then(|| inner.to_owned());
    }
    let mut colons = value.match_indices(':');
    if let (Some((colon, _)), None) = (colons.next(), colons.next()) {
        let host = &value[..colon];
        return (is_port(&value[colon..]) && matches!(parse_literal(host), Some(IpAddr::V4(_))))
            .then(|| host.to_owned());
    }
    parse_literal(value).is_some().then(|| value.to_owned())
}

/// `:` and one to five ASCII digits — `AddressLiterals.isPort`.
fn is_port(suffix: &str) -> bool {
    suffix.strip_prefix(':').is_some_and(|digits| {
        (1..=5).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
    })
}

/// `VECTISPIRE_TRUSTED_PROXIES`, read: the proxies whose `X-Forwarded-For` is believed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedProxies {
    ranges: Vec<ProxyRange>,
}

/// One entry: an address, and how many of its leading bits a peer must share — `None` for Spring's
/// negative prefix (`10.0.0.0/-1`, or no prefix at all), which asks for the address itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProxyRange {
    address: IpAddr,
    prefix: Option<u32>,
}

/// An entry of `VECTISPIRE_TRUSTED_PROXIES` Java refuses at start, in a sentence naming it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MalformedProxy {
    /// Spring's "doesn't look like an IP Address. Is it a host name?" and "Failed to parse address": a name
    /// is never resolved here, where Java would have asked DNS and failed or, worse, trusted what it said.
    #[error("{0:?} is not an IP address or a CIDR range (a host name is not accepted)")]
    NotAnAddress(String),
    #[error("{0:?}: the prefix length after '/' is not a whole number")]
    PrefixNotANumber(String),
    #[error("{entry:?}: a prefix of {bits} bits is longer than the address")]
    PrefixTooLong { entry: String, bits: i32 },
}

impl TrustedProxies {
    /// Comma-separated addresses and CIDR ranges, each trimmed as `String.trim`, empty entries skipped;
    /// blank trusts nobody. One malformed entry refuses the whole setting, as Java's start is refused.
    pub fn parse(configured: &str) -> Result<Self, MalformedProxy> {
        let ranges = configured
            .split(',')
            .map(java_trim)
            .filter(|entry| !entry.is_empty())
            .map(ProxyRange::parse)
            .collect::<Result<_, _>>()?;
        Ok(Self { ranges })
    }

    /// True when nothing is trusted — the shipped default.
    #[must_use]
    pub fn none(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Whether an address — a bare literal, or with the port a balancer appended — is a proxy of the
    /// deployment's. A value that is no address literal matches nothing.
    #[must_use]
    pub fn is_trusted(&self, address: &str) -> bool {
        address_literal(address).is_some_and(|literal| self.matches(&literal))
    }

    /// `TrustedProxies.matches`: the literal read as Spring reads a remote address — a text Spring would
    /// not take for an address (`4294967295`, `0001.2.3.4`) is no proxy, whatever the ranges.
    fn matches(&self, literal: &str) -> bool {
        if !looks_like_an_address(literal) {
            return false;
        }
        let Some(address) = parse_host_literal(literal) else {
            return false;
        };
        self.ranges.iter().any(|range| range.contains(address))
    }

    /// The client behind `peer` — `TrustedProxies.clientAddress`. `forwarded` is every `X-Forwarded-For`
    /// line in the order received; it is read only when the peer is trusted.
    #[must_use]
    pub fn client_address<'a>(
        &self,
        peer: &str,
        forwarded: impl IntoIterator<Item = &'a str>,
    ) -> String {
        let peer = address_literal(peer).unwrap_or_else(|| peer.to_owned());
        if !self.is_trusted(&peer) {
            return peer;
        }
        let hops: Vec<&str> = forwarded
            .into_iter()
            .flat_map(|line| line.split(','))
            .map(java_trim)
            .filter(|hop| !hop.is_empty())
            .collect();
        let mut nearest_trusted = peer.clone();
        for hop in hops.iter().rev() {
            let Some(literal) = address_literal(hop) else {
                // Written by the trusted proxy to its right, and naming nobody: that proxy stands for it.
                return nearest_trusted;
            };
            if !self.matches(&literal) {
                return literal;
            }
            nearest_trusted = literal;
        }
        // Every hop claims to be a trusted proxy: nothing identifies a client, and the peer is a real
        // address rather than a claimed one.
        peer
    }
}

impl ProxyRange {
    /// `new IpAddressMatcher(entry)`: `address` or `address/bits`, the bits read as `Integer.parseInt`
    /// reads them (a sign allowed, a negative one asking for the address itself).
    fn parse(entry: &str) -> Result<Self, MalformedProxy> {
        let (text, bits) = match entry.find('/') {
            Some(slash) if slash > 0 => {
                let bits = java_parse_int(&entry[slash + 1..])
                    .ok_or_else(|| MalformedProxy::PrefixNotANumber(entry.to_owned()))?;
                (&entry[..slash], bits)
            }
            _ => (entry, -1),
        };
        if !looks_like_an_address(text) {
            return Err(MalformedProxy::NotAnAddress(entry.to_owned()));
        }
        let address = parse_host_literal(text)
            .ok_or_else(|| MalformedProxy::NotAnAddress(entry.to_owned()))?;
        let width: i32 = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if bits > width {
            return Err(MalformedProxy::PrefixTooLong {
                entry: entry.to_owned(),
                bits,
            });
        }
        Ok(Self {
            address,
            prefix: u32::try_from(bits).ok(),
        })
    }

    /// The leading `prefix` bits equal, or the address itself; never across families.
    fn contains(self, candidate: IpAddr) -> bool {
        match (self.address, candidate) {
            (IpAddr::V4(range), IpAddr::V4(address)) => {
                same_prefix(&range.octets(), &address.octets(), self.prefix)
            }
            (IpAddr::V6(range), IpAddr::V6(address)) => {
                same_prefix(&range.octets(), &address.octets(), self.prefix)
            }
            _ => false,
        }
    }
}

fn same_prefix(range: &[u8], address: &[u8], prefix: Option<u32>) -> bool {
    let Some(bits) = prefix else {
        return range == address;
    };
    let whole = usize::try_from(bits / 8).unwrap_or(usize::MAX);
    if range.get(..whole) != address.get(..whole) {
        return false;
    }
    let mask = u8::MAX.checked_shl(8 - bits % 8).unwrap_or(0);
    mask == 0
        || matches!((range.get(whole), address.get(whole)), (Some(r), Some(a)) if r & mask == a & mask)
}

/// Spring's `InetAddressParser.isIpAddress`, asked before the JDK reads the text: four dotted groups of one
/// to three ASCII digits at most, or a bracket, or a colon first, or a hexadecimal digit first with a colon
/// after it. Anything else is taken for a host name and refused.
fn looks_like_an_address(text: &str) -> bool {
    let dotted = !text.is_empty()
        && text.split('.').count() <= 4
        && text.split('.').all(|group| {
            (1..=3).contains(&group.len()) && group.bytes().all(|b| b.is_ascii_digit())
        });
    let mut chars = text.chars();
    let first = chars.next();
    dotted
        || matches!(first, Some('[' | ':'))
        || (first.is_some_and(|c| c.is_ascii_hexdigit()) && text.find(':').is_some_and(|at| at > 0))
}

/// `Integer.parseInt`, ASCII digits only: an optional sign, then at least one digit, within `i32`.
fn java_parse_int(text: &str) -> Option<i32> {
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_trusted_reads_the_peer_whatever_the_header_says() {
        let proxies = TrustedProxies::parse("  ").expect("blank");
        assert!(proxies.none());
        assert_eq!(
            proxies.client_address("203.0.113.9", ["1.2.3.4"]),
            "203.0.113.9"
        );
    }

    #[test]
    fn a_malformed_entry_is_named() {
        assert_eq!(
            TrustedProxies::parse("10.0.0.0/8, localhost"),
            Err(MalformedProxy::NotAnAddress("localhost".to_owned()))
        );
        assert_eq!(
            TrustedProxies::parse("10.0.0.0/33")
                .map(|_| ())
                .map_err(|e| e.to_string()),
            Err("\"10.0.0.0/33\": a prefix of 33 bits is longer than the address".to_owned())
        );
    }
}
