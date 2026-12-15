//! Address classification, decided on the bytes and never on the text — Java's `IpAddresses` and
//! `LinkLocalHosts.isLinkLocalLiteral` (no resolution here: the domain does no I/O, and the name
//! a URL carries is resolved and checked again where the clone runs).
//!
//! An earlier Java guard compared string prefixes, and a URL parser normalizes an IPv6 address
//! before anyone reads it: `::ffff:127.0.0.1` comes back as `::ffff:7f00:1`, which the pattern
//! matching never saw. So a literal is first read into its bytes, **the way the JDK reads it**
//! (`InetAddress.ofLiteral`), and only the bytes are classified.
//!
//! **Which strings count as a literal is a contract, not a detail.** Rust's `Ipv4Addr::from_str`
//! refuses `2852039166` and `169.254.43518`; the JDK reads both as `169.254.169.254`, and the
//! repository URL rules refuse them on that reading. A parser that disagreed would accept, in
//! Rust, a URL Java refuses — so [`parse_literal`] is the JDK's algorithm, proven by values the
//! JVM computed (`tests/java_parity.rs`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The first twelve bytes of an IPv6 that wraps an IPv4.
const V4_MAPPED: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
/// `64:ff9b::/96`, the NAT64 translation prefix: the last four bytes are the IPv4.
const NAT64: [u8; 12] = [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];
/// `64:ff9b:1::/48`, NAT64 for local use (RFC 8215): the last four bytes again.
const NAT64_LOCAL: [u8; 6] = [0, 0x64, 0xff, 0x9b, 0, 1];
/// `2002::/16`, 6to4: bytes two to five are the IPv4 the tunnel ends at.
const SIX_TO_FOUR: [u8; 2] = [0x20, 0x02];
/// `2001:0::/32`, Teredo: the client's IPv4 is the last four bytes, each inverted.
const TEREDO: [u8; 4] = [0x20, 0x01, 0, 0];
/// AWS's metadata service on an IPv6-only instance, `fd00:ec2::254`, inside unique local.
const AWS_METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// The metadata services outside the link-local range: Alibaba Cloud (inside carrier-grade NAT),
/// Oracle Cloud's legacy endpoint, and Azure's WireServer — a public address.
const METADATA_V4: [Ipv4Addr; 3] = [
    Ipv4Addr::new(100, 100, 100, 200),
    Ipv4Addr::new(192, 0, 0, 192),
    Ipv4Addr::new(168, 63, 129, 16),
];

/// True when `host` is an address literal in the link-local range, or a cloud metadata address —
/// Java's `LinkLocalHosts.isLinkLocalLiteral`. One pair of brackets is removed first, as a URL's
/// host carries them around an IPv6 address. A name is not a literal and answers `false`: what it
/// resolves to is checked where the clone runs.
#[must_use]
pub fn is_link_local_literal(host: &str) -> bool {
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    parse_literal(unbracketed).is_some_and(|address| is_link_local(address) || is_metadata(address))
}

/// `169.254.0.0/16` and `fe80::/10`, however an IPv6 wraps the IPv4 — where the instance
/// metadata lives.
#[must_use]
pub fn is_link_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_link_local_v4(v4),
        IpAddr::V6(v6) => match embedded_v4(v6) {
            Some(v4) => is_link_local_v4(v4),
            None => {
                let [first, second, ..] = v6.octets();
                first == 0xfe && second & 0xc0 == 0x80
            }
        },
    }
}

/// The metadata services that do not live in the link-local range, in IPv4 as in IPv6. Each sits
/// in a range an internal policy accepts, so being private is no refusal there.
#[must_use]
pub fn is_metadata(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => METADATA_V4.contains(&v4),
        IpAddr::V6(v6) => match embedded_v4(v6) {
            Some(v4) => METADATA_V4.contains(&v4),
            None => v6 == AWS_METADATA_V6,
        },
    }
}

/// `0.0.0.0/8` and `::`, however wrapped: no host, but a connection to them reaches this machine on
/// Linux, as loopback would — and it walked past a reservation written `localhost`, which resolves to
/// `127.0.0.1` and never to `0.0.0.0`. Nothing legitimate is addressed that way.
#[must_use]
pub fn is_unspecified(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4.octets()[0] == 0,
        IpAddr::V6(v6) => embedded_v4(v6).map_or(v6.is_unspecified(), |v4| v4.octets()[0] == 0),
    }
}

/// `127.0.0.0/8` and `::1`, however wrapped: one machine, whichever of its addresses is written.
#[must_use]
pub fn is_loopback(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4.octets()[0] == 127,
        IpAddr::V6(v6) => {
            embedded_v4(v6).map_or(v6 == Ipv6Addr::LOCALHOST, |v4| v4.octets()[0] == 127)
        }
    }
}

/// Whether the address is routable on the public Internet — Java's `IpAddresses.isGlobal`, written
/// out rather than taken from `Ipv4Addr`'s predicates: every range omitted from a list like this is
/// an internal destination a public webhook can reach. An IPv6 carrying an IPv4 is decided by the
/// IPv4.
#[must_use]
pub fn is_global(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_global_v4(v4),
        IpAddr::V6(v6) => embedded_v4(v6).map_or_else(|| is_global_v6(v6), is_global_v4),
    }
}

fn is_global_v4(address: Ipv4Addr) -> bool {
    match address.octets() {
        [0 | 10 | 127, ..] => false,
        [100, 64..=127, ..] => false, // carrier-grade NAT, 100.64.0.0/10
        [169, 254, ..] | [172, 16..=31, ..] | [192, 168, ..] => false,
        // 192.0.0.0/24 (protocol assignments) and the three documentation networks, each a /24. Java
        // refused the /16 around each, and with it public servers: 192.0.32.0/24 is ICANN's, and APNIC
        // allocates 203.0.0.0/16 to ordinary networks.
        [192, 0, 0 | 2, _] | [198, 51, 100, _] | [203, 0, 113, _] => false,
        [198, 18 | 19, ..] => false, // benchmarking, 198.18.0.0/15
        [first, ..] => first < 224,  // multicast and reserved above
    }
}

fn is_global_v6(address: Ipv6Addr) -> bool {
    let [first, second, third, fourth, ..] = address.octets();
    !(address.is_unspecified()
        || address == Ipv6Addr::LOCALHOST
        || first & 0xfe == 0xfc // fc00::/7, unique local
        || (first == 0xfe && second & 0xc0 == 0x80) // fe80::/10
        || (first == 0xfe && second & 0xc0 == 0xc0) // fec0::/10, site-local
        || [first, second, third, fourth] == [0x20, 0x01, 0x0d, 0xb8] // 2001:db8::/32, documentation
        || first == 0xff) // multicast
}

/// An address written as Java's `InetAddress.getHostAddress()` writes it — the text the guard's
/// refusals carry: an IPv4-mapped address as the IPv4, an IPv6 as eight groups in lower-case hex
/// without leading zeros and **without `::` compression** (`fe80:0:0:0:0:0:0:1`, where Rust's
/// `Display` writes `fe80::1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HostAddress(pub IpAddr);

impl std::fmt::Display for HostAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0.to_canonical() {
            IpAddr::V4(v4) => write!(f, "{v4}"),
            IpAddr::V6(v6) => {
                let [a, b, c, d, e, g, h, i] = v6.segments();
                write!(f, "{a:x}:{b:x}:{c:x}:{d:x}:{e:x}:{g:x}:{h:x}:{i:x}")
            }
        }
    }
}

fn is_link_local_v4(address: Ipv4Addr) -> bool {
    let [first, second, ..] = address.octets();
    first == 169 && second == 254
}

/// The IPv4 an IPv6 carries, if there is one. Every wrapping is one more spelling of the same
/// destination, and missing one is enough to reopen the bypass: `::ffff:a.b.c.d`, NAT64 (public
/// and local-use), 6to4, Teredo (inverted), and the obsolete `::a.b.c.d` — but not `::` and `::1`,
/// the unspecified address and loopback.
fn embedded_v4(address: Ipv6Addr) -> Option<Ipv4Addr> {
    let bytes = address.octets();
    let last = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
    if bytes[..12] == V4_MAPPED || bytes[..12] == NAT64 || bytes.starts_with(&NAT64_LOCAL) {
        return Some(last);
    }
    if bytes.starts_with(&SIX_TO_FOUR) {
        return Some(Ipv4Addr::new(bytes[2], bytes[3], bytes[4], bytes[5]));
    }
    if bytes.starts_with(&TEREDO) {
        return Some(Ipv4Addr::from(!u32::from(last)));
    }
    if bytes[..12].iter().all(|&b| b == 0) && u32::from(last) > 1 {
        return Some(last);
    }
    None
}

/// An address literal read as the JDK reads it (`InetAddress.ofLiteral`), or `None` for a name.
///
/// IPv4 first (`Inet4Address.ofLiteral`): one to four **decimal** parts, the last filling the
/// remaining bytes (`169.254.43518`, `2852039166`), at most fifteen characters, leading zeros read
/// as decimal. Then IPv6 (`Inet6Address.ofLiteral`): one pair of brackets removed, `::` and a
/// dotted IPv4 tail accepted, and an IPv4-mapped address answered as the IPv4 it maps.
///
/// **One difference, unreachable from a URL.** A zone (`fe80::1%eth0`) names a network interface;
/// the JDK accepts it only if this machine has one by that name, so its answer depends on the host
/// it runs on. Here the address part decides, whatever the zone — the refusal does not depend on the
/// machine. No URL reaches this with a `%`: the URL rules refuse one in the authority, and the host
/// name pattern refuses it in an allowlist entry.
#[must_use]
pub fn parse_literal(text: &str) -> Option<IpAddr> {
    if text.is_empty() {
        return None;
    }
    parse_v4(text)
        .map(IpAddr::V4)
        .or_else(|| parse_v6_literal(text))
}

/// An address literal as `InetAddress.getByName` reads one — the path Spring's `IpAddressMatcher` takes —
/// or `None` where the JDK would ask DNS. Not [`parse_literal`]: one pair of brackets means IPv6 and
/// nothing else (`[1.2.3.4]` is refused), and only a text starting with a hexadecimal digit or `:` is
/// read as a literal at all. A name is never resolved here, so what Java would have resolved is `None`.
#[must_use]
pub fn parse_host_literal(text: &str) -> Option<IpAddr> {
    let chars: Vec<char> = text.chars().collect();
    let (host, ipv6_expected) = match chars.as_slice() {
        ['[', inner @ .., ']'] if chars.len() > 2 => (inner.iter().collect::<String>(), true),
        ['[', ..] => return None,
        _ => (text.to_owned(), false),
    };
    let first = host.chars().next()?;
    if !(first.is_ascii_hexdigit() || first == ':') {
        return None;
    }
    if !ipv6_expected && let Some(v4) = parse_v4(&host) {
        return Some(IpAddr::V4(v4));
    }
    parse_v6_literal(&host)
}

/// `IPAddressUtil.textToNumericFormatV4`, with `jdk.net.allowAmbiguousIPAddressLiterals` unset (the
/// default): ASCII decimal digits only.
fn parse_v4(text: &str) -> Option<Ipv4Addr> {
    // Java measures `String.length()`; any non-ASCII character fails the digit test anyway.
    if text.is_empty() || text.chars().count() > 15 {
        return None;
    }
    let mut bytes = [0_u8; 4];
    let mut filled = 0;
    let mut value: u64 = 0;
    let mut new_part = true;
    for c in text.chars() {
        if c == '.' {
            if new_part || value > 0xff || filled == 3 {
                return None;
            }
            bytes[filled] = u8::try_from(value).ok()?;
            filled += 1;
            value = 0;
            new_part = true;
        } else {
            value = value * 10 + u64::from(c.to_digit(10)?);
            new_part = false;
        }
    }
    // The last part fills every byte left: 32 bits alone, 24 after one part, 16 after two, 8 after three.
    let width = (4 - filled) * 8;
    if new_part || value >= 1_u64 << width {
        return None;
    }
    let tail = value.to_be_bytes();
    bytes[filled..].copy_from_slice(&tail[8 - (4 - filled)..]);
    Some(Ipv4Addr::from(bytes))
}

/// `Inet6Address.ofLiteral` → `parseAddressString(text, true)`.
fn parse_v6_literal(text: &str) -> Option<IpAddr> {
    let chars: Vec<char> = text.chars().collect();
    let unbracketed: &[char] = match chars.as_slice() {
        ['[', inner @ .., ']'] if chars.len() > 2 => inner,
        all => all,
    };
    let (address, zone) = match unbracketed.iter().position(|&c| c == '%') {
        Some(percent) => (&unbracketed[..percent], Some(&unbracketed[percent + 1..])),
        None => (unbracketed, None),
    };
    // `textToNumericFormatV6` refuses a `%` with nothing after it, and needs two characters at least
    // (the zone included: it measures the whole string).
    if unbracketed.len() < 2 || zone.is_some_and(<[char]>::is_empty) {
        return None;
    }
    match parse_v6(address)? {
        // An IPv4-mapped address with a zone is refused by the JDK.
        IpAddr::V4(_) if zone.is_some() => None,
        parsed => Some(parsed),
    }
}

/// `IPAddressUtil.textToNumericFormatV6` (Solaris's `inet_pton`) on the address part, an
/// IPv4-mapped result answered as the IPv4.
fn parse_v6(chars: &[char]) -> Option<IpAddr> {
    let mut bytes = [0_u8; 16];
    let mut filled = 0;
    let mut compressed_at: Option<usize> = None;
    let mut index = 0;
    // A leading `::` needs the second colon to be read now, or the first would close an empty group.
    if chars.first() == Some(&':') {
        index += 1;
        if chars.get(index) != Some(&':') {
            return None;
        }
    }
    let mut token_start = index;
    let mut saw_digit = false;
    let mut value: u32 = 0;
    while index < chars.len() {
        let c = chars[index];
        index += 1;
        // `char::to_digit` reads ASCII digits only, as the JDK does with ambiguous literals refused.
        if let Some(digit) = c.to_digit(16) {
            value = (value << 4) | digit;
            if value > 0xffff {
                return None;
            }
            saw_digit = true;
            continue;
        }
        if c == ':' {
            token_start = index;
            if !saw_digit {
                if compressed_at.is_some() {
                    return None;
                }
                compressed_at = Some(filled);
                continue;
            } else if index == chars.len() {
                return None;
            }
            if filled + 2 > 16 {
                return None;
            }
            bytes[filled..filled + 2].copy_from_slice(&u16::try_from(value).ok()?.to_be_bytes());
            filled += 2;
            saw_digit = false;
            value = 0;
            continue;
        }
        if c == '.' && filled + 4 <= 16 {
            let tail: String = chars[token_start..].iter().collect();
            if tail.matches('.').count() != 3 {
                return None;
            }
            bytes[filled..filled + 4].copy_from_slice(&parse_v4(&tail)?.octets());
            filled += 4;
            saw_digit = false;
            break;
        }
        return None;
    }
    if saw_digit {
        if filled + 2 > 16 {
            return None;
        }
        bytes[filled..filled + 2].copy_from_slice(&u16::try_from(value).ok()?.to_be_bytes());
        filled += 2;
    }
    if let Some(at) = compressed_at {
        if filled == 16 {
            return None;
        }
        // Move the groups written after `::` to the end, zeros in between.
        let moved = filled - at;
        bytes.copy_within(at..filled, 16 - moved);
        bytes[at..16 - moved].fill(0);
        filled = 16;
    }
    if filled != 16 {
        return None;
    }
    let address = Ipv6Addr::from(bytes);
    if bytes[..12] == V4_MAPPED {
        return Some(IpAddr::V4(Ipv4Addr::new(
            bytes[12], bytes[13], bytes[14], bytes[15],
        )));
    }
    Some(IpAddr::V6(address))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn literal(text: &str) -> IpAddr {
        parse_literal(text).unwrap_or_else(|| panic!("{text} is a literal"))
    }

    /// `OutboundUrlGuardTest.refusesLinkLocalEverySpelling` and the tunnelled forms.
    #[test]
    fn link_local_in_every_spelling() {
        for address in [
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "::ffff:a9fe:a9fe",
            "64:ff9b::169.254.169.254",
            "::169.254.169.254",
            "fe80::1",
            "febf::1",
            "2002:a9fe:a9fe::1",
            "64:ff9b:1::a9fe:a9fe",
            "2001:0:1:2::5601:5601",
        ] {
            assert!(is_link_local(literal(address)), "{address}");
            assert!(is_link_local_literal(address), "{address}");
        }
        assert!(is_link_local_literal("[fe80::1]"));
        assert!(!is_link_local(literal("fec0::1")));
    }

    /// `OutboundUrlGuardTest.refusesMetadataOutsideLinkLocal`.
    #[test]
    fn metadata_outside_link_local() {
        for address in [
            "100.100.100.200",
            "::ffff:100.100.100.200",
            "fd00:ec2::254",
            "192.0.0.192",
            "168.63.129.16",
        ] {
            assert!(is_metadata(literal(address)), "{address}");
            assert!(!is_link_local(literal(address)), "{address}");
            assert!(is_link_local_literal(address), "{address}");
        }
        assert!(!is_metadata(literal("fd00:ec2::255")));
        assert!(!is_link_local_literal("10.0.0.5"));
        assert!(!is_link_local_literal("2002:0808:0808::1"));
    }

    /// `OutboundUrlGuardTest.refusesTheUnspecifiedAddress`.
    #[test]
    fn unspecified_in_every_spelling() {
        for address in ["0.0.0.0", "0.1.2.3", "::", "::ffff:0.0.0.0", "::0.1.2.3"] {
            assert!(is_unspecified(literal(address)), "{address}");
        }
        for address in ["::1", "1.0.0.0", "::ffff:1.2.3.4"] {
            assert!(!is_unspecified(literal(address)), "{address}");
        }
    }

    /// `OutboundUrlGuardTest.loopbackIsOneMachineForAReservation`'s spellings.
    #[test]
    fn loopback_in_every_spelling() {
        for address in [
            "127.0.0.1",
            "127.0.0.2",
            "127.255.0.1",
            "::1",
            "::ffff:127.0.0.9",
            "2002:7f00:1::",
        ] {
            assert!(is_loopback(literal(address)), "{address}");
        }
        for address in ["::", "128.0.0.1", "::2", "fe80::1"] {
            assert!(!is_loopback(literal(address)), "{address}");
        }
    }

    /// `OutboundUrlGuardTest.PublicOnly` and `TunnelledForms`.
    #[test]
    fn what_is_public() {
        for address in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "198.18.0.1",
            "::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "2002:7f00:1::",
            "2002:a00:1::",
            "fec0::1",
            "2001:db8::1",
            "2001:0:1:2::80ff:fffe",
            "224.0.0.1",
            "ff02::1",
            "::",
            "192.0.2.1",
            "203.0.113.5",
        ] {
            assert!(!is_global(literal(address)), "{address}");
        }
        for address in [
            "93.184.216.34",
            "2002:0808:0808::1",
            "2606:4700::1111",
            "172.32.0.1",
            "100.128.0.1",
        ] {
            assert!(is_global(literal(address)), "{address}");
        }
    }

    #[test]
    fn addresses_are_written_as_the_jdk_writes_them() {
        let text = |address: &str| HostAddress(literal(address)).to_string();
        assert_eq!(text("169.254.169.254"), "169.254.169.254");
        assert_eq!(text("fe80::1"), "fe80:0:0:0:0:0:0:1");
        assert_eq!(text("::"), "0:0:0:0:0:0:0:0");
        assert_eq!(text("::169.254.169.254"), "0:0:0:0:0:0:a9fe:a9fe");
        assert_eq!(
            HostAddress(IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped())).to_string(),
            "10.0.0.1",
            "a mapped address from a resolver is the IPv4"
        );
    }

    #[test]
    fn the_jdk_reads_short_ipv4_forms() {
        assert_eq!(literal("2852039166"), literal("169.254.169.254"));
        assert_eq!(literal("169.254.43518"), literal("169.254.169.254"));
        assert_eq!(literal("169.16689662"), literal("169.254.169.254"));
        assert_eq!(
            literal("010.0.0.1"),
            literal("10.0.0.1"),
            "leading zeros are decimal"
        );
        assert_eq!(
            parse_literal("0169.254.169.254"),
            None,
            "sixteen characters"
        );
        assert_eq!(parse_literal("169.254.169.254."), None);
        assert_eq!(parse_literal("0x7f.0.0.1"), None);
        assert_eq!(parse_literal("256.0.0.1"), None);
        assert_eq!(parse_literal("1.2.3.4.5"), None);
        assert_eq!(parse_literal("4294967296"), None);
        assert_eq!(parse_literal("١٢٧.0.0.1"), None, "ASCII digits only");
        assert_eq!(parse_literal("github.com"), None);
        assert_eq!(parse_literal(""), None);
    }

    #[test]
    fn ipv6_forms() {
        assert_eq!(literal("::1"), IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(literal("::"), IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(literal("[::1]"), IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(
            literal("::ffff:10.0.0.1"),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            "mapped is the IPv4"
        );
        assert_eq!(
            literal("1:2:3:4:5:6:7:8"),
            IpAddr::V6(Ipv6Addr::new(1, 2, 3, 4, 5, 6, 7, 8))
        );
        assert_eq!(
            literal("1::8"),
            IpAddr::V6(Ipv6Addr::new(1, 0, 0, 0, 0, 0, 0, 8))
        );
        for refused in [
            ":1",
            "1:2:3:4:5:6:7:8:9",
            "1::2::3",
            "1:2:3:4:5:6:7::8",
            "12345::",
            "1:",
            "::1.2.3",
            "::ffff:1.2.3.4%1",
            "fe80::1%",
            "[]",
            "g::1",
        ] {
            assert_eq!(parse_literal(refused), None, "{refused}");
        }
        assert_eq!(
            literal("fe80::1%1"),
            literal("fe80::1"),
            "a numeric zone is the address"
        );
    }

    /// Every range [`is_global`] refuses, from its first address to its last, and the address on each side
    /// that is public — directly, mapped into IPv6 and through NAT64: a range one address too short lets a
    /// webhook reach an internal service, one address too long refuses somebody's public server.
    #[test]
    fn every_range_from_its_first_address_to_its_last_and_its_public_neighbours() {
        let v4 = |text: &str| -> Ipv4Addr { text.parse().unwrap_or_else(|_| panic!("{text}")) };
        let spellings = |address: Ipv4Addr| {
            [
                IpAddr::V4(address),
                IpAddr::V6(address.to_ipv6_mapped()),
                literal(&format!("64:ff9b::{address}")),
            ]
        };
        let ranges = [
            ("0.0.0.0", "0.255.255.255", None, Some("1.0.0.0")),
            (
                "10.0.0.0",
                "10.255.255.255",
                Some("9.255.255.255"),
                Some("11.0.0.0"),
            ),
            (
                "100.64.0.0",
                "100.127.255.255",
                Some("100.63.255.255"),
                Some("100.128.0.0"),
            ),
            (
                "127.0.0.0",
                "127.255.255.255",
                Some("126.255.255.255"),
                Some("128.0.0.0"),
            ),
            (
                "169.254.0.0",
                "169.254.255.255",
                Some("169.253.255.255"),
                Some("169.255.0.0"),
            ),
            (
                "172.16.0.0",
                "172.31.255.255",
                Some("172.15.255.255"),
                Some("172.32.0.0"),
            ),
            (
                "192.0.0.0",
                "192.0.0.255",
                Some("191.255.255.255"),
                Some("192.0.1.0"),
            ),
            (
                "192.0.2.0",
                "192.0.2.255",
                Some("192.0.1.255"),
                Some("192.0.3.0"),
            ),
            (
                "192.168.0.0",
                "192.168.255.255",
                Some("192.167.255.255"),
                Some("192.169.0.0"),
            ),
            (
                "198.18.0.0",
                "198.19.255.255",
                Some("198.17.255.255"),
                Some("198.20.0.0"),
            ),
            (
                "198.51.100.0",
                "198.51.100.255",
                Some("198.51.99.255"),
                Some("198.51.101.0"),
            ),
            (
                "203.0.113.0",
                "203.0.113.255",
                Some("203.0.112.255"),
                Some("203.0.114.0"),
            ),
            (
                "224.0.0.0",
                "255.255.255.255",
                Some("223.255.255.255"),
                None,
            ),
        ];
        for (first, last, before, after) in ranges {
            for inside in [first, last] {
                for address in spellings(v4(inside)) {
                    assert!(!is_global(address), "{address} is in {first}–{last}");
                }
            }
            for outside in [before, after].into_iter().flatten() {
                for address in spellings(v4(outside)) {
                    assert!(is_global(address), "{address} is outside {first}–{last}");
                }
            }
        }
        let v6 = |text: &str| IpAddr::V6(text.parse().unwrap_or_else(|_| panic!("{text}")));
        for (first, last) in [
            ("fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("fe80::", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("fec0::", "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("ff00::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
        ] {
            assert!(
                !is_global(v6(first)) && !is_global(v6(last)),
                "{first}–{last}"
            );
        }
        for public in [
            "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:db9::",
        ] {
            assert!(is_global(v6(public)), "{public}");
        }
    }
}
