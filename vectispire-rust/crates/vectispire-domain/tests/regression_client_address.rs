//! The client's address behind trusted proxies, and the sign-in throttle's keys, against values the JVM
//! computed: `java -Duser.language=en -Duser.country=US vectispire-rust/parity/ClientAddress.java` (JDK 25),
//! which copies `AddressLiterals`, `ClientBuckets`, `TrustedProxies`, `LoginThrottle`'s keys and Spring
//! Security 7.1's `IpAddressMatcher` — the copied matcher checked against the real jar on the same inputs.
//! Pasted, never derived from the Rust.

#![allow(clippy::expect_used)]

use vectispire_domain::client_address::{TrustedProxies, address_literal};
use vectispire_domain::login_throttle::{self, ClientId};
use vectispire_domain::tickets::client_bucket;

/// `AddressLiterals.of`. `fe80::1%eth0` is left out: the JDK accepts a named zone only when the host has
/// an interface of that name (none on the machine that ran the generator, `eth0` in a Linux container),
/// and the Rust reading takes the address part whatever the zone (`net::parse_literal`).
#[test]
fn a_hop_names_the_literal_the_jvm_reads() {
    let cases: &[(&str, Option<&str>)] = &[
        ("198.51.100.7", Some("198.51.100.7")),
        (" 198.51.100.7:51234 ", Some("198.51.100.7")),
        ("1.2.3", Some("1.2.3")),
        ("1", Some("1")),
        ("1.2", Some("1.2")),
        ("010.0.0.1", Some("010.0.0.1")),
        ("0001.2.3.4", Some("0001.2.3.4")),
        ("1.2.999", Some("1.2.999")),
        ("1.2.65536", None),
        ("4294967295", Some("4294967295")),
        ("4294967296", None),
        ("1.2.3.256", None),
        ("0x7f.0.0.1", None),
        ("1..3.4", None),
        ("1.2.3.", None),
        ("+1.2.3.4", None),
        ("00000000000000001.2.3.4", None),
        ("\u{661}.2.3.4", None),
        ("1.2.3.4.5", None),
        ("198.51.100.7:", None),
        ("198.51.100.7:port", None),
        ("198.51.100.7:1234567", None),
        ("198.51.100.7:0", Some("198.51.100.7")),
        ("198.51.100.7:99999", Some("198.51.100.7")),
        ("1.2.3:80", Some("1.2.3")),
        ("[198.51.100.7]:80", None),
        ("[2001:db8::7]:51234", Some("2001:db8::7")),
        ("[2001:db8::7]", Some("2001:db8::7")),
        ("[2001:db8::7]junk", None),
        ("[2001:db8::7", None),
        ("2001:db8::7", Some("2001:db8::7")),
        ("2001:DB8::7", Some("2001:DB8::7")),
        ("2001:db8:0:0:1:2:3:8080", Some("2001:db8:0:0:1:2:3:8080")),
        ("2001:db8::1:8080", Some("2001:db8::1:8080")),
        ("::1", Some("::1")),
        ("::", Some("::")),
        ("::ffff:1.2.3.4", Some("::ffff:1.2.3.4")),
        ("::FFFF:1.2.3.4", Some("::FFFF:1.2.3.4")),
        ("::ffff:01.2.3.4", Some("::ffff:01.2.3.4")),
        ("::ffff:102:304", Some("::ffff:102:304")),
        ("::1.2.3.4", Some("::1.2.3.4")),
        ("1::1.2.3.4", Some("1::1.2.3.4")),
        ("1:2:3:4:5:6:1.2.3.4", Some("1:2:3:4:5:6:1.2.3.4")),
        ("1:2:3:4:5:6:7:1.2.3.4", None),
        ("::1.2.3", None),
        ("::ffff:1.2.3.256", None),
        ("0001::1", Some("0001::1")),
        ("00001::1", Some("00001::1")),
        ("10000::1", None),
        ("1::2::3", None),
        ("1:2:3:4:5:6:7::", Some("1:2:3:4:5:6:7::")),
        ("1:2:3:4:5:6:7:8::", None),
        ("::1:2:3:4:5:6:7", Some("::1:2:3:4:5:6:7")),
        (":1::", None),
        ("1:::2", None),
        ("fe80::1%1", Some("fe80::1%1")),
        ("fe80::1%", None),
        ("[fe80::1%1]:80", Some("fe80::1%1")),
        ("::ffff:1.2.3.4%1", None),
        ("unknown", None),
        ("_hidden", None),
        ("example.org", None),
        ("example.org:443", None),
        ("", None),
        ("   ", None),
        ("1.2.3.4\t", Some("1.2.3.4")),
    ];
    for (hop, literal) in cases {
        assert_eq!(address_literal(hop).as_deref(), *literal, "{hop:?}");
    }
}

/// `ClientBuckets.of`, which every counter keys on.
#[test]
fn an_address_counts_in_the_bucket_the_jvm_gives_it() {
    let cases: &[(&str, &str)] = &[
        ("198.51.100.7", "198.51.100.7"),
        (" 198.51.100.7:51234 ", "198.51.100.7"),
        ("1.2.3", "1.2.0.3"),
        ("1", "0.0.0.1"),
        ("1.2", "1.0.0.2"),
        ("010.0.0.1", "10.0.0.1"),
        ("0001.2.3.4", "1.2.3.4"),
        ("1.2.999", "1.2.3.231"),
        ("1.2.65536", "1.2.65536"),
        ("4294967295", "255.255.255.255"),
        ("4294967296", "4294967296"),
        ("1.2.3.256", "1.2.3.256"),
        ("0x7f.0.0.1", "0x7f.0.0.1"),
        ("1..3.4", "1..3.4"),
        ("1.2.3.", "1.2.3."),
        ("+1.2.3.4", "+1.2.3.4"),
        ("00000000000000001.2.3.4", "00000000000000001.2.3.4"),
        ("\u{661}.2.3.4", "\u{661}.2.3.4"),
        ("1.2.3.4.5", "1.2.3.4.5"),
        ("198.51.100.7:", "198.51.100.7:"),
        ("198.51.100.7:port", "198.51.100.7:port"),
        ("198.51.100.7:1234567", "198.51.100.7:1234567"),
        ("198.51.100.7:0", "198.51.100.7"),
        ("198.51.100.7:99999", "198.51.100.7"),
        ("1.2.3:80", "1.2.0.3"),
        ("[198.51.100.7]:80", "[198.51.100.7]:80"),
        ("[2001:db8::7]:51234", "20010db800000000::/64"),
        ("[2001:db8::7]", "20010db800000000::/64"),
        ("[2001:db8::7]junk", "[2001:db8::7]junk"),
        ("[2001:db8::7", "[2001:db8::7"),
        ("2001:db8::7", "20010db800000000::/64"),
        ("2001:DB8::7", "20010db800000000::/64"),
        ("2001:db8:0:0:1:2:3:8080", "20010db800000000::/64"),
        ("2001:db8::1:8080", "20010db800000000::/64"),
        ("::1", "0000000000000000::/64"),
        ("::", "0000000000000000::/64"),
        ("::ffff:1.2.3.4", "1.2.3.4"),
        ("::FFFF:1.2.3.4", "1.2.3.4"),
        ("::ffff:01.2.3.4", "1.2.3.4"),
        ("::ffff:102:304", "1.2.3.4"),
        ("::1.2.3.4", "0000000000000000::/64"),
        ("1::1.2.3.4", "0001000000000000::/64"),
        ("1:2:3:4:5:6:1.2.3.4", "0001000200030004::/64"),
        ("1:2:3:4:5:6:7:1.2.3.4", "1:2:3:4:5:6:7:1.2.3.4"),
        ("::1.2.3", "::1.2.3"),
        ("::ffff:1.2.3.256", "::ffff:1.2.3.256"),
        ("0001::1", "0001000000000000::/64"),
        ("00001::1", "0001000000000000::/64"),
        ("10000::1", "10000::1"),
        ("1::2::3", "1::2::3"),
        ("1:2:3:4:5:6:7::", "0001000200030004::/64"),
        ("1:2:3:4:5:6:7:8::", "1:2:3:4:5:6:7:8::"),
        ("::1:2:3:4:5:6:7", "0000000100020003::/64"),
        (":1::", ":1::"),
        ("1:::2", "1:::2"),
        ("fe80::1%1", "fe80000000000000::/64"),
        ("fe80::1%", "fe80::1%"),
        ("[fe80::1%1]:80", "fe80000000000000::/64"),
        ("::ffff:1.2.3.4%1", "::ffff:1.2.3.4%1"),
        ("unknown", "unknown"),
        ("_hidden", "_hidden"),
        ("example.org", "example.org"),
        ("example.org:443", "example.org:443"),
        ("1.2.3.4\t", "1.2.3.4"),
    ];
    for (address, bucket) in cases {
        assert_eq!(client_bucket(address), *bucket, "{address:?}");
    }
}

/// `new TrustedProxies(setting)`: accepted, or the start refused. A prefix written in non-ASCII digits
/// (`/\u{668}`, which `Integer.parseInt` reads as 8) is the one deliberate difference: refused here.
#[test]
fn the_setting_is_accepted_or_refused_as_the_jvm_does() {
    let cases: &[(&str, bool)] = &[
        ("", true),
        ("  ", true),
        (",", true),
        (" , ,", true),
        ("10.0.0.0/8", true),
        (" 10.0.0.0/8 , fd00::/8 ", true),
        ("10.0.0.0/32", true),
        ("10.0.0.0/0", true),
        ("10.0.0.0/33", false),
        ("10.0.0.0/-1", true),
        ("10.0.0.0/-0", true),
        ("10.0.0.0/+8", true),
        ("10.0.0.0/08", true),
        ("10.0.0.0/", false),
        ("10.0.0.0/ 8", false),
        ("10.0.0.0/8/9", false),
        ("10.0.0.0/2147483648", false),
        ("/8", false),
        ("10.0.0.1", true),
        ("10.0.0", true),
        ("10", true),
        ("1.2.999", true),
        ("010.0.0.1", true),
        ("0001.2.3.4", false),
        ("999.1.1.1", false),
        ("localhost", false),
        ("example.org", false),
        ("abc", false),
        ("a:b", false),
        ("1.2.3.4.5", false),
        ("1.2.3.4:80", false),
        ("fd00::/8", true),
        ("fd00::/128", true),
        ("fd00::/129", false),
        ("[fd00::1]", true),
        ("[fd00::]/8", true),
        ("[1.2.3.4]", false),
        ("[fd00::1", false),
        ("::1", true),
        ("::ffff:10.0.0.0/8", true),
        ("::ffff:10.0.0.0/32", true),
        ("::ffff:10.0.0.0/33", false),
        ("::10.0.0.1", true),
        ("fe80::1%1", true),
        ("fe80::1%1/64", true),
        ("10.0.0.0/8, localhost", false),
        ("10.0.0.0/8,,192.168.0.0/16", true),
    ];
    for (setting, accepted) in cases {
        assert_eq!(
            TrustedProxies::parse(setting).is_ok(),
            *accepted,
            "{setting:?}"
        );
    }
    assert!(TrustedProxies::parse("10.0.0.0/\u{668}").is_err());
}

/// `TrustedProxies.isTrusted`.
#[test]
fn a_peer_is_trusted_as_the_jvm_trusts_it() {
    let cases: &[(&str, &str, bool)] = &[
        ("10.0.0.0/8", "10.1.2.3", true),
        ("10.0.0.0/8", "11.0.0.1", false),
        ("10.0.0.0/12", "10.15.0.1", true),
        ("10.0.0.0/12", "10.16.0.1", false),
        ("10.0.0.1", "10.0.0.1", true),
        ("10.0.0.1", "10.0.0.2", false),
        ("10.0.0.0/-1", "10.0.0.0", true),
        ("10.0.0.0/-1", "10.0.0.1", false),
        ("10.0.0.0/0", "1.2.3.4", true),
        ("10.0.0.0/8", "::ffff:10.1.2.3", true),
        ("10.0.0.1", "::ffff:10.0.0.1", true),
        ("::ffff:10.0.0.0/8", "10.9.9.9", true),
        ("fd00::/8", "fd12::1", true),
        ("fd00::/8", "fe00::1", false),
        ("fd00::/7", "fc00::1", true),
        ("::1", "0:0:0:0:0:0:0:1", true),
        ("fe80::1%1/64", "fe80::2", true),
        ("fe80::1%1", "fe80::1", true),
        ("10.0.0.0/8", "10.1.2.3:80", true),
        ("10.0.0.0/8", "[::ffff:10.1.2.3]:80", true),
        ("10.0.0.0/8", "010.0.0.1", true),
        ("10.0.0.0/8", "10.1", true),
        ("10.0.0.0/8", "4294967295", false),
        ("1.0.0.2/32", "1.2", true),
        ("10.0.0.0/8", "not-an-address", false),
        ("10.0.0.0/8", "10.1.2.3:abc", false),
        ("", "10.0.0.1", false),
    ];
    for (setting, address, trusted) in cases {
        let proxies = TrustedProxies::parse(setting).expect("a setting Java accepts");
        assert_eq!(
            proxies.is_trusted(address),
            *trusted,
            "{setting:?} {address:?}"
        );
    }
}

/// Spring compares an address with a range of the other family on the prefix's bytes alone — `fd00::/8`
/// trusts `253.1.2.3` there (and a long IPv6 prefix against an IPv4 peer indexes past its four bytes and
/// fails the request). The deliberate difference: a range never trusts an address of the other family.
#[test]
fn a_range_never_trusts_the_other_family() {
    let java: &[(&str, &str, bool)] = &[
        ("fd00::/8", "253.1.2.3", true),
        ("10.0.0.0/8", "a00::1", true),
        ("10.0.0.0/0", "::1", true),
    ];
    for (setting, address, spring) in java {
        let proxies = TrustedProxies::parse(setting).expect("a setting Java accepts");
        assert!(*spring, "Spring's answer, kept for the record");
        assert!(!proxies.is_trusted(address), "{setting:?} {address:?}");
    }
}

/// `TrustedProxies.clientAddress`, every line of the header in order.
#[test]
fn the_client_is_the_one_the_jvm_resolves() {
    let cases: &[(&str, &str, &[&str], &str)] = &[
        ("", "203.0.113.9", &["1.2.3.4"], "203.0.113.9"),
        ("10.0.0.0/8", "203.0.113.9", &["1.2.3.4"], "203.0.113.9"),
        ("10.0.0.0/8", "10.0.0.1", &[], "10.0.0.1"),
        (
            "10.0.0.0/8",
            "10.0.0.1",
            &["198.51.100.7, 10.0.0.2"],
            "198.51.100.7",
        ),
        (
            "10.0.0.0/8",
            "10.0.0.1",
            &["1.2.3.4", "198.51.100.7"],
            "198.51.100.7",
        ),
        (
            "10.0.0.0/8",
            "10.0.0.1",
            &["1.2.3.4, 5.6.7.8", "198.51.100.7, 10.0.0.2"],
            "198.51.100.7",
        ),
        (
            "10.0.0.0/8",
            "10.0.0.1",
            &["198.51.100.7:51234"],
            "198.51.100.7",
        ),
        (
            "10.0.0.0/8",
            "10.0.0.1",
            &["198.51.100.7:51234, 10.0.0.2:443"],
            "198.51.100.7",
        ),
        (
            "10.0.0.0/8, fd00::/8",
            "10.0.0.1",
            &["[2001:db8::7]:51234, [fd00::2]:443"],
            "2001:db8::7",
        ),
        (
            "10.0.0.0/8",
            "10.0.0.1",
            &["2001:db8::1:8080"],
            "2001:db8::1:8080",
        ),
        ("10.0.0.0/8", "10.0.0.1", &["unknown"], "10.0.0.1"),
        (
            "10.0.0.0/8",
            "10.0.0.1",
            &["198.51.100.7, _hidden, 10.0.0.2"],
            "10.0.0.2",
        ),
        (
            "10.0.0.0/8",
            "10.0.0.1",
            &["10.0.0.5, 10.0.0.2"],
            "10.0.0.1",
        ),
        (
            "10.0.0.0/8",
            "10.0.0.1",
            &[" , ,198.51.100.7,, "],
            "198.51.100.7",
        ),
        ("10.0.0.0/8", "10.0.0.1", &["1.2.3"], "1.2.3"),
        ("10.0.0.0/8", "10.0.0.1", &["4294967295"], "4294967295"),
        ("10.0.0.0/8", "10.0.0.1", &["2001:DB8::7"], "2001:DB8::7"),
        ("127.0.0.1", "127.0.0.1", &["203.0.113.50"], "203.0.113.50"),
        (
            "127.0.0.1",
            "127.0.0.1",
            &["198.51.100.66", "203.0.113.50:51234"],
            "203.0.113.50",
        ),
        (
            "10.0.0.0/8",
            "::ffff:10.0.0.1",
            &["198.51.100.7"],
            "198.51.100.7",
        ),
    ];
    for (setting, peer, lines, client) in cases {
        let proxies = TrustedProxies::parse(setting).expect("a setting Java accepts");
        assert_eq!(
            proxies.client_address(peer, lines.iter().copied()),
            *client,
            "{setting:?} {peer:?} {lines:?}"
        );
    }
}

/// `LoginThrottle.userKey`: NFKD, marks dropped, upper then lower case in the root locale, MySQL's
/// collation letters.
#[test]
fn a_typed_name_counts_under_the_key_the_jvm_folds() {
    let cases: &[(&str, &str)] = &[
        ("alice", "login:user:alice"),
        ("Alice", "login:user:alice"),
        ("  Alice  ", "login:user:alice"),
        ("\u{c0}LICE", "login:user:alice"),
        ("je\u{df}ica", "login:user:jessica"),
        ("JE\u{1e9e}ICA", "login:user:je\u{df}ica"),
        ("\u{141}ukasz", "login:user:lukasz"),
        ("S\u{f8}ren", "login:user:soren"),
        ("\u{c6}sir", "login:user:aesir"),
        ("\u{153}uvre", "login:user:oeuvre"),
        ("\u{110}or\u{111}e", "login:user:dorde"),
        ("\u{127}al", "login:user:hal"),
        ("l\u{b7}l", "login:user:ll"),
        ("\u{fb01}ona", "login:user:fiona"),
        ("\u{1c4}emal", "login:user:dzemal"),
        (
            "\u{3a3}\u{38a}\u{3a3}\u{3a5}\u{3a6}\u{39f}\u{3a3}",
            "login:user:\u{3c3}\u{3b9}\u{3c3}\u{3c5}\u{3c6}\u{3bf}\u{3c2}",
        ),
        ("\u{130}stanbul", "login:user:istanbul"),
        ("a\u{301}b", "login:user:ab"),
        ("ali\u{ad}ce", "login:user:ali\u{ad}ce"),
        ("x\u{200b}y", "login:user:x\u{200b}y"),
        ("\u{540d}\u{524d}", "login:user:\u{540d}\u{524d}"),
        ("", "login:user:"),
        ("\t bob \u{1}", "login:user:bob"),
    ];
    for (typed, key) in cases {
        assert_eq!(login_throttle::user_key(typed), *key, "{typed:?}");
    }
}

/// The counters' keys: the account's and the typed name's from one client (digests), the client's, the
/// known client's and the second factor's.
#[test]
fn every_counter_key_is_the_jvms() {
    let cases: &[(i64, &str, &str, &str, &str, &str, &str)] = &[
        (
            42,
            "203.0.113.9",
            "login:from-client:07e580a770ac95006d752bcdb64536c53f9b358cf687d9011fe468f35b5e79d8",
            "login:from-client:66fce7a941a6542ee5f0aa725d0acc180f9795f019a6177ed1c8fcd16aed9197",
            "login:client:203.0.113.9",
            "525125efad57fe7af2fecad4bccd0127d3add2087650ee75b634f80eb2c91543",
            "login:mfa:42",
        ),
        (
            42,
            "2001:db8:1:2:3:4:5:6",
            "login:from-client:8e019e51c45522bee88114a9e8288098b91e3d1dec82b59261f18131163157cf",
            "login:from-client:7670c372ec4840d2a445dfcac97e0487e9101e01fb43ce65c3fc2151d2642cf3",
            "login:client:20010db800010002::/64",
            "33252a1d76e10e1b43bb65c9ca2f37266deb917b8995cc303fa6475d0b644500",
            "login:mfa:42",
        ),
        (
            42,
            "unknown",
            "login:from-client:5eac1cf4f56f798cf07e481ed5a3fe89fd5e9458c69cc4238ea239192716dc15",
            "login:from-client:d97e297e1195d709520c6cff71646f83525b9b83acf4186199afbec3badf8855",
            "login:client:unknown",
            "f6ba0040525a054ea8458eb5b806c96878862ffe3f9f3dd199de6b3106844b3f",
            "login:mfa:42",
        ),
    ];
    for (
        account,
        client,
        account_from_client,
        typed_from_client,
        per_client,
        known,
        second_factor,
    ) in cases
    {
        let client = ClientId::new(client);
        assert_eq!(
            login_throttle::account_from_client(*account, &client),
            *account_from_client
        );
        assert_eq!(
            login_throttle::typed_from_client("Alice", &client),
            *typed_from_client
        );
        assert_eq!(login_throttle::client_key(&client), *per_client);
        assert_eq!(login_throttle::known_client_key(*account, &client), *known);
        assert_eq!(login_throttle::second_factor_key(*account), *second_factor);
    }
    let ghost: &[(&str, &str, &str)] = &[(
        "ghost",
        "203.0.113.9",
        "58d726dc8d7769136c7a6515af83040cbdbca783fb707814d2d6f3a502b57796",
    )];
    for (typed, client, key) in ghost {
        assert_eq!(
            login_throttle::no_account_key(typed, &ClientId::new(client)),
            *key
        );
    }
}
