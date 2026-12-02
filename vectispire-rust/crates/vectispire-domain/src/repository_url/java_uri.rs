//! `java.net.URI`'s parser (RFC 2396, with RFC 2732's IPv6 literals), as far as `RepositoryUrl`
//! and `OutboundUrlGuard` read it: whether `new URI(url)` throws, and then `getScheme`, `getHost`,
//! `getPort`, `getRawPath` and `getAuthority`.
//!
//! **Why not the `url` crate.** It implements the WHATWG URL standard, which answers differently on
//! exactly the inputs the repository rules are about: it takes `https://git_lab.example/` as a host
//! where `java.net.URI` has none, lower-cases and IDNA-maps a host where `URI` returns it as written,
//! percent-decodes `%2e` in a host, folds `\` into `/` and `HTTPS:` into `https:`, and accepts a
//! space it strips. Each difference is a URL that Java refuses and Rust would clone, or the other way
//! round — and the refusal is a security control. So this is the JDK's `URI.Parser`, method for
//! method, on characters, with its character classes defined from the same character lists. A
//! `char` here is a UTF-16 unit there; the classes only distinguish ASCII characters, and a
//! supplementary character is two units that pass the same test, so the readings agree.
//!
//! Only the server-based reading of an authority sets a host; a registry-based authority (anything
//! the server grammar refuses, such as `git_lab.example`) leaves it `None`, as in the JDK.

/// What `java.net.URI` exposes and the repository rules read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct JavaUri {
    pub(crate) scheme: Option<String>,
    pub(crate) host: Option<String>,
    /// `getPort()`, `None` for -1. `Integer.parseInt` of the digits: up to `i32::MAX`, unchecked
    /// against 65535, as the JDK leaves it.
    pub(crate) port: Option<u32>,
    /// `getRawPath()`: `None` for an opaque URI such as `mailto:x`.
    pub(crate) raw_path: Option<String>,
    /// The authority as written, server-based or registry-based; `None` without one. `getAuthority()`
    /// is [`decode`] of it.
    pub(crate) raw_authority: Option<String>,
}

impl JavaUri {
    /// `getAuthority()`: the authority with its escapes decoded.
    pub(crate) fn authority(&self) -> Option<String> {
        self.raw_authority.as_deref().map(decode)
    }
}

/// `URI.decode(s)`: each run of `%XX` escapes decoded as UTF-8, a malformed sequence replaced by
/// U+FFFD, and a `%` between square brackets — an IPv6 zone — left as written.
pub(crate) fn decode(s: &str) -> String {
    if !s.contains('%') {
        return s.to_owned();
    }
    let chars: Vec<char> = s.chars().collect();
    let mut decoded = String::with_capacity(s.len());
    let mut between_brackets = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '[' {
            between_brackets = true;
        } else if between_brackets && c == ']' {
            between_brackets = false;
        }
        if c != '%' || between_brackets {
            decoded.push(c);
            i += 1;
            continue;
        }
        let mut bytes = Vec::new();
        while let Some(byte) = escaped_byte(&chars, i) {
            bytes.push(byte);
            i += 3;
        }
        if bytes.is_empty() {
            // Not an escape: the parser lets none through, but a `%` is kept rather than lost.
            decoded.push(c);
            i += 1;
        } else {
            decoded.push_str(&String::from_utf8_lossy(&bytes));
        }
    }
    decoded
}

fn escaped_byte(chars: &[char], at: usize) -> Option<u8> {
    match chars.get(at..at + 3)? {
        ['%', high, low] => Some(u8::try_from(high.to_digit(16)? * 16 + low.to_digit(16)?).ok()?),
        _ => None,
    }
}

/// `URISyntaxException`; its reason is not part of any answer the rules give.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Malformed;

type Parsed<T> = Result<T, Malformed>;

/// `new URI(input)`.
pub(crate) fn parse(input: &str) -> Parsed<JavaUri> {
    let mut parser = Parser {
        input: input.chars().collect(),
        uri: JavaUri::default(),
        ipv6_byte_count: 0,
    };
    parser.parse()?;
    Ok(parser.uri)
}

// ---- Character classes: `URI.lowMask`/`highMask`, built from the same lists the JDK's comments give.

const fn low_mask(chars: &str) -> u64 {
    let bytes = chars.as_bytes();
    let mut mask = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] < 64 {
            mask |= 1 << bytes[i];
        }
        i += 1;
    }
    mask
}

const fn high_mask(chars: &str) -> u64 {
    let bytes = chars.as_bytes();
    let mut mask = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] >= 64 && bytes[i] < 128 {
            mask |= 1 << (bytes[i] - 64);
        }
        i += 1;
    }
    mask
}

/// A low/high pair: characters 1–63 and 64–127. Bit 0 of `low` means "escapes and visible
/// non-ASCII allowed" (`L_ESCAPED`), as in the JDK.
#[derive(Clone, Copy)]
struct Class {
    low: u64,
    high: u64,
}

impl Class {
    const fn of(chars: &str) -> Self {
        Self {
            low: low_mask(chars),
            high: high_mask(chars),
        }
    }

    const fn or(self, other: Self) -> Self {
        Self {
            low: self.low | other.low,
            high: self.high | other.high,
        }
    }

    const fn escapes(self) -> bool {
        self.low & ESCAPED.low != 0
    }

    /// `URI.match`: NUL and everything from U+0080 up never match.
    fn matches(self, c: char) -> bool {
        match u32::from(c) {
            0 => false,
            code @ 1..64 => self.low & (1 << code) != 0,
            code @ 64..128 => self.high & (1 << (code - 64)) != 0,
            _ => false,
        }
    }
}

const DIGIT: Class = Class::of("0123456789");
const ALPHA: Class = Class::of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");
const ALPHANUM: Class = ALPHA.or(DIGIT);
const HEX: Class = DIGIT.or(Class::of("ABCDEFabcdef"));
const MARK: Class = Class::of("-_.!~*'()");
const UNRESERVED: Class = ALPHANUM.or(MARK);
const RESERVED: Class = Class::of(";/?:@&=+$,[]");
const ESCAPED: Class = Class { low: 1, high: 0 };
const URIC: Class = RESERVED.or(UNRESERVED).or(ESCAPED);
const PCHAR: Class = UNRESERVED.or(ESCAPED).or(Class::of(":@&=+$,"));
const PATH: Class = PCHAR.or(Class::of(";/"));
const DASH: Class = Class::of("-");
const DOT: Class = Class::of(".");
const USERINFO: Class = UNRESERVED.or(ESCAPED).or(Class::of(";:&=+$,"));
const REG_NAME: Class = UNRESERVED.or(ESCAPED).or(Class::of("$,;:@&=+"));
const SERVER: Class = USERINFO.or(ALPHANUM).or(DASH).or(Class::of(".:@[]"));
const SERVER_PERCENT: Class = SERVER.or(Class::of("%"));
const SCHEME: Class = ALPHA.or(DIGIT).or(Class::of("+-."));
const SCOPE_ID: Class = ALPHANUM.or(Class::of("_."));

/// `Character.isSpaceChar`: the Zs, Zl and Zp categories — a fixed list, none outside the BMP.
fn is_space_char(c: char) -> bool {
    matches!(
        c,
        ' ' | '\u{00A0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200A}' | '\u{2028}' | '\u{2029}' | '\u{202F}' | '\u{205F}' | '\u{3000}'
    )
}

/// `Character.isISOControl`.
fn is_iso_control(c: char) -> bool {
    matches!(c, '\u{0000}'..='\u{001F}' | '\u{007F}'..='\u{009F}')
}

struct Parser {
    input: Vec<char>,
    uri: JavaUri,
    ipv6_byte_count: usize,
}

/// `new URI(String)` parses with `requireServerAuthority` false; the code below is written for that
/// case only, which is the one `RepositoryUrl` uses.
impl Parser {
    fn substring(&self, start: usize, end: usize) -> String {
        self.input[start..end].iter().collect()
    }

    fn at(&self, start: usize, end: usize, c: char) -> bool {
        start < end && self.input[start] == c
    }

    fn at_str(&self, start: usize, end: usize, s: &str) -> bool {
        let wanted: Vec<char> = s.chars().collect();
        end.checked_sub(start)
            .is_some_and(|room| wanted.len() <= room)
            && self.input[start..start + wanted.len()] == wanted[..]
    }

    /// `scan(start, end, c)`.
    fn scan_char(&self, start: usize, end: usize, c: char) -> usize {
        if self.at(start, end, c) {
            start + 1
        } else {
            start
        }
    }

    /// `scan(start, end, err, stop)`: `None` where the JDK answers -1, on a character of `err`.
    fn scan_until(&self, start: usize, end: usize, err: &str, stop: &str) -> Option<usize> {
        let mut p = start;
        while p < end {
            let c = self.input[p];
            if err.contains(c) {
                return None;
            }
            if stop.contains(c) {
                break;
            }
            p += 1;
        }
        Some(p)
    }

    /// `scan(start, end, stop)`.
    fn scan_to(&self, start: usize, end: usize, stop: &str) -> usize {
        let mut p = start;
        while p < end && !stop.contains(self.input[p]) {
            p += 1;
        }
        p
    }

    /// `scanEscape`: a `%XX` triple, or a visible non-ASCII character; a malformed `%` throws.
    fn scan_escape(&self, start: usize, end: usize, first: char) -> Parsed<usize> {
        if first == '%' {
            if start + 3 <= end
                && HEX.matches(self.input[start + 1])
                && HEX.matches(self.input[start + 2])
            {
                return Ok(start + 3);
            }
            return Err(Malformed);
        }
        if u32::from(first) > 128 && !is_space_char(first) && !is_iso_control(first) {
            return Ok(start + 1);
        }
        Ok(start)
    }

    /// `scan(start, end, lowMask, highMask)`.
    fn scan_class(&self, start: usize, end: usize, class: Class) -> Parsed<usize> {
        let mut p = start;
        while p < end {
            let c = self.input[p];
            if class.matches(c) {
                p += 1;
                continue;
            }
            if class.escapes() {
                let q = self.scan_escape(p, end, c)?;
                if q > p {
                    p = q;
                    continue;
                }
            }
            break;
        }
        Ok(p)
    }

    fn check_chars(&self, start: usize, end: usize, class: Class) -> Parsed<()> {
        if self.scan_class(start, end, class)? < end {
            return Err(Malformed);
        }
        Ok(())
    }

    /// `[<scheme>:]<scheme-specific-part>[#<fragment>]`
    fn parse(&mut self) -> Parsed<()> {
        let n = self.input.len();
        let mut p = match self.scan_until(0, n, "/?#", ":") {
            Some(colon) if self.at(colon, n, ':') => {
                if colon == 0 {
                    return Err(Malformed);
                }
                self.check_chars(0, 1, ALPHA)?;
                self.check_chars(1, colon, SCHEME)?;
                self.uri.scheme = Some(self.substring(0, colon));
                let p = colon + 1;
                if self.at(p, n, '/') {
                    self.parse_hierarchical(p, n)?
                } else {
                    // Opaque: no path, no host.
                    let q = self.scan_to(p, n, "#");
                    if q <= p {
                        return Err(Malformed);
                    }
                    self.check_chars(p, q, URIC)?;
                    q
                }
            }
            _ => self.parse_hierarchical(0, n)?,
        };
        if self.at(p, n, '#') {
            self.check_chars(p + 1, n, URIC)?;
            p = n;
        }
        if p < n {
            return Err(Malformed);
        }
        Ok(())
    }

    /// `[//authority]<path>[?<query>]`, an empty authority allowed before a path.
    fn parse_hierarchical(&mut self, start: usize, n: usize) -> Parsed<usize> {
        let mut p = start;
        if self.at(p, n, '/') && self.at(p + 1, n, '/') {
            p += 2;
            let q = self.scan_to(p, n, "/?#");
            if q > p {
                p = self.parse_authority(p, q)?;
            } else if q >= n {
                return Err(Malformed);
            }
        }
        let q = self.scan_to(p, n, "?#");
        self.check_chars(p, q, PATH)?;
        self.uri.raw_path = Some(self.substring(p, q));
        p = q;
        if self.at(p, n, '?') {
            p += 1;
            let q = self.scan_to(p, n, "#");
            self.check_chars(p, q, URIC)?;
            p = q;
        }
        Ok(p)
    }

    /// `authority = server | reg_name`: a server if the whole authority parses as one, otherwise a
    /// registry name (no host), otherwise malformed.
    fn parse_authority(&mut self, start: usize, n: usize) -> Parsed<usize> {
        let p = start;
        // The JDK's test for "contains a literal IPv6 address" is true unless `]` comes first.
        let server_chars = if self.scan_to(p, n, "]") > p {
            self.scan_class(p, n, SERVER_PERCENT)? == n
        } else {
            self.scan_class(p, n, SERVER)? == n
        };
        let reg_chars = self.scan_class(p, n, REG_NAME)? == n;
        if reg_chars && !server_chars {
            self.uri.raw_authority = Some(self.substring(p, n));
            return Ok(n);
        }
        let skip_parse_exception = reg_chars;
        let mut q = p;
        let mut failure = None;
        if server_chars {
            match self.parse_server(p, n, skip_parse_exception) {
                Ok(end) if end == n => q = end,
                // A server prefix followed by more: a registry name when one is allowed, otherwise
                // the "end of authority" failure, which the JDK throws and catches like any other.
                // (The reset on the first arm is the JDK's and changes no answer — a host is only
                // read when the end or a `:` follows it, and the port runs to the end — so a
                // mutation of it survives; the reset on the second arm is the one tests pin.)
                Ok(_) if skip_parse_exception => self.reset_server(),
                Ok(_) | Err(Malformed) => {
                    self.reset_server();
                    failure = Some(Malformed);
                }
            }
        }
        if q < n && !reg_chars {
            return Err(failure.unwrap_or(Malformed));
        }
        self.uri.raw_authority = Some(self.substring(p, n));
        Ok(n)
    }

    fn reset_server(&mut self) {
        self.uri.host = None;
        self.uri.port = None;
    }

    /// `[<userinfo>@]<host>[:<port>]`
    fn parse_server(
        &mut self,
        start: usize,
        n: usize,
        skip_parse_exception: bool,
    ) -> Parsed<usize> {
        let mut p = start;
        if let Some(q) = self.scan_until(p, n, "/?#", "@")
            && self.at(q, n, '@')
        {
            self.check_chars(p, q, USERINFO)?;
            p = q + 1;
        }

        if self.at(p, n, '[') {
            p += 1;
            match self.scan_until(p, n, "/?#", "]") {
                Some(q) if q > p && self.at(q, n, ']') => {
                    let r = self.scan_to(p, q, "%");
                    if r > p {
                        self.parse_ipv6_reference(p, r)?;
                        if r + 1 == q {
                            return Err(Malformed);
                        }
                        // With no `%`, r + 1 is past q and this checks nothing, as in the JDK.
                        if r + 1 < q {
                            self.check_chars(r + 1, q, SCOPE_ID)?;
                        }
                    } else {
                        self.parse_ipv6_reference(p, q)?;
                    }
                    self.uri.host = Some(self.substring(p - 1, q + 1));
                    p = q + 1;
                }
                _ => return Err(Malformed),
            }
        } else {
            p = match self.parse_ipv4_address(p, n) {
                Some(q) => q,
                None => self.parse_hostname(p, n, skip_parse_exception)?,
            };
        }

        if self.at(p, n, ':') {
            p += 1;
            let q = self.scan_to(p, n, "/");
            if q > p {
                self.check_chars(p, q, DIGIT)?;
                let digits = self.substring(p, q);
                let port = digits.parse::<i32>().map_err(|_| Malformed)?;
                self.uri.port = u32::try_from(port).ok();
                p = q;
            }
        } else if p < n && skip_parse_exception {
            return Ok(p);
        }
        if p < n {
            return Err(Malformed);
        }
        Ok(p)
    }

    /// `scanByte`: up to three significant digits whose value fits a byte.
    fn scan_byte(&self, start: usize, n: usize) -> Parsed<usize> {
        let q = self.scan_class(start, n, DIGIT)?;
        if q <= start {
            return Ok(q);
        }
        let mut i = start;
        while self.scan_char(i, q, '0') > i {
            i += 1;
        }
        let significant = q - i;
        if significant < 3 {
            return Ok(q);
        }
        if significant > 3 {
            return Ok(start);
        }
        let value: u32 = self.substring(start, q).parse().map_err(|_| Malformed)?;
        Ok(if value > 255 { start } else { q })
    }

    /// `scanIPv4Address`: `None` for the JDK's -1.
    fn scan_ipv4_address(&self, start: usize, n: usize, strict: bool) -> Parsed<Option<usize>> {
        let m = self.scan_class(start, n, DIGIT.or(DOT))?;
        if m <= start || (strict && m != n) {
            return Ok(None);
        }
        let mut p = start;
        // byte . byte . byte . byte, each step stopping the read at its first failure.
        'read: {
            for step in 0..7 {
                let q = if step % 2 == 0 {
                    self.scan_byte(p, m)?
                } else {
                    self.scan_char(p, m, '.')
                };
                if q <= p {
                    break 'read;
                }
                p = q;
            }
            if p < m {
                break 'read;
            }
            return Ok(Some(p));
        }
        if strict {
            return Err(Malformed);
        }
        Ok(None)
    }

    fn take_ipv4_address(&self, start: usize, n: usize) -> Parsed<usize> {
        match self.scan_ipv4_address(start, n, true)? {
            Some(p) if p > start => Ok(p),
            _ => Err(Malformed),
        }
    }

    /// `parseIPv4Address`: an IPv4 address, followed by nothing or by `:`.
    fn parse_ipv4_address(&mut self, start: usize, n: usize) -> Option<usize> {
        let p = self.scan_ipv4_address(start, n, false).ok()??;
        if p > start && p < n && self.input[p] != ':' {
            return None;
        }
        if p > start {
            self.uri.host = Some(self.substring(start, p));
        }
        Some(p)
    }

    /// `hostname = domainlabel [ "." ] | 1*( domainlabel "." ) toplabel [ "." ]`
    fn parse_hostname(
        &mut self,
        start: usize,
        n: usize,
        skip_parse_exception: bool,
    ) -> Parsed<usize> {
        let mut p = start;
        let mut last_label = None;
        loop {
            let q = self.scan_class(p, n, ALPHANUM)?;
            if q <= p {
                break;
            }
            last_label = Some(p);
            p = q;
            let q = self.scan_class(p, n, ALPHANUM.or(DASH))?;
            if q > p {
                if self.input[q - 1] == '-' {
                    return Err(Malformed);
                }
                p = q;
            }
            let q = self.scan_char(p, n, '.');
            if q <= p {
                break;
            }
            p = q;
            if p >= n {
                break;
            }
        }
        if p < n && !self.at(p, n, ':') {
            if skip_parse_exception {
                return Ok(p);
            }
            return Err(Malformed);
        }
        let Some(label) = last_label else {
            return Err(Malformed);
        };
        // A qualified name's rightmost label starts with a letter.
        if label > start && !ALPHA.matches(self.input[label]) {
            return Err(Malformed);
        }
        self.uri.host = Some(self.substring(start, p));
        Ok(p)
    }

    /// RFC 2373's grammar, revised by the JDK to allow `::12.34.56.78`; sixteen bytes exactly
    /// without `::`, fewer with it.
    fn parse_ipv6_reference(&mut self, start: usize, n: usize) -> Parsed<usize> {
        let mut p = start;
        let mut compressed = false;
        match self.scan_hex_seq(p, n)? {
            Some(q) if q > p => {
                p = q;
                if self.at_str(p, n, "::") {
                    compressed = true;
                    p = self.scan_hex_post(p + 2, n)?;
                } else if self.at(p, n, ':') {
                    p = self.take_ipv4_address(p + 1, n)?;
                    self.ipv6_byte_count += 4;
                }
            }
            _ => {
                if self.at_str(p, n, "::") {
                    compressed = true;
                    p = self.scan_hex_post(p + 2, n)?;
                }
            }
        }
        if p < n
            || self.ipv6_byte_count > 16
            || (!compressed && self.ipv6_byte_count < 16)
            || (compressed && self.ipv6_byte_count == 16)
        {
            return Err(Malformed);
        }
        Ok(p)
    }

    fn scan_hex_post(&mut self, start: usize, n: usize) -> Parsed<usize> {
        if start == n {
            return Ok(start);
        }
        let mut p = start;
        match self.scan_hex_seq(p, n)? {
            Some(q) if q > p => {
                p = q;
                if self.at(p, n, ':') {
                    p = self.take_ipv4_address(p + 1, n)?;
                    self.ipv6_byte_count += 4;
                }
            }
            _ => {
                p = self.take_ipv4_address(p, n)?;
                self.ipv6_byte_count += 4;
            }
        }
        Ok(p)
    }

    /// `scanHexSeq`: `None` for the JDK's -1, where no group (or an IPv4's first part) starts.
    fn scan_hex_seq(&mut self, start: usize, n: usize) -> Parsed<Option<usize>> {
        let q = self.scan_class(start, n, HEX)?;
        if q <= start || self.at(q, n, '.') {
            return Ok(None);
        }
        if q > start + 4 {
            return Err(Malformed);
        }
        self.ipv6_byte_count += 2;
        let mut p = q;
        while p < n {
            if !self.at(p, n, ':') || self.at(p + 1, n, ':') {
                break;
            }
            p += 1;
            let q = self.scan_class(p, n, HEX)?;
            if q <= p {
                return Err(Malformed);
            }
            if self.at(q, n, '.') {
                p -= 1;
                break;
            }
            if q > p + 4 {
                return Err(Malformed);
            }
            self.ipv6_byte_count += 2;
            p = q;
        }
        Ok(Some(p))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The masks the JDK writes as constants, to be sure the lists above say the same.
    #[test]
    fn classes_are_the_jdk_masks() {
        assert_eq!(DIGIT.low, 0x03FF_0000_0000_0000);
        assert_eq!(HEX.high, 0x7E_0000_007E);
        assert_eq!(
            (MARK.low, MARK.high),
            (0x6782_0000_0000, 0x4000_0000_8000_0000)
        );
        assert_eq!(
            (RESERVED.low, RESERVED.high),
            (0xAC00_9850_0000_0000, 0x2800_0001)
        );
        assert_eq!(
            (Class::of(":@&=+$,").low, Class::of(":@&=+$,").high),
            (0x2400_1850_0000_0000, 0x1)
        );
        assert_eq!(Class::of(";/").low, 0x0800_8000_0000_0000);
        assert_eq!(Class::of(";:&=+$,").low, 0x2C00_1850_0000_0000);
        assert_eq!(Class::of(".:@[]").low, 0x0400_4000_0000_0000);
        assert_eq!(Class::of(".:@[]").high, 0x2800_0001);
        assert_eq!(Class::of("%").low, 0x20_0000_0000);
        assert_eq!(Class::of("+-.").low, 0x6800_0000_0000);
        assert_eq!(Class::of("_.").high, 0x8000_0000);
    }

    fn read(url: &str) -> JavaUri {
        parse(url).unwrap_or_else(|_| panic!("{url} parses"))
    }

    #[test]
    fn a_server_authority_has_a_host_and_a_port() {
        let uri = read("https://user:t@gitlab.internal:8443/org/p.git");
        assert_eq!(uri.scheme.as_deref(), Some("https"));
        assert_eq!(uri.host.as_deref(), Some("gitlab.internal"));
        assert_eq!(uri.port, Some(8443));
        assert_eq!(uri.raw_path.as_deref(), Some("/org/p.git"));
        assert_eq!(read("https://[::1]:22/x").host.as_deref(), Some("[::1]"));
        assert_eq!(
            read("https://host.:/x").host.as_deref(),
            Some("host."),
            "empty port"
        );
    }

    #[test]
    fn a_registry_authority_has_no_host() {
        for url in [
            "https://git_lab.example/x",
            "https://b\u{fc}cher.example/x",
            "https://example.123/x",
            "https://exa-.com/x",
            "https://h:99999999999/x",
            "https://h:1:2/x",
        ] {
            assert_eq!(read(url).host, None, "{url}");
        }
    }

    #[test]
    fn what_the_jdk_refuses() {
        for url in [
            "https://github.com/a b",
            "https://github.com/a%zz",
            "https://github.com/a\u{a0}b",
            "https://[::1/x",
            "https://[1::2::3]/x",
            "https://[fe80::1%]/x",
            "https://h\\@e/x",
            ":x",
            "1https://h/",
            "mailto:",
            "https://",
        ] {
            assert_eq!(parse(url), Err(Malformed), "{url}");
        }
    }

    #[test]
    fn the_authority_is_read_whatever_its_kind() {
        assert_eq!(
            read("http://docker_proxy:2375/x").authority().as_deref(),
            Some("docker_proxy:2375")
        );
        assert_eq!(
            read("https://u@h.example:8443/x").authority().as_deref(),
            Some("u@h.example:8443")
        );
        assert_eq!(
            read("https://a%2eb%C3%A9%FF/x").authority().as_deref(),
            Some("a.b\u{e9}\u{fffd}")
        );
        assert_eq!(
            read("https://[fe80::1%25eth0]/x").authority().as_deref(),
            Some("[fe80::1%25eth0]"),
            "a zone between brackets is not decoded"
        );
        assert_eq!(read("file:///etc/passwd").authority(), None);
    }

    #[test]
    fn an_opaque_uri_has_no_path() {
        let uri = read("mailto:someone@example.com");
        assert_eq!(uri.scheme.as_deref(), Some("mailto"));
        assert_eq!((uri.host, uri.raw_path), (None, None));
    }
}
