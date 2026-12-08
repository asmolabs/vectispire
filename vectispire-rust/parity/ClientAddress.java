// Golden values for the client's address behind trusted proxies, and for the sign-in throttle's keys — from the
// JVM's own InetAddress.ofLiteral, InetAddress.getByName, Integer.parseInt, java.text.Normalizer, String case
// rules and SHA-256. The logic is copied from vectispire-common's AddressLiterals.of and ClientBuckets.of, from
// vectispire-core's TrustedProxies (parse, matches, clientAddress) and LoginThrottle (userKey, accountKey,
// fromClient, knownClientKey, clientKey, secondFactorKey) and AuthService.isKnownClient's key for a name no
// account holds; and from Spring Security 7.1's IpInetAddressMatcher and InetAddressParser (what
// `new IpAddressMatcher(entry)` runs), whose copy below was checked once against the real
// spring-security-core-7.1.1 jar on the same inputs. JDK only, no classpath.
//
// Each section prints Rust tuples to paste into crates/vectispire-domain/tests/java_parity_client_address.rs.
// Regenerate: java -Duser.language=en -Duser.country=US vectispire-rust/parity/ClientAddress.java
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.Normalizer;
import java.util.*;
import java.util.regex.Pattern;

public class ClientAddress {

    public static void main(String[] args) throws Exception {
        literals();
        buckets();
        settings();
        matches();
        clients();
        throttleKeys();
    }

    // ---- AddressLiterals.of -----------------------------------------------------------------------------------

    static Optional<String> literalOf(String hop) {
        if (hop == null) return Optional.empty();
        String value = hop.trim();
        if (value.startsWith("[")) {
            int close = value.indexOf(']');
            if (close < 0) return Optional.empty();
            String rest = value.substring(close + 1);
            if (!rest.isEmpty() && !isPort(rest)) return Optional.empty();
            String inner = value.substring(1, close);
            return inner.contains(":") ? literal(inner).map(parsed -> inner) : Optional.empty();
        }
        int colon = value.indexOf(':');
        if (colon >= 0 && colon == value.lastIndexOf(':')) {
            String host = value.substring(0, colon);
            return isPort(value.substring(colon)) && literal(host).filter(Inet4Address.class::isInstance).isPresent()
                    ? Optional.of(host)
                    : Optional.empty();
        }
        return literal(value).map(parsed -> value);
    }

    static boolean isPort(String suffix) {
        if (suffix.length() < 2 || suffix.length() > 6 || suffix.charAt(0) != ':') return false;
        for (int i = 1; i < suffix.length(); i++) {
            char c = suffix.charAt(i);
            if (c < '0' || c > '9') return false;
        }
        return true;
    }

    static Optional<InetAddress> literal(String text) {
        if (text.isEmpty()) return Optional.empty();
        try {
            return Optional.of(InetAddress.ofLiteral(text));
        } catch (IllegalArgumentException notALiteral) {
            return Optional.empty();
        }
    }

    static final String[] HOPS = {
        "198.51.100.7", " 198.51.100.7:51234 ", "1.2.3", "1", "1.2", "010.0.0.1", "0001.2.3.4", "1.2.999",
        "1.2.65536", "4294967295", "4294967296", "1.2.3.256", "0x7f.0.0.1", "1..3.4", "1.2.3.", "+1.2.3.4",
        "00000000000000001.2.3.4", "١.2.3.4", "1.2.3.4.5", "198.51.100.7:", "198.51.100.7:port",
        "198.51.100.7:1234567", "198.51.100.7:0", "198.51.100.7:99999", "1.2.3:80", "[198.51.100.7]:80",
        "[2001:db8::7]:51234", "[2001:db8::7]", "[2001:db8::7]junk", "[2001:db8::7", "2001:db8::7", "2001:DB8::7",
        "2001:db8:0:0:1:2:3:8080", "2001:db8::1:8080", "::1", "::", "::ffff:1.2.3.4", "::FFFF:1.2.3.4",
        "::ffff:01.2.3.4", "::ffff:102:304", "::1.2.3.4", "1::1.2.3.4", "1:2:3:4:5:6:1.2.3.4",
        "1:2:3:4:5:6:7:1.2.3.4", "::1.2.3", "::ffff:1.2.3.256", "0001::1", "00001::1", "10000::1", "1::2::3",
        "1:2:3:4:5:6:7::", "1:2:3:4:5:6:7:8::", "::1:2:3:4:5:6:7", ":1::", "1:::2", "fe80::1%1", "fe80::1%eth0",
        "fe80::1%", "[fe80::1%1]:80", "::ffff:1.2.3.4%1", "unknown", "_hidden", "example.org", "example.org:443",
        "", "   ", "1.2.3.4\t"
    };

    static void literals() {
        System.out.println("// LITERAL: (hop, AddressLiterals.of)");
        for (String hop : HOPS) {
            System.out.println("(" + q(hop) + ", " + opt(literalOf(hop)) + "),");
        }
    }

    // ---- ClientBuckets.of -------------------------------------------------------------------------------------

    static String bucketOf(String address) {
        if (address == null || address.isBlank()) return String.valueOf(address);
        Optional<String> literal = literalOf(address);
        if (literal.isEmpty()) return address;
        InetAddress parsed = InetAddress.ofLiteral(literal.get());
        if (!(parsed instanceof Inet6Address)) return parsed.getHostAddress();
        byte[] prefix = Arrays.copyOf(parsed.getAddress(), 8);
        return HexFormat.of().formatHex(prefix) + "::/64";
    }

    static void buckets() {
        System.out.println("// BUCKET: (address, ClientBuckets.of)");
        for (String hop : HOPS) {
            if (hop.isBlank()) continue;
            System.out.println("(" + q(hop) + ", " + q(bucketOf(hop)) + "),");
        }
    }

    // ---- Spring Security 7.1: InetAddressParser and IpInetAddressMatcher -------------------------------------------

    static final Pattern IPV4 = Pattern.compile("^\\d{1,3}(?:\\.\\d{1,3}){0,3}(?:/\\d{1,2})?$");

    static boolean isIpAddress(String ipAddress) {
        if (ipAddress == null || ipAddress.isBlank()) return false;
        return IPV4.matcher(ipAddress).matches()
                || ipAddress.charAt(0) == '['
                || ipAddress.charAt(0) == ':'
                || (Character.digit(ipAddress.charAt(0), 16) != -1 && ipAddress.indexOf(':') > 0);
    }

    static InetAddress parseAddress(String address) {
        if (!isIpAddress(address)) {
            throw new IllegalArgumentException("ipAddress " + address + " doesn't look like an IP Address. Is it a host name?");
        }
        try {
            return InetAddress.getByName(address);
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("Failed to parse address '" + address + "'", e);
        }
    }

    record Matcher(InetAddress required, int bits) {
        static Matcher of(String ipAddress) {
            if (ipAddress == null || ipAddress.isBlank()) throw new IllegalArgumentException("ipAddress cannot be empty");
            int bits = -1;
            String address = ipAddress;
            if (ipAddress.indexOf('/') > 0) {
                int slash = ipAddress.indexOf('/');
                address = ipAddress.substring(0, slash);
                bits = Integer.parseInt(ipAddress.substring(slash + 1));
            }
            InetAddress required = parseAddress(address);
            if (required.getAddress().length * 8 < bits) {
                throw new IllegalArgumentException("IP address " + address + " is too short for bitmask of length " + bits);
            }
            return new Matcher(required, bits);
        }

        boolean matches(String address) {
            InetAddress remote = parseAddress(address);
            if (bits < 0) return remote.equals(required);
            byte[] remAddr = remote.getAddress();
            byte[] reqAddr = required.getAddress();
            int nMaskFullBytes = bits / 8;
            byte finalByte = (byte) (0xFF00 >> (bits & 0x07));
            for (int i = 0; i < nMaskFullBytes; i++) {
                if (remAddr[i] != reqAddr[i]) return false;
            }
            if (finalByte != 0) return (remAddr[nMaskFullBytes] & finalByte) == (reqAddr[nMaskFullBytes] & finalByte);
            return true;
        }
    }

    // ---- TrustedProxies ---------------------------------------------------------------------------------------

    static List<Matcher> parse(String configured) {
        if (configured == null || configured.isBlank()) return List.of();
        return Arrays.stream(configured.split(",")).map(String::trim).filter(e -> !e.isEmpty()).map(Matcher::of).toList();
    }

    static boolean matchesAny(List<Matcher> matchers, String literal) {
        for (Matcher matcher : matchers) {
            try {
                if (matcher.matches(literal)) return true;
            } catch (IllegalArgumentException malformed) {
                return false;
            }
        }
        return false;
    }

    static boolean isTrusted(List<Matcher> matchers, String address) {
        return literalOf(address).map(l -> matchesAny(matchers, l)).orElse(false);
    }

    static String clientAddress(List<Matcher> matchers, String remote, String... lines) {
        String peer = literalOf(remote).orElse(remote);
        if (!isTrusted(matchers, peer)) return peer;
        List<String> hops = new ArrayList<>();
        for (String line : lines) {
            for (String entry : line.split(",")) {
                String hop = entry.trim();
                if (!hop.isEmpty()) hops.add(hop);
            }
        }
        String nearestTrusted = peer;
        for (int i = hops.size() - 1; i >= 0; i--) {
            Optional<String> hop = literalOf(hops.get(i));
            if (hop.isEmpty()) return nearestTrusted;
            if (!matchesAny(matchers, hop.get())) return hop.get();
            nearestTrusted = hop.get();
        }
        return peer;
    }

    static void settings() {
        System.out.println("// SETTING: (VECTISPIRE_TRUSTED_PROXIES, accepted)");
        String[] settings = {
            "", "  ", ",", " , ,", "10.0.0.0/8", " 10.0.0.0/8 , fd00::/8 ", "10.0.0.0/32", "10.0.0.0/0", "10.0.0.0/33",
            "10.0.0.0/-1", "10.0.0.0/-0", "10.0.0.0/+8", "10.0.0.0/08", "10.0.0.0/", "10.0.0.0/ 8", "10.0.0.0/8/9",
            "10.0.0.0/2147483648", "10.0.0.0/٨", "/8", "10.0.0.1", "10.0.0", "10", "1.2.999", "010.0.0.1",
            "0001.2.3.4", "999.1.1.1", "localhost", "example.org", "abc", "a:b", "1.2.3.4.5", "1.2.3.4:80",
            "fd00::/8", "fd00::/128", "fd00::/129", "[fd00::1]", "[fd00::]/8", "[1.2.3.4]", "[fd00::1", "::1",
            "::ffff:10.0.0.0/8", "::ffff:10.0.0.0/32", "::ffff:10.0.0.0/33", "::10.0.0.1", "fe80::1%1",
            "fe80::1%1/64", "10.0.0.0/8, localhost", "10.0.0.0/8,,192.168.0.0/16"
        };
        for (String setting : settings) {
            boolean accepted;
            try {
                parse(setting);
                accepted = true;
            } catch (IllegalArgumentException refused) {
                accepted = false;
            }
            System.out.println("(" + q(setting) + ", " + accepted + "),");
        }
    }

    static void matches() {
        System.out.println("// TRUSTED: (VECTISPIRE_TRUSTED_PROXIES, address, isTrusted)");
        String[][] cases = {
            {"10.0.0.0/8", "10.1.2.3"}, {"10.0.0.0/8", "11.0.0.1"}, {"10.0.0.0/12", "10.15.0.1"},
            {"10.0.0.0/12", "10.16.0.1"}, {"10.0.0.1", "10.0.0.1"}, {"10.0.0.1", "10.0.0.2"},
            {"10.0.0.0/-1", "10.0.0.0"}, {"10.0.0.0/-1", "10.0.0.1"}, {"10.0.0.0/0", "1.2.3.4"},
            {"10.0.0.0/8", "::ffff:10.1.2.3"}, {"10.0.0.1", "::ffff:10.0.0.1"}, {"::ffff:10.0.0.0/8", "10.9.9.9"},
            {"fd00::/8", "fd12::1"}, {"fd00::/8", "fe00::1"}, {"fd00::/7", "fc00::1"}, {"::1", "0:0:0:0:0:0:0:1"},
            {"fe80::1%1/64", "fe80::2"}, {"fe80::1%1", "fe80::1"}, {"10.0.0.0/8", "10.1.2.3:80"},
            {"10.0.0.0/8", "[::ffff:10.1.2.3]:80"}, {"10.0.0.0/8", "010.0.0.1"}, {"10.0.0.0/8", "10.1"},
            {"10.0.0.0/8", "4294967295"}, {"1.0.0.2/32", "1.2"}, {"10.0.0.0/8", "not-an-address"},
            {"10.0.0.0/8", "10.1.2.3:abc"}, {"", "10.0.0.1"},
        };
        for (String[] c : cases) {
            System.out.println("(" + q(c[0]) + ", " + q(c[1]) + ", " + isTrusted(parse(c[0]), c[1]) + "),");
        }
        // Spring compares an address's bytes with a range of the other family by the prefix's bytes alone (and
        // indexes past an IPv4 address's four for a long IPv6 prefix): kept here to show the difference.
        System.out.println("// ACROSS_FAMILIES: (VECTISPIRE_TRUSTED_PROXIES, address, Spring's answer)");
        String[][] across = {{"fd00::/8", "253.1.2.3"}, {"10.0.0.0/8", "a00::1"}, {"10.0.0.0/0", "::1"}};
        for (String[] c : across) {
            System.out.println("(" + q(c[0]) + ", " + q(c[1]) + ", " + isTrusted(parse(c[0]), c[1]) + "),");
        }
    }

    static void clients() {
        System.out.println("// CLIENT: (VECTISPIRE_TRUSTED_PROXIES, peer, X-Forwarded-For lines, client)");
        Object[][] cases = {
            {"", "203.0.113.9", new String[]{"1.2.3.4"}},
            {"10.0.0.0/8", "203.0.113.9", new String[]{"1.2.3.4"}},
            {"10.0.0.0/8", "10.0.0.1", new String[]{}},
            {"10.0.0.0/8", "10.0.0.1", new String[]{"198.51.100.7, 10.0.0.2"}},
            {"10.0.0.0/8", "10.0.0.1", new String[]{"1.2.3.4", "198.51.100.7"}},
            {"10.0.0.0/8", "10.0.0.1", new String[]{"1.2.3.4, 5.6.7.8", "198.51.100.7, 10.0.0.2"}},
            {"10.0.0.0/8", "10.0.0.1", new String[]{"198.51.100.7:51234"}},
            {"10.0.0.0/8", "10.0.0.1", new String[]{"198.51.100.7:51234, 10.0.0.2:443"}},
            {"10.0.0.0/8, fd00::/8", "10.0.0.1", new String[]{"[2001:db8::7]:51234, [fd00::2]:443"}},
            {"10.0.0.0/8", "10.0.0.1", new String[]{"2001:db8::1:8080"}},
            {"10.0.0.0/8", "10.0.0.1", new String[]{"unknown"}},
            {"10.0.0.0/8", "10.0.0.1", new String[]{"198.51.100.7, _hidden, 10.0.0.2"}},
            {"10.0.0.0/8", "10.0.0.1", new String[]{"10.0.0.5, 10.0.0.2"}},
            {"10.0.0.0/8", "10.0.0.1", new String[]{" , ,198.51.100.7,, "}},
            {"10.0.0.0/8", "10.0.0.1", new String[]{"1.2.3"}},
            {"10.0.0.0/8", "10.0.0.1", new String[]{"4294967295"}},
            {"10.0.0.0/8", "10.0.0.1", new String[]{"2001:DB8::7"}},
            {"127.0.0.1", "127.0.0.1", new String[]{"203.0.113.50"}},
            {"127.0.0.1", "127.0.0.1", new String[]{"198.51.100.66", "203.0.113.50:51234"}},
            {"10.0.0.0/8", "::ffff:10.0.0.1", new String[]{"198.51.100.7"}},
        };
        for (Object[] c : cases) {
            String[] lines = (String[]) c[2];
            StringBuilder list = new StringBuilder("&[");
            for (int i = 0; i < lines.length; i++) list.append(i == 0 ? "" : ", ").append(q(lines[i]));
            list.append("]");
            System.out.println("(" + q((String) c[0]) + ", " + q((String) c[1]) + ", " + list + ", "
                    + q(clientAddress(parse((String) c[0]), (String) c[1], lines)) + "),");
        }
    }

    // ---- LoginThrottle's keys ---------------------------------------------------------------------------------

    static final Map<Integer, String> COLLATION_LETTERS = Map.of(
            (int) 'æ', "ae", (int) 'œ', "oe", (int) 'ø', "o", (int) 'ł', "l", (int) 'đ', "d",
            (int) 'ð', "d", (int) 'ħ', "h", (int) 'ŀ', "l", (int) '·', "");

    static String userKey(String username) {
        String folded = Normalizer.normalize(username.trim(), Normalizer.Form.NFKD).replaceAll("\\p{M}", "");
        String lower = folded.toUpperCase(Locale.ROOT).toLowerCase(Locale.ROOT);
        StringBuilder key = new StringBuilder(lower.length());
        lower.codePoints().forEach(c -> key.append(COLLATION_LETTERS.getOrDefault(c, Character.toString(c))));
        return "login:user:" + key;
    }

    static String accountKey(long id) {
        return "login:account:" + id;
    }

    static String fromClient(String key, String clientId) throws Exception {
        return "login:from-client:" + fields(key, bucketOf(clientId));
    }

    static String knownClientKey(long id, String clientId) throws Exception {
        return fields("login:known-client", Long.toString(id), bucketOf(clientId));
    }

    static void throttleKeys() throws Exception {
        System.out.println("// USER_KEY: (typed, userKey)");
        for (String name : new String[]{"alice", "Alice", "  Alice  ", "ÀLICE", "jeßica", "JEẞICA", "Łukasz", "Søren",
                "Æsir", "œuvre", "Đorđe", "ħal", "l·l", "ﬁona", "Ǆemal", "ΣΊΣΥΦΟΣ", "İstanbul", "áb", "ali­ce",
                "x​y", "名前", "", "\t bob \u0001"}) {
            System.out.println("(" + q(name) + ", " + q(userKey(name)) + "),");
        }
        System.out.println("// COUNTER_KEYS: (account, client, account from client, typed from client, client, known client, second factor)");
        for (String client : new String[]{"203.0.113.9", "2001:db8:1:2:3:4:5:6", "unknown"}) {
            System.out.println("(42, " + q(client) + ", " + q(fromClient(accountKey(42), client)) + ", "
                    + q(fromClient(userKey("Alice"), client)) + ", " + q("login:client:" + bucketOf(client)) + ", "
                    + q(knownClientKey(42, client)) + ", " + q("login:mfa:" + 42) + "),");
        }
        System.out.println("// NO_ACCOUNT_KEY: (typed, client, key)");
        System.out.println("(\"ghost\", \"203.0.113.9\", " + q(fields("login:no-account", "ghost", "203.0.113.9")) + "),");
    }

    // ---- helpers ----------------------------------------------------------------------------------------------

    static String fields(String... fields) throws Exception {
        StringBuilder joined = new StringBuilder();
        for (int i = 0; i < fields.length; i++) {
            if (i > 0) joined.append('\0');
            joined.append(fields[i] == null ? "" : fields[i]);
        }
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(joined.toString().getBytes(StandardCharsets.UTF_8)));
    }

    static String opt(Optional<String> value) {
        return value.map(v -> "Some(" + q(v) + ")").orElse("None");
    }

    static String q(String s) {
        StringBuilder out = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20 || c > 0x7e) out.append(String.format("\\u{%x}", (int) c));
                    else out.append(c);
                }
            }
        }
        return out.append('"').toString();
    }
}
