// Golden values for the integrations that call in — the tracker webhook and the published badge — from the
// JVM's own HMAC-SHA256, SHA-256, UTF-8 and ISO-8859-1 decoders, Math.exp/Math.round, String case rules and
// InetAddress. The logic is copied from vectispire-common's WebhookAuthenticity.hmacSha256Hex, Sessions.hashOf,
// CandidateScore.of (Weights.PROPOSED), SecurityGrade, SvgBadgeGenerator.generateBadge, LicenseRiskCategory.classify,
// LicensePolicy.isCompliant, BoundedText.clip and ClientBuckets.of; and from Spring's StringHttpMessageConverter,
// which hands the controller `new String(bytes, charset)`. JDK only, no classpath.
//
// Each section prints Rust tuples to paste into crates/vectispire-domain/tests/java_parity_inbound.rs.
// Regenerate: java vectispire-rust/parity/Inbound.java
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public class Inbound {

    public static void main(String[] args) throws Exception {
        hmacs();
        deliveryHashes();
        scores();
        badges();
        classifications();
        compliance();
        clips();
        buckets();
        ignoringCase();
    }

    static String q(String s) {
        if (s == null) return "None";
        StringBuilder b = new StringBuilder("\"");
        s.codePoints().forEach(cp -> {
            if (cp == '"' || cp == '\\') b.append('\\').appendCodePoint(cp);
            else if (cp >= 0x20 && cp < 0x7f) b.appendCodePoint(cp);
            else b.append(String.format("\\u{%x}", cp));
        });
        return b.append('"').toString();
    }

    static String hex(byte[] bytes) {
        return HexFormat.of().formatHex(bytes);
    }

    static String sha256(String value) throws Exception {
        return hex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
    }

    static String bytes(byte[] b) {
        StringBuilder s = new StringBuilder("&[");
        for (int i = 0; i < b.length; i++) s.append(i == 0 ? "" : ", ").append(b[i] & 0xff);
        return s.append("]").toString();
    }

    // WebhookAuthenticity.hmacSha256Hex: what GitHub's X-Hub-Signature-256 carries after "sha256=".
    static void hmacs() throws Exception {
        System.out.println("// HMAC: (secret, body, hex)");
        String[][] cases = {
            {"shared-with-gitlab", "{\"object_attributes\":{\"iid\":42,\"state\":\"closed\"},\"event_type\":\"issue\"}"},
            {"shared-for-refusals", "{\"action\":\"closed\",\"issue\":{\"number\":7}}"},
            {"s", ""},
            {"clé-secrète", "{\"body\":\"élan 😀\"}"},
            {"x".repeat(100), "a long key is hashed first"},
        };
        for (String[] c : cases) {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(c[0].getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            System.out.println("(" + q(c[0]) + ", " + q(c[1]) + ", \""
                    + hex(mac.doFinal(c[1].getBytes(StandardCharsets.UTF_8))) + "\"),");
        }
    }

    // Sessions.hashOf(provider.wireName() + ":" + body), the body decoded from the bytes posted as Spring does.
    static void deliveryHashes() throws Exception {
        System.out.println("// DELIVERY: (charset, bytes, sha256 of provider:decoded)");
        byte[][] bodies = {
            "{\"issue\":{\"key\":\"SEC-1\"}}".getBytes(StandardCharsets.UTF_8),
            "{\"c\":\"élan 😀\"}".getBytes(StandardCharsets.UTF_8),
            {'{', '"', 'a', '"', ':', '"', (byte) 0xC3, '"', '}'},
            {(byte) 0xE2, (byte) 0x82, 'x', (byte) 0xF0, (byte) 0x9F, (byte) 0x98, (byte) 0xFF, (byte) 0xED, (byte) 0xA0, (byte) 0x80},
            {(byte) 0xE9, 'l', 'a', 'n'},
            // Every branch of the JDK's decoder: overlong, past U+10FFFF, a lone continuation, a sequence cut
            // by the end of the body or by an ASCII byte, an encoded surrogate.
            {(byte) 0xC0, (byte) 0x80, 'a'},
            {(byte) 0xF4, (byte) 0x90, (byte) 0x80, (byte) 0x80},
            {(byte) 0xE0, (byte) 0x80, (byte) 0x80},
            {(byte) 0xF8, (byte) 0x88, (byte) 0x80, (byte) 0x80, (byte) 0x80},
            {(byte) 0xED, (byte) 0xA0, (byte) 0x80, 'A'},
            {'a', (byte) 0xC3},
            {'a', (byte) 0xE2, (byte) 0x82},
            {'a', (byte) 0xE0, (byte) 0x9F},
            {'a', (byte) 0xF0, (byte) 0x9F, (byte) 0x98},
            {'a', (byte) 0xF0, (byte) 0x9F, 'b'},
            {'a', (byte) 0xF0, (byte) 0x8F},
            {'a', (byte) 0xF5},
            {'a', (byte) 0xF0},
            {(byte) 0xF0, 'A', 'B', 'C'},
            {(byte) 0xF0, (byte) 0x9F, 'B', 'C'},
            {(byte) 0xF0, (byte) 0x9F, (byte) 0x98, 'C'},
            {(byte) 0xE2, 'A', 'B'},
            {(byte) 0x80, (byte) 0xBF, 'z'},
        };
        for (String charset : new String[]{"UTF-8", "ISO-8859-1", "US-ASCII"}) {
            for (byte[] body : bodies) {
                String decoded = new String(body, Charset.forName(charset));
                System.out.println("(\"" + charset + "\", " + bytes(body) + ", \"" + sha256("jira:" + decoded) + "\"),");
            }
        }
    }

    // CandidateScore.of(counts, PROPOSED).score(), then SecurityGrade.fromScore.
    static void scores() {
        System.out.println("// SCORE: ([exploited, critical, high, medium, low, licences], score, grade)");
        long[][] counts = {
            {0, 0, 0, 0, 0, 0}, {1, 0, 0, 0, 0, 0}, {0, 1, 0, 0, 0, 0}, {0, 0, 1, 0, 0, 0}, {0, 0, 0, 1, 0, 0},
            {0, 0, 0, 0, 1, 0}, {0, 0, 0, 0, 0, 1}, {1, 1, 0, 0, 0, 0}, {0, 0, 0, 50, 0, 0}, {0, 2, 3, 7, 11, 1},
            {0, 0, 0, 0, 0, 1000}, {3, 40, 400, 4000, 40000, 4}, {0, 0, 0, 0, 3, 0}, {0, 0, 0, 0, 44, 0},
            {0, 0, 1, 1, 0, 0}, {0, 0, 0, 0, 0, 5}, {0, 0, 2, 0, 0, 0}, {0, 0, 0, 22, 0, 0}, {0, 0, 0, 9, 1, 0},
        };
        for (long[] c : counts) {
            double risk = c[0] * 25.0 + c[1] * 10.0 + c[2] * 4.0 + c[3] * 0.5 + c[4] * 0.125 + c[5] * 4.0;
            int score = (int) Math.max(1, Math.round(100 * Math.exp(-risk / 55.0)));
            if (c[0] > 0) score = Math.min(score, 54);
            System.out.println("([" + c[0] + ", " + c[1] + ", " + c[2] + ", " + c[3] + ", " + c[4] + ", " + c[5] + "], "
                    + score + ", \"" + grade(score) + "\"),");
        }
        // Every integer risk total to 2000 quarter points, rounded as the card rounds it: the exponent's
        // last bit decides only at a half, and this is where a libm differing from the JVM's would show.
        StringBuilder all = new StringBuilder();
        for (int quarter = 0; quarter <= 8000; quarter++) {
            all.append((int) Math.max(1, Math.round(100 * Math.exp(-(quarter / 8.0) / 55.0)))).append(',');
        }
        try {
            System.out.println("// SCORE_SWEEP sha256 of score(risk = n/8) for n in 0..=8000, comma-terminated");
            System.out.println("\"" + sha256(all.toString()) + "\"");
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static String grade(int score) {
        if (score >= 95) return "A_PLUS";
        if (score >= 85) return "A";
        if (score >= 70) return "B";
        if (score >= 55) return "C";
        if (score >= 40) return "D";
        return "F";
    }

    // SvgBadgeGenerator.generateBadge, as ScorecardBadgeService calls it.
    static String svg(String subject, String status, String statusColor) {
        String label = subject != null ? subject : "security";
        String grade = status != null ? status : "A+";
        String color = statusColor != null ? statusColor : "#4c1";
        int labelWidth = 6 * label.length() + 20;
        int statusWidth = 7 * grade.length() + 18;
        int totalWidth = labelWidth + statusWidth;
        int labelTextX = (labelWidth * 10) / 2;
        int statusTextX = (labelWidth * 10) + (statusWidth * 10) / 2;
        return """
<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="20" role="img" aria-label="%s: %s">
  <title>%s: %s</title>
  <linearGradient id="s" x2="0" y2="100%%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r">
    <rect width="%d" height="20" rx="3" fill="#fff"/>
  </clipPath>
  <g clip-path="url(#r)">
    <rect width="%d" height="20" fill="#555"/>
    <rect x="%d" width="%d" height="20" fill="%s"/>
    <rect width="%d" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="110">
    <text aria-hidden="true" x="%d" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)" textLength="%d">%s</text>
    <text x="%d" y="140" transform="scale(.1)" fill="#fff" textLength="%d">%s</text>
    <text aria-hidden="true" x="%d" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)" textLength="%d">%s</text>
    <text x="%d" y="140" transform="scale(.1)" fill="#fff" font-weight="bold" textLength="%d">%s</text>
  </g>
</svg>""".formatted(
                totalWidth, label, grade,
                label, grade,
                totalWidth,
                labelWidth,
                labelWidth, statusWidth, color,
                totalWidth,
                labelTextX, (labelWidth - 10) * 10, label,
                labelTextX, (labelWidth - 10) * 10, label,
                statusTextX, (statusWidth - 10) * 10, grade,
                statusTextX, (statusWidth - 10) * 10, grade);
    }

    static void badges() throws Exception {
        System.out.println("// BADGE: (label, colour, length, sha256 of the SVG)");
        String[][] grades = {{"A+", "#4c1"}, {"A", "#97ca00"}, {"B", "#dfb317"}, {"C", "#fe7d37"}, {"D", "#e05d44"},
            {"F", "#d9534f"}, {"no data", "#9f9f9f"}, {"unknown", "#555"}};
        for (String[] g : grades) {
            String s = svg("security grade", g[0], g[1]);
            System.out.println("(" + q(g[0]) + ", " + q(g[1]) + ", " + s.length() + ", \"" + sha256(s) + "\"),");
        }
        System.out.println("// BADGE_D, whole");
        System.out.println(q(svg("security grade", "D", "#e05d44")));
    }

    // LicenseRiskCategory.classify.
    static void classifications() {
        System.out.println("// CLASSIFY: (expression, category)");
        String[] expressions = {"MIT", " mit ", "(Apache-2.0)", "GPL-3.0-or-later", "LGPL-2.1-only", "MPL-2.0 OR MIT",
            "Proprietary EULA", "BUSL-1.1", "UNKNOWN", "", "   ", "BSD-3-Clause AND GPL-2.0", "AGPL-3.0", "EPL-2.0",
            "Boost-1.0", "CC-BY-NC-4.0", "gpl", "Zlib", "commons-clause", "WTFPL", "SomethingElse", "ﬁsc", "straße"};
        for (String e : expressions) System.out.println("(" + q(e) + ", \"" + classify(e) + "\"),");
    }

    static String classify(String licenseExpression) {
        Set<String> permissive = Set.of(
            "MIT", "APACHE-2.0", "APACHE-1.1", "APACHE-2.0-WITH-LLVM-EXCEPTION", "BSD-2-CLAUSE", "BSD-3-CLAUSE", "BSD-4-CLAUSE",
            "ISC", "CC0-1.0", "UNLICENSE", "0BSD", "ZLIB", "POSTGRESQL", "WTFPL", "JSON", "PYTHON-2.0", "ARTISTIC-2.0",
            "RUBY", "OPENSSL", "ECL-2.0", "UPL-1.0", "BSL-1.0", "BLUEOAK-1.0.0", "X11", "FREEIMAGE", "OFL-1.1", "EDL-1.0", "CC-BY-4.0", "CC-BY-3.0");
        Set<String> weak = Set.of(
            "LGPL-2.0-ONLY", "LGPL-2.0-OR-LATER", "LGPL-2.1-ONLY", "LGPL-2.1-OR-LATER", "LGPL-3.0-ONLY", "LGPL-3.0-OR-LATER",
            "LGPL-2.0", "LGPL-2.1", "LGPL-3.0", "MPL-1.0", "MPL-1.1", "MPL-2.0", "CDDL-1.0", "CDDL-1.1", "EPL-1.0", "EPL-2.0",
            "CPL-1.0", "APSL-2.0", "MS-PL", "MS-RL", "IPA", "SUNPRO");
        Set<String> strong = Set.of(
            "GPL-1.0-ONLY", "GPL-1.0-OR-LATER", "GPL-2.0-ONLY", "GPL-2.0-OR-LATER", "GPL-3.0-ONLY", "GPL-3.0-OR-LATER",
            "GPL-1.0", "GPL-2.0", "GPL-3.0", "AGPL-1.0", "AGPL-3.0", "AGPL-3.0-ONLY", "AGPL-3.0-OR-LATER",
            "SSPL-1.0", "EUPL-1.1", "EUPL-1.2", "OSL-1.0", "OSL-2.0", "OSL-3.0", "CPAL-1.0", "QPL-1.0", "RPL-1.5", "SLEEPYCAT", "CECILL-2.1");
        Set<String> forbidden = Set.of(
            "COMMERCIAL", "PROPRIETARY", "NON-COMMERCIAL", "CC-BY-NC-4.0", "CC-BY-NC-3.0", "CC-BY-NC-2.0",
            "BUSL-1.1", "COMMONS-CLAUSE", "SEE-LICENSE-IN-LICENSE", "UNLICENSED");
        if (licenseExpression == null || licenseExpression.isBlank()) return "UNKNOWN";
        String n = licenseExpression.trim().toUpperCase(Locale.ROOT).replaceAll("[\\(\\)]", "").trim();
        if (forbidden.contains(n) || n.contains("PROPRIETARY") || n.contains("NON-COMMERCIAL") || n.contains("COMMONS-CLAUSE")) return "FORBIDDEN";
        if (strong.contains(n) || n.startsWith("GPL") || n.startsWith("AGPL") || n.startsWith("SSPL") || n.startsWith("EUPL")) return "STRONG_COPYLEFT";
        if (weak.contains(n) || n.startsWith("LGPL") || n.startsWith("MPL") || n.startsWith("EPL") || n.startsWith("CDDL")) return "WEAK_COPYLEFT";
        if (permissive.contains(n) || n.contains("MIT") || n.contains("APACHE") || n.contains("BSD") || n.contains("ISC") || n.contains("BOOST") || n.contains("ZLIB")) return "PERMISSIVE";
        return "UNKNOWN";
    }

    // LicensePolicy built as toDomainPolicy builds it from the row, then isCompliant.
    static void compliance() {
        System.out.println("// COMPLIANT: (categories, allowed, disallowed, licence, compliant)");
        String[][] cases = {
            {"STRONG_COPYLEFT,FORBIDDEN", "", "", "GPL-3.0"},
            {"STRONG_COPYLEFT,FORBIDDEN", "", "", "MIT"},
            {"STRONG_COPYLEFT,FORBIDDEN", " gpl-3.0 , ", "", "GPL-3.0"},
            {"STRONG_COPYLEFT,FORBIDDEN", "", "mit", " MIT "},
            {"STRONG_COPYLEFT , UNKNOWN,BOGUS", "", "", "UNKNOWN"},
            {"WEAK_COPYLEFT", "", "", "LGPL-2.1-only"},
            {"", "", "", "Proprietary"},
            {"FORBIDDEN", "", "", "straße"},
            {"PERMISSIVE", "", "STRASSE", "straße"},
        };
        for (String[] c : cases) {
            Set<String> disallowedCategories = new HashSet<>();
            for (String part : c[0].split(",")) {
                try { disallowedCategories.add(Enum.valueOf(Cat.class, part.trim()).name()); } catch (IllegalArgumentException ignored) {}
            }
            Set<String> allowed = ids(c[1]);
            Set<String> disallowed = ids(c[2]);
            String license = c[3];
            String normalized = license.trim().toUpperCase(Locale.ROOT);
            boolean compliant = disallowed.contains(normalized) ? false
                    : allowed.contains(normalized) ? true
                    : !disallowedCategories.contains(classify(license));
            System.out.println("(" + q(c[0]) + ", " + q(c[1]) + ", " + q(c[2]) + ", " + q(license) + ", " + compliant + "),");
        }
    }

    enum Cat { PERMISSIVE, WEAK_COPYLEFT, STRONG_COPYLEFT, FORBIDDEN, UNKNOWN }

    static Set<String> ids(String stored) {
        Set<String> raw = stored != null && !stored.isBlank()
                ? new HashSet<>(Arrays.stream(stored.split(",")).map(String::trim).toList()) : Set.of();
        TreeSet<String> kept = new TreeSet<>();
        raw.stream().map(e -> e.trim().toUpperCase(Locale.ROOT)).filter(e -> !e.isEmpty()).forEach(kept::add);
        return kept;
    }

    // BoundedText.clip, which a tracker's comment goes through.
    static void clips() {
        System.out.println("// CLIP: (value, max, clipped)");
        Object[][] cases = {{"abcdef", 3}, {"a😀b", 2}, {"a😀b", 3}, {"élan", 2}, {"short", 16000}};
        for (Object[] c : cases) {
            String value = (String) c[0];
            int max = (Integer) c[1];
            String clipped = value;
            if (value.length() > max) {
                int end = max;
                if (end > 0 && Character.isHighSurrogate(value.charAt(end - 1))) end--;
                clipped = value.substring(0, end);
            }
            System.out.println("(" + q(value) + ", " + max + ", " + q(clipped) + "),");
        }
    }

    // ClientBuckets.of, for the addresses a socket hands.
    static void buckets() throws Exception {
        System.out.println("// BUCKET: (address, bucket)");
        for (String address : new String[]{"10.0.0.7", "2001:db8:1234:5678:9abc:def0:1:2", "2001:db8:1234:5678::1",
                "::1", "::ffff:192.0.2.1", "fe80::1", "unknown"}) {
            String bucket;
            try {
                InetAddress parsed = InetAddress.ofLiteral(address);
                bucket = parsed instanceof Inet6Address
                        ? HexFormat.of().formatHex(Arrays.copyOf(parsed.getAddress(), 8)) + "::/64"
                        : parsed.getHostAddress();
            } catch (IllegalArgumentException notALiteral) {
                bucket = address;
            }
            System.out.println("(" + q(address) + ", " + q(bucket) + "),");
        }
    }

    // String.equalsIgnoreCase and toLowerCase(Locale.ROOT).contains, as the event reader decides with them.
    static void ignoringCase() {
        System.out.println("// IGNORING_CASE: (value, \"closed\".equalsIgnoreCase, lower contains \"false positive\")");
        for (String v : new String[]{"closed", "CLOSED", "Cloſed", "closed ", "FALSE POSITIVE", "False Posİtive", "faLSE positive!"}) {
            System.out.println("(" + q(v) + ", " + "closed".equalsIgnoreCase(v) + ", "
                    + v.toLowerCase(Locale.ROOT).contains("false positive") + "),");
        }
    }
}
