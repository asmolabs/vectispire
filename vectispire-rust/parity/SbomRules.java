// Golden values for the string rules the licence and end-of-life findings are built with, by the JVM's own
// String.trim, isBlank, split, toUpperCase(Locale.ROOT), toLowerCase(Locale.ROOT), replaceAll, Integer.parseInt,
// LocalDate.parse and URLEncoder.encode. The logic below is copied from vectispire-common's
// LicenseBlocklist.parse (and the comparison in violations), Sbom.distro's lower-casing, Purls.normalize,
// Version.parse, LifeCycle.parseDate and EndOfLifeService's product URL — JDK only, no classpath.
//
// What reaches a fingerprint: a licence as the SBOM spelled it (kept, compared upper-cased), a distribution's id
// lower-cased into `EOL-<id>-<cycle>`. The rest decides which finding exists at all.
//
// Each section prints Rust tuples to paste into tests/java_parity.rs. Regenerate: java vectispire-rust/parity/SbomRules.java
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.*;
import java.util.stream.*;

public class SbomRules {

    public static void main(String[] args) {
        blocklists();
        matches();
        lowerCases();
        purls();
        versions();
        dates();
        encodings();
    }

    // Every value is printed as a Rust string literal ("…", non-ASCII escaped as Rust writes it), or None.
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

    // ---- LicenseBlocklist.parse(raw).forbidden(), sorted.
    static final String[] BLOCKLISTS = {
        "", " ", " ", " ", "\u001c", ",", " , ,", "GPL-3.0-only", " gpl-3.0-only , AGPL-3.0-only ,",
        "mit,MIT,Mit", "a,,b", ",a", " MIT ", " MIT", "MIT\u001f", "straße", "ŉ",
        "ᾀ", "ı", "i̇", "ﬁ", "ǅ", "a\tb, c\nd", "𐐨",
    };

    static Set<String> parse(String raw) {
        if (raw == null || raw.isBlank()) return Set.of();
        return Arrays.stream(raw.split(","))
                .map(entry -> entry.trim().toUpperCase(Locale.ROOT))
                .filter(entry -> !entry.isEmpty())
                .collect(Collectors.toUnmodifiableSet());
    }

    static void blocklists() {
        System.out.println("// Blocklist::parse(raw).forbidden()");
        for (String raw : BLOCKLISTS) {
            String set = parse(raw).stream().sorted().map(SbomRules::q).collect(Collectors.joining(", "));
            System.out.println("    (" + q(raw) + ", &[" + set + "]),");
        }
    }

    // ---- forbidden.contains(license.toUpperCase(Locale.ROOT)), for (list, licence).
    static final String[][] MATCHES = {
        {"MIT", "mit"}, {"MIT", "Mit "}, {"GPL-3.0-ONLY", "gpl-3.0-only"}, {"STRASSE", "straße"},
        {"STRAßE", "straße"}, {"ʼN", "ŉ"}, {"I", "ı"}, {"İ", "i"},
        {"FI", "ﬁ"}, {"Ǆ", "ǆ"}, {"Ǆ", "ǅ"}, {"ἈΙ", "ᾀ"},
        {"Ι", "ͅ"}, {"𐐀", "𐐨"}, {"ß", "ß"}, {"ẞ", "ß"},
        {"MIT", " MIT"}, {"Σ", "ς"}, {"K", "K"}, {"K", "k"},
    };

    static void matches() {
        System.out.println("// Blocklist::parse(list).forbids(license)");
        for (String[] pair : MATCHES) {
            boolean forbidden = parse(pair[0]).contains(pair[1].toUpperCase(Locale.ROOT));
            System.out.println("    (" + q(pair[0]) + ", " + q(pair[1]) + ", " + forbidden + "),");
        }
    }

    // ---- toLowerCase(Locale.ROOT) of a distribution's id.
    static final String[] IDS = {
        "Debian", "RHEL", "ALPINE", "İstanbul", "I", "Σ", "ΟΣ", "ΟΣ.", "ΟΣΟ",
        "AΣ B", "ΣA", "ẞ", "K", "Ω", "İİ", "𐐀", "xİΣ",
        "ǅ", "ΟͅΣ", "ΟΣ́",
    };

    static void lowerCases() {
        System.out.println("// Distro id: toLowerCase(Locale.ROOT)");
        for (String id : IDS) {
            System.out.println("    (" + q(id) + ", " + q(id.toLowerCase(Locale.ROOT)) + "),");
        }
    }

    // ---- Purls.normalize.
    static final String[] PURLS = {
        "pkg:rpm/redhat/openssl@3.5.1?arch=x86_64", "pkg:npm/lodash@4.17.21", "PKG:NPM/Lodash",
        "pkg:deb/debian/bash@5.2#subpath", "pkg:npm/%40angular/core@17", "pkg:npm/@angular/core", "@scope",
        "pkg:generic/python/", "pkg:generic/python///", "pkg:generic/python/@3", " pkg:generic/x ", "pkg:x/y#a?b",
        "pkg:x/y?a#b", "pkg:x/y@1@2", "pkg:x/y/\n", "pkg:x/y/\n?q", "pkg:x/y//\r\n?q", "pkg:x/y/ ?q",
        "pkg:x/y/\u0085?q", "pkg:x/y/\n/", "pkg:x/İ", "", "/", "///", " pkg:x/y", "pkg:x/y\u001f",
    };

    static String normalize(String purl) {
        String value = purl == null ? "" : purl.trim();
        for (String separator : new String[] {"?", "#"}) {
            int cut = value.indexOf(separator);
            if (cut >= 0) value = value.substring(0, cut);
        }
        int at = value.lastIndexOf('@');
        if (at > 0) value = value.substring(0, at);
        return value.toLowerCase(Locale.ROOT).replaceAll("/+$", "");
    }

    static void purls() {
        System.out.println("// normalize_purl");
        for (String purl : PURLS) {
            System.out.println("    (" + q(purl) + ", " + q(normalize(purl)) + "),");
        }
    }

    // ---- Version.parse: the components, or None where Integer.parseInt throws.
    static final String[] VERSIONS = {
        "9.7 (Plow)", "3.12.1-rc1", "22.04", "3.14.0", "8.1.3", "10.2", "", " ", "3.", ".3", "...", "3..1", "v3.1",
        "3.x.1", "2147483647", "2147483648", "1.2147483648", "00000000000000000001.2", "3 .1", " 3.1 ", "3\t.1",
        "1.2.3.4.5", "1-2", "1a.2", "+1.2", "-1.2", "٣.٩", "1.٩",
    };

    static String version(String version) {
        String cleaned = version == null ? "" : version.trim().split(" ")[0];
        List<Integer> parts = new ArrayList<>();
        try {
            for (String chunk : cleaned.split("\\.")) {
                int digits = 0;
                while (digits < chunk.length() && Character.isDigit(chunk.charAt(digits))) digits++;
                if (digits == 0) break;
                parts.add(Integer.parseInt(chunk.substring(0, digits)));
            }
        } catch (NumberFormatException overflow) {
            return "None";
        }
        return "Some(&[" + parts.stream().map(String::valueOf).collect(Collectors.joining(", ")) + "])";
    }

    static void versions() {
        System.out.println("// Version::parse");
        for (String v : VERSIONS) {
            System.out.println("    (" + q(v) + ", " + version(v) + "),");
        }
    }

    // ---- LifeCycle.parseDate.
    static final String[] DATES = {
        "2024-06-30", "2024-06-30T00:00:00Z", "2024-06-31", "2024-02-29", "2023-02-29", "2024-6-30", "2024-06-3",
        "24-06-30", "0000-01-01", "9999-12-31", "+202-06-30", "-202-06-30", "+2024-06-30", "2024/06/30",
        "2024-06-30 junk", "2024-13-01", "2024-00-10", "2024-01-00", " 2024-06-30", "٢024-06-30", "",
        "2024-06-3é", "20240630xx",
    };

    static void dates() {
        System.out.println("// parse_date");
        for (String value : DATES) {
            String parsed;
            if (value == null || value.length() < 10) {
                parsed = "None";
            } else {
                try {
                    parsed = "Some(" + q(LocalDate.parse(value.substring(0, 10)).toString()) + ")";
                } catch (DateTimeParseException notADate) {
                    parsed = "None";
                }
            }
            System.out.println("    (" + q(value) + ", " + parsed + "),");
        }
    }

    // ---- URLEncoder.encode(name, UTF_8), the product's path segment.
    static final String[] NAMES = {
        "debian", "red hat", "../x", "a/b?c#d", "~tilde", "*._-", "café", "😀", "100%", "a+b", "",
    };

    static void encodings() {
        System.out.println("// form_urlencode");
        for (String name : NAMES) {
            System.out.println("    (" + q(name) + ", " + q(URLEncoder.encode(name, StandardCharsets.UTF_8)) + "),");
        }
    }
}
