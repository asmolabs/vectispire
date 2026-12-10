// Golden values for the string rules the licence and end-of-life findings are built with, by the JVM's own
// String.trim, isBlank, split, toUpperCase(Locale.ROOT), toLowerCase(Locale.ROOT), replaceAll, Integer.parseInt,
// LocalDate.parse and URLEncoder.encode. The logic below is copied from vectispire-common's
// LicenseBlocklist.parse (and the comparison in violations), Sbom.distro's lower-casing, Purls.normalize,
// Version.parse, LifeCycle.parseDate and EndOfLifeService's product URL — JDK only, no classpath.
//
// What reaches a fingerprint: a licence as the SBOM spelled it (kept, compared upper-cased), a distribution's id
// lower-cased into `EOL-<id>-<cycle>`. The rest decides which finding exists at all.
//
// Each section writes a file of vectispire-domain/tests/golden/ (parity/Jsonl.java), read by tests/java_parity.rs:
// licence_blocklists, licence_matches, distribution_ids, purls, versions, lifecycle_dates and product_names.
// Regenerate: java vectispire-rust/parity/SbomRules.java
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

    static Jsonl golden(String name) { return new Jsonl("vectispire-domain", name); }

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
        Jsonl out = golden("licence_blocklists.jsonl");
        for (int i = 0; i < BLOCKLISTS.length; i++) {
            String raw = BLOCKLISTS[i];
            out.add("blocklist-%02d".formatted(i), "setting", raw, "forbidden", parse(raw).stream().sorted().toList());
        }
        out.close();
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
        Jsonl out = golden("licence_matches.jsonl");
        for (int i = 0; i < MATCHES.length; i++) {
            String[] pair = MATCHES[i];
            boolean forbidden = parse(pair[0]).contains(pair[1].toUpperCase(Locale.ROOT));
            out.add("match-%02d".formatted(i), "setting", pair[0], "licence", pair[1], "forbidden", forbidden);
        }
        out.close();
    }

    // ---- toLowerCase(Locale.ROOT) of a distribution's id.
    static final String[] IDS = {
        "Debian", "RHEL", "ALPINE", "İstanbul", "I", "Σ", "ΟΣ", "ΟΣ.", "ΟΣΟ",
        "AΣ B", "ΣA", "ẞ", "K", "Ω", "İİ", "𐐀", "xİΣ",
        "ǅ", "ΟͅΣ", "ΟΣ́",
    };

    static void lowerCases() {
        Jsonl out = golden("distribution_ids.jsonl");
        for (int i = 0; i < IDS.length; i++) {
            out.add("distribution-%02d".formatted(i), "distribution", IDS[i], "lowerCased", IDS[i].toLowerCase(Locale.ROOT));
        }
        out.close();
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
        Jsonl out = golden("purls.jsonl");
        for (int i = 0; i < PURLS.length; i++) {
            out.add("purl-%02d".formatted(i), "purl", PURLS[i], "normalized", normalize(PURLS[i]));
        }
        out.close();
    }

    // ---- Version.parse: the components, or None where Integer.parseInt throws.
    static final String[] VERSIONS = {
        "9.7 (Plow)", "3.12.1-rc1", "22.04", "3.14.0", "8.1.3", "10.2", "", " ", "3.", ".3", "...", "3..1", "v3.1",
        "3.x.1", "2147483647", "2147483648", "1.2147483648", "00000000000000000001.2", "3 .1", " 3.1 ", "3\t.1",
        "1.2.3.4.5", "1-2", "1a.2", "+1.2", "-1.2", "٣.٩", "1.٩",
    };

    /** The parts read, or null where `Integer.parseInt` overflowed. */
    static List<Integer> version(String version) {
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
            return null;
        }
        return parts;
    }

    static void versions() {
        Jsonl out = golden("versions.jsonl");
        for (int i = 0; i < VERSIONS.length; i++) {
            out.add("version-%02d".formatted(i), "version", VERSIONS[i], "parts", version(VERSIONS[i]));
        }
        out.close();
    }

    // ---- LifeCycle.parseDate.
    static final String[] DATES = {
        "2024-06-30", "2024-06-30T00:00:00Z", "2024-06-31", "2024-02-29", "2023-02-29", "2024-6-30", "2024-06-3",
        "24-06-30", "0000-01-01", "9999-12-31", "+202-06-30", "-202-06-30", "+2024-06-30", "2024/06/30",
        "2024-06-30 junk", "2024-13-01", "2024-00-10", "2024-01-00", " 2024-06-30", "٢024-06-30", "",
        "2024-06-3é", "20240630xx",
    };

    static void dates() {
        Jsonl out = golden("lifecycle_dates.jsonl");
        for (int i = 0; i < DATES.length; i++) {
            String value = DATES[i];
            String parsed;
            if (value == null || value.length() < 10) {
                parsed = null;
            } else {
                try {
                    parsed = LocalDate.parse(value.substring(0, 10)).toString();
                } catch (DateTimeParseException notADate) {
                    parsed = null;
                }
            }
            out.add("date-%02d".formatted(i), "value", value, "date", parsed);
        }
        out.close();
    }

    // ---- URLEncoder.encode(name, UTF_8), the product's path segment.
    static final String[] NAMES = {
        "debian", "red hat", "../x", "a/b?c#d", "~tilde", "*._-", "café", "😀", "100%", "a+b", "",
    };

    static void encodings() {
        Jsonl out = golden("product_names.jsonl");
        for (int i = 0; i < NAMES.length; i++) {
            out.add("product-%02d".formatted(i), "name", NAMES[i], "encoded", URLEncoder.encode(NAMES[i], StandardCharsets.UTF_8));
        }
        out.close();
    }
}
