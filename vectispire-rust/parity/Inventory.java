// Golden vectors for the inventory's matching key: vectispire-common's `Purls.normalize` and
// `InventoryCompletion.stated`, copied as they are, run by the JVM's own String.trim, strip, isBlank,
// toLowerCase/toUpperCase(Locale.ROOT) and regex. JDK only, no classpath.
//
// Prints Rust tuples: (input, normalized, stated). Regenerate: java vectispire-rust/parity/Inventory.java
import java.util.Locale;

public class Inventory {

    static String normalize(String purl) {
        String value = purl == null ? "" : purl.trim();
        for (String separator : new String[] {"?", "#"}) {
            int cut = value.indexOf(separator);
            if (cut >= 0) {
                value = value.substring(0, cut);
            }
        }
        int at = value.lastIndexOf('@');
        if (at > 0) {
            value = value.substring(0, at);
        }
        return value.toLowerCase(Locale.ROOT).replaceAll("/+$", "");
    }

    static boolean stated(String version) {
        return version != null && !version.isBlank() && !version.strip().toUpperCase(Locale.ROOT).equals("UNKNOWN");
    }

    static String rust(String s) {
        StringBuilder out = new StringBuilder("\"");
        s.codePoints().forEach(c -> {
            if (c == '"' || c == '\\') {
                out.append('\\').appendCodePoint(c);
            } else if (c >= 0x20 && c < 0x7f) {
                out.appendCodePoint(c);
            } else {
                out.append(String.format("\\u{%04X}", c));
            }
        });
        return out.append('"').toString();
    }

    public static void main(String[] args) {
        String[] cases = {
            "pkg:rpm/redhat/openssl@3.5.1?arch=x86_64", "pkg:Maven/G/A@1.0#sub/path", "  pkg:npm/%40scope/name@1.0  ",
            "pkg:npm/name//", "@1.0", "pkg:npm/a@1@2", "pkg:npm/a/ ", "pkg:npm/a/ ", "pkg:npm/a//\n?x",
            "pkg:npm/a/\r\n#x", "pkg:npm/a/\u0085", "pkg:npm/a/\u001F", "PKG:NPM/ΣΑΣ@1", "pkg:npm/İ@1", "pkg:npm/a?b@c",
            "pkg:npm/a/@1", "", " ", "UNKNOWN", " unknown ", "Unknown ", " ", "1.0", "\u001Funknown",
        };
        for (String c : cases) {
            System.out.printf("    (%s, %s, %s),%n", rust(c), rust(normalize(c)), stated(c));
        }
    }
}
