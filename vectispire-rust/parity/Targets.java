// Golden values for the duplicate guard a repository target stores (t_repository.identity_guard, unique): the
// logic is copied from vectispire-common's RepositoryIdentity (of, guard) — JDK only, no classpath.
//
// Why it still needs the JVM after the switch decision of 06/12/2026: the guards Java wrote are carried over by
// the migration, and a guard computed here for a new filing is compared with them — computed differently, the
// same repository filed again would pass the unique index. The rest of the form's rules are the screen's own
// and are tested in Rust. The URL's identity is RepositoryUrl.identity, proven by Golden.java's URL_IDENTITY
// lines; here it is an input.
//
// Each section prints Rust tuples to paste into vectispire-domain/tests/java_parity_targets.rs.
// Regenerate: java vectispire-rust/parity/Targets.java
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

public class Targets {

    public static void main(String[] args) throws Exception {
        guards();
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

    static String some(String s) {
        return s == null ? "None" : "Some(" + q(s) + ")";
    }

    // ---- RepositoryIdentity.of(url, branch, subPath) once the URL's identity is known, and guard().
    static String sha(String v) throws Exception {
        StringBuilder s = new StringBuilder();
        for (byte x : MessageDigest.getInstance("SHA-256").digest(v.getBytes(StandardCharsets.UTF_8))) s.append(String.format("%02x", x));
        return s.toString();
    }

    static String lenientSubPath(String subPath) {
        String value = subPath == null ? "" : subPath.trim();
        while (value.endsWith("/")) value = value.substring(0, value.length() - 1);
        return value;
    }

    static void guards() throws Exception {
        String[][] cases = {
            {"github.com/org/project", "main", null}, {"github.com/org/project", null, null},
            {"github.com/org/project", "  ", ""}, {"github.com/org/project", " develop ", " services/api/ "},
            {"github.com/org/project", "Main", "services/api"}, {"github.com/org/project", "main", "services/api//"},
            {"gitlab.example.org/team/api", "release/2.x", "a"}, {"host/é/中文", "brañch", "sub/ø"},
            {"github.com/org/project", " main", null}, {"github.com/org/project", "main\u001c", "x\u001f"},
            {"github.com/org/project", "main", "/"},
        };
        for (String[] c : cases) {
            String branch = c[1] == null || c[1].isBlank() ? "main" : c[1].trim();
            String subPath = lenientSubPath(c[2]);
            String guard = sha(c[0] + '\0' + branch + '\0' + subPath);
            System.out.println("GUARD (" + q(c[0]) + ", " + some(c[1]) + ", " + some(c[2]) + ", " + q(branch) + ", "
                    + q(subPath) + ", " + q(guard) + "),");
        }
    }

}
