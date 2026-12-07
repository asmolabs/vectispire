// Golden vectors for the tracker's outbound side: `Tickets.referencePath` and `githubRepositoryPath` (the grammar
// that keeps a typed reference from steering a request made with the integration's token) copied as they are, and
// `String.format(Locale.ROOT, "%.1f", epss * 100)` — the ticket body's EPSS line. JDK only, no classpath.
//
// Prints Rust tuples. Regenerate: java vectispire-rust/parity/Tickets.java
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.*;

public class Tickets {

    static final Pattern NUMBERED = Pattern.compile("#?([0-9]{1,10})");
    static final Pattern JIRA_KEY = Pattern.compile("([A-Za-z][A-Za-z0-9_]{0,31})-([0-9]{1,10})");
    static final Pattern SERVICENOW_ID = Pattern.compile("[0-9a-f]{32}|[A-Z]{2,8}[0-9]{4,12}");
    static final Pattern GITHUB_REPOSITORY = Pattern.compile("([A-Za-z0-9-]+)/([A-Za-z0-9._-]+)");

    static Optional<String> githubRepositoryPath(String project) {
        Matcher repository = GITHUB_REPOSITORY.matcher(project == null ? "" : project.trim());
        if (!repository.matches() || repository.group(2).equals(".") || repository.group(2).equals("..")) {
            return Optional.empty();
        }
        return Optional.of(URLEncoder.encode(repository.group(1), StandardCharsets.UTF_8) + "/"
                + URLEncoder.encode(repository.group(2), StandardCharsets.UTF_8));
    }

    static Optional<String> referencePath(String provider, String reference, String project) {
        String ref = reference == null ? "" : reference.trim();
        Optional<String> segment = switch (provider) {
            case "gitlab", "github" -> {
                Matcher numbered = NUMBERED.matcher(ref);
                yield numbered.matches() ? Optional.of(numbered.group(1)) : Optional.empty();
            }
            case "jira" -> {
                Matcher key = JIRA_KEY.matcher(ref);
                boolean inProject = key.matches()
                        && (project == null || project.isBlank() || key.group(1).equalsIgnoreCase(project.trim()));
                yield inProject ? Optional.of(ref.toUpperCase(Locale.ROOT)) : Optional.empty();
            }
            case "servicenow" -> SERVICENOW_ID.matcher(ref).matches() ? Optional.of(ref) : Optional.empty();
            default -> Optional.empty();
        };
        return segment.map(value -> URLEncoder.encode(value, StandardCharsets.UTF_8));
    }

    static String rust(String s) {
        if (s == null) {
            return "None";
        }
        StringBuilder out = new StringBuilder("Some(\"");
        s.codePoints().forEach(c -> {
            if (c == '"' || c == '\\') {
                out.append('\\').appendCodePoint(c);
            } else if (c >= 0x20 && c < 0x7f) {
                out.appendCodePoint(c);
            } else {
                out.append(String.format("\\u{%04X}", c));
            }
        });
        return out.append("\")").toString();
    }

    public static void main(String[] args) {
        String[][] references = {
            {"gitlab", "42", ""}, {"gitlab", " #42 ", ""}, {"github", "#0012345678", ""}, {"github", "12345678901", ""},
            {"github", "42/comments", ""}, {"gitlab", "4 2", ""}, {"gitlab", "٤٢", ""},
            {"jira", "SEC-12", "SEC"}, {"jira", "sec-12", "sec"}, {"jira", "OPS-12", "SEC"}, {"jira", "SEC-12", ""},
            {"jira", "S_1-9", "  "}, {"jira", "1SEC-1", ""}, {"jira", "SEC-", ""}, {"jira", "A-B-1", ""},
            {"jira", "SEC-12/../x", "SEC"}, {"jira", "ſec-1", "SEC"},
            {"servicenow", "INC0012345", ""}, {"servicenow", "0123456789abcdef0123456789abcdef", ""},
            {"servicenow", "0123456789ABCDEF0123456789ABCDEF", ""}, {"servicenow", "I0012345", ""},
            {"servicenow", "INCIDENTX0012345", ""}, {"servicenow", "../../../../api/now/table/sys_user?", ""},
            {"none", "42", ""},
        };
        for (String[] r : references) {
            System.out.println("(\"" + r[0] + "\", " + rust(r[1]).replace("Some(", "").replaceAll("\\)$", "")
                    + ", \"" + r[2] + "\", " + rust(referencePath(r[0], r[1], r[2]).orElse(null)) + "),");
        }
        String[] projects = {"acme/api", " acme/api.v2 ", "acme/..", "acme/.", "acme/...", "acme/api/issues/12/comments#",
                "ac_me/api", "-/x", "acme/ap i", "acmé/api"};
        for (String p : projects) {
            System.out.println("GITHUB " + rust(p) + " => " + rust(githubRepositoryPath(p).orElse(null)));
        }
        double[] epss = {0.0, 0.0625, 0.00043, 0.0005, 0.000449, 0.12345, 0.97531, 0.9995, 0.99949, 1.0, 0.001, 0.015,
                0.025, 0.035, 0.045, 0.055, 0.065, 0.075, 0.085, 0.095, 0.105, 0.115, 0.125, 0.33333, 0.66666,
                1e-9, 0.00001, 0.4445, 0.8885};
        for (double e : epss) {
            System.out.println("EPSS " + Double.toString(e) + " " + String.format(Locale.ROOT, "%.1f", e * 100));
        }
    }
}
