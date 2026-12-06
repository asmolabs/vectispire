// Golden values for what SCIM provisioning stores, looks up and answers, by the JVM's own String.trim,
// String.isBlank, toLowerCase/toUpperCase(Locale.ROOT), String.length, java.util.regex and Long.parseLong.
// The logic below is copied from vectispire-core's ScimProvisioningService (createUser's username,
// grantable, bounded, groupName, filterUsers and SUPPORTED_FILTER, resolveUserId, handleRemoveMembers) and
// ScimUsersController.displayNameOf, and vectispire-common's AccountRules.validateUsername and BoundedText —
// JDK only, no classpath.
//
// Jackson is not on this classpath: how the request bodies are read is carried in vectispire-domain's scim
// tests, measured on Jackson 3.1.5 (the line `libs.versions.toml` pins) with Spring Boot 4.1's mapper settings
// against the DTO records themselves.
//
// The last section is the bearer ceiling's audit sentence: `Duration.toString()` of the configured window
// (BearerRateLimitFilter.countFailure).
//
// Each section prints Rust tuples to paste into tests/java_parity_scim.rs. Regenerate: java vectispire-rust/parity/Scim.java
import java.util.*;
import java.util.regex.*;

public class Scim {

    public static void main(String[] args) {
        usernames();
        displayNames();
        bounded();
        groupNames();
        roles();
        filters();
        memberValues();
        removePaths();
        durations();
    }

    // Every value is printed as a Rust string literal, non-ASCII and controls escaped as Rust escapes them, or None.
    static String q(String s) {
        if (s == null) return "None";
        StringBuilder b = new StringBuilder("Some(\"");
        s.codePoints().forEach(c -> {
            if (c == '"') b.append("\\\"");
            else if (c == '\\') b.append("\\\\");
            else if (c >= 0x20 && c < 0x7f) b.appendCodePoint(c);
            else b.append(String.format("\\u{%x}", c));
        });
        return b.append("\")").toString();
    }

    static final Pattern USERNAME = Pattern.compile("^[A-Za-z0-9._-]{2,64}$");

    // AccountRules.validateUsername: empty if acceptable, otherwise the message.
    static String validateUsername(String username) {
        if (username == null || username.isEmpty()) return "A username is required.";
        if (!USERNAME.matcher(username).matches()) return "Invalid username: 2 to 64 characters, letters, digits, \". _ -\".";
        return null;
    }

    // ScimProvisioningService.createUser: the username stored, or the refusal.
    static void usernames() {
        String[] typed = {"Alice", "  BOB  ", "Kelvin", "İstanbul", "a", "", null, " \t", "x".repeat(64), "x".repeat(65),
            "ali­ce", " alice", "alice\u001F", " alice", "o'brien", "jean.dupont_2-x", "ÉLISE", "ß-user", "ǅungla", "ΣΣ"};
        for (String t : typed) {
            String username = t == null ? "" : t.trim().toLowerCase(Locale.ROOT);
            String refusal = validateUsername(username);
            System.out.println("        (" + q(t) + ", " + (refusal == null ? "Ok(" + q(username).substring(5, q(username).length() - 1) + ")" : "Err(" + q(refusal).substring(5, q(refusal).length() - 1) + ")") + "),");
        }
    }

    // ScimUsersController.displayNameOf: the flat one wins when it is not blank; each trimmed.
    static void displayNames() {
        String[][] cases = {{"Ada", "Formatted"}, {"  Ada  ", null}, {" ", "  Formatted "}, {" ", "F"}, {" ", "F"}, {null, null}, {"", ""}, {"\u001Fx\u001F", null}, {null, "　"}};
        for (String[] c : cases) {
            String flat = c[0], formatted = c[1], result;
            if (flat != null && !flat.isBlank()) result = flat.trim();
            else if (formatted != null && !formatted.isBlank()) result = formatted.trim();
            else result = null;
            System.out.println("        (" + q(flat) + ", " + q(formatted) + ", " + q(result) + "),");
        }
    }

    // BoundedText.within(value, 255, "The SCIM attribute displayName"): units, not characters.
    static void bounded() {
        String[] values = {"d".repeat(255), "d".repeat(256), "😀".repeat(127) + "d", "😀".repeat(128), "é".repeat(255), "é".repeat(256), ""};
        for (String v : values) {
            String refusal = v.length() > 255 ? "The SCIM attribute displayName is longer than 255 characters." : null;
            System.out.println("        // " + v.codePointCount(0, v.length()) + " code points, " + v.length() + " units");
            System.out.println("        (" + v.length() + ", " + (refusal != null) + "),");
        }
    }

    // ScimProvisioningService.groupName: trimmed, present, within 100 units; and replaceGroup's isBlank.
    static void groupNames() {
        String[] typed = {"Platform", "  Payments  ", " ", "", null, " ", " ", "g".repeat(100), "g".repeat(101), "😀".repeat(50), "😀".repeat(50) + "g", "\u001FTeam"};
        for (String t : typed) {
            String outcome;
            String name = t == null ? "" : t.trim();
            if (name.isEmpty()) outcome = "Err(\"Group displayName cannot be blank.\")";
            else if (name.length() > 100) outcome = "Err(\"The SCIM attribute displayName is longer than 100 characters.\")";
            else outcome = "Ok(" + q(name).substring(5, q(name).length() - 1) + ")";
            boolean blankForReplace = t == null || t.isBlank();
            System.out.println("        (" + q(t) + ", " + outcome + ", " + blankForReplace + "),");
        }
    }

    // grantable's reading of the requested role: trimmed, upper-cased, then Role.of — an exact name.
    static void roles() {
        String[] names = {"SUPERUSER", "ADMIN", "CISO", "SECURITY_CHAMPION", "AUDITOR", "USER"};
        String[] typed = {"user", " User ", "security_champion", "ſecurity_champion", "admin", "ciso", "auditor", "superuser",
            "SECURITY CHAMPION", "", " USER", "USER\u001F", "user", "ıser"};
        for (String t : typed) {
            String upper = t.trim().toUpperCase(Locale.ROOT);
            String known = Arrays.asList(names).contains(upper) ? upper : null;
            System.out.println("        (" + q(t) + ", " + q(known) + "),");
        }
    }

    static final Pattern SUPPORTED_FILTER = Pattern.compile(
            "(?i)(userName|externalId)\\s+eq\\s+\"((?:[^\"\\\\]|\\\\.)*)\"");

    // filterUsers: blank is no filter; otherwise trimmed, matched whole, the value unescaped.
    static void filters() {
        String[] typed = {
            "userName eq \"alice\"", "USERNAME EQ \"Alice\"", "externalId eq \"subject \\\"quoted\\\"\"", "  userName eq \"bob\"  ",
            "userName\teq\t\"tab\"", "userName\u000Beq\u000B\"vt\"", "userName eq \"nbsp\"", "userName eq \"em\"",
            "userName eq \"a\\\\b\"", "userName eq \"a\\nb\"", "userName eq \"line\nbreak\"", "userName eq \"esc\\\nape\"",
            "userName eq \"\"", "userName eq scim", "userName eq \"a\" and active eq true", "(userName eq \"a\")",
            "emails[value eq \"a@example.org\"]", "displayName eq \"x\"", "userName co \"x\"", "userName eq \"unterminated",
            "userName eq \"trailing\\\\\"", "userName eq \"dangling\\\"", "externalid eq \"lower\"", "userName  eq  \"spaces\"",
            "userName eq \"élève\"", "uſername eq \"long s\"", " ", " ", "\u001FuserName eq \"x\""};
        for (String t : typed) {
            String outcome;
            if (t == null || t.isBlank()) outcome = "Blank";
            else {
                Matcher m = SUPPORTED_FILTER.matcher(t.trim());
                if (!m.matches()) outcome = "Refused";
                else {
                    String value = m.group(2).replaceAll("\\\\(.)", "$1");
                    outcome = "username".equalsIgnoreCase(m.group(1))
                            ? "UserName(" + q(value.toLowerCase(Locale.ROOT)).substring(5, q(value.toLowerCase(Locale.ROOT)).length() - 1) + ")"
                            : "ExternalId(" + q(value).substring(5, q(value).length() - 1) + ")";
                }
            }
            System.out.println("        (" + q(t) + ", " + outcome + "),");
        }
    }

    // resolveUserId: blank names nobody; a number (Long.parseLong of the trimmed value) is an id; else a username.
    static void memberValues() {
        String[] typed = {"42", " 42 ", "+42", "-1", "0042", "٤٢", "42 ", "4_2", "0x2a", "99999999999999999999", "Alice", " Bob ", "", "  ", null, " ", "true", "1.5"};
        for (String t : typed) {
            String outcome;
            if (t == null || t.isBlank()) outcome = "Nobody";
            else {
                try {
                    outcome = "Id(" + Long.parseLong(t.trim()) + ")";
                } catch (NumberFormatException e) {
                    String name = t.trim().toLowerCase(Locale.ROOT);
                    outcome = "Name(" + q(name).substring(5, q(name).length() - 1) + ")";
                }
            }
            System.out.println("        (" + q(t) + ", " + outcome + "),");
        }
    }

    // handleRemoveMembers: the value a `members[value eq …]` path names, or the whole membership.
    static void removePaths() {
        String[] typed = {"members[value eq \"5\"]", "members[value eq 5]", "members[value eq \"alice\"]", "members[value eq \"5\"]\n",
            "members[value eq \"5\"\n]", "members[value eq \"\"5\"\"]", "members[value eq \"a]b\"]", "members[value eq members[value eq \"7\"]]",
            "Members[value eq \"5\"]", "members", "MEMBERS", " members", "members[value eq \"5\"] ", "displayName", "", null,
            "members[value eq \"5\"]\r\n", "members[value eq \" 5 \"]"};
        for (String t : typed) {
            String path = t == null ? "" : t;
            String outcome;
            if (path.startsWith("members[value eq ")) {
                String val = path.replace("members[value eq ", "").replace("]", "").replaceAll("^\"|\"$", "");
                outcome = "One(" + q(val).substring(5, q(val).length() - 1) + ")";
            } else if ("members".equalsIgnoreCase(path)) outcome = "Every";
            else outcome = "Nothing";
            System.out.println("        (" + q(t) + ", " + outcome + "),");
        }
    }

    // BearerRateLimitFilter's window, as its audit entry writes it.
    static void durations() {
        long[] millis = {300_000, 60_000, 3_600_000, 5_400_000, 30_000, 90_000, 500, 1_500, 172_800_000, 86_400_001, 1};
        for (long m : millis) {
            System.out.println("        (" + m + ", \"" + java.time.Duration.ofMillis(m) + "\"),");
        }
    }
}
