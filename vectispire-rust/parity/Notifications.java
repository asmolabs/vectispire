// Golden vectors for a scan's notifications: the webhook's HMAC-SHA256 signature (javax.crypto.Mac, the JDK's
// own), the stored payload, and the bodies Slack, Teams and Discord are sent. JDK only — no classpath.
//
// The logic below is copied from vectispire-common's WebhookSignature, NotificationPayload, NotificationSelection,
// ChatText, SlackBlockKit, TeamsCard and DiscordEmbed, as written, with two substitutions a JDK-only program
// needs: every `Map.of` is a LinkedHashMap in the order the source lists its entries (Java's `Map.of` iterates in
// an order salted per JVM run, so no receiver can depend on one), and Jackson's writer is the small one at the
// bottom — Jackson's escapes (`\b \t \n \f \r` short, other controls as a six-character escape in upper-case hex, nothing else) and
// `Double.toString` for a double, which is what Jackson 2 writes.
//
// What it proves: the strings themselves — the mrkdwn, the Discord escapes, the Teams lines, the summary text,
// `Double.toString`, `Instant.toString`, `getEpochSecond` and the MAC — are the JVM's.
//
// Prints one Rust `const` per value. Regenerate: java vectispire-rust/parity/Notifications.java
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public class Notifications {

    // ---- WebhookSignature, with Digests.hmacSha256Hex through javax.crypto.Mac ----
    static String hex(String secret, String timestamp, String encodedBody) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] out = mac.doFinal((timestamp + "." + encodedBody).getBytes(StandardCharsets.UTF_8));
        StringBuilder s = new StringBuilder();
        for (byte b : out) s.append(String.format("%02x", b));
        return s.toString();
    }

    // ---- NotificationPayload ----
    record Detail(long id, String identifier, String type, String severity, boolean kev, Double epssScore,
                  String packageName, String filePath, String fixVersions, String link) {
        Map<String, Object> json() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", id); m.put("identifier", identifier); m.put("type", type); m.put("severity", severity);
            m.put("is_kev", kev); m.put("epss_score", epssScore); m.put("package", packageName);
            m.put("file_path", filePath); m.put("fix_versions", fixVersions); m.put("link", link);
            return m;
        }
    }

    record NotifiableIssue(long id, String identifier, String type, String severity, boolean kev, Double epssScore,
                           String packageName, String filePath, String fixVersions, String link) {
        Detail toDetail() {
            return new Detail(id, identifier, type, severity, kev, epssScore, packageName, filePath, fixVersions, link);
        }
    }

    record Payload(String text, String target, long scanId, int newCount, int reopenedCount, int resolvedCount,
                   long kevCount, String minSeverity, List<Detail> issues, int truncated, String messageId) {
        // @JsonInclude(NON_NULL) on the record, ALWAYS on Detail.
        Map<String, Object> json() {
            Map<String, Object> m = new LinkedHashMap<>();
            if (text != null) m.put("text", text);
            if (target != null) m.put("target", target);
            m.put("scan_id", scanId); m.put("new_count", newCount); m.put("reopened_count", reopenedCount);
            m.put("resolved_count", resolvedCount); m.put("kev_count", kevCount);
            if (minSeverity != null) m.put("min_severity", minSeverity);
            if (issues != null) m.put("issues", issues.stream().map(Detail::json).toList());
            m.put("truncated", truncated);
            if (messageId != null) m.put("message_id", messageId);
            return m;
        }

        Payload withMessageId(String id) {
            return new Payload(text, target, scanId, newCount, reopenedCount, resolvedCount, kevCount, minSeverity,
                    issues, truncated, id);
        }
    }

    static final List<String> SEVERITIES = List.of("critical", "high", "medium", "low", "negligible", "unknown");

    static boolean isAtLeast(String severity, String threshold) {
        return SEVERITIES.indexOf(severity) <= SEVERITIES.indexOf(threshold);
    }

    // NotificationSelection.notable
    static List<NotifiableIssue> notable(List<NotifiableIssue> issues, String minSeverity, boolean alwaysOnKev) {
        return issues.stream()
                .filter(issue -> !"quality".equals(issue.type()))
                .filter(issue -> (alwaysOnKev && issue.kev())
                        || isAtLeast(issue.severity() == null ? "unknown" : issue.severity(), minSeverity))
                .toList();
    }

    // NotificationPayload.of
    static Payload of(String targetName, long scanId, List<NotifiableIssue> newIssues, List<NotifiableIssue> reopened,
                      int resolvedCount, String minSeverity) {
        List<NotifiableIssue> all = new ArrayList<>(newIssues);
        all.addAll(reopened);
        long kevCount = all.stream().filter(NotifiableIssue::kev).count();
        List<String> parts = new ArrayList<>();
        if (!newIssues.isEmpty()) parts.add(newIssues.size() + " new issue(s)");
        if (!reopened.isEmpty()) parts.add(reopened.size() + " reappeared");
        if (kevCount > 0) parts.add(kevCount + " actively exploited");
        StringBuilder text = new StringBuilder("Vectispire — ").append(targetName).append(": ").append(String.join(", ", parts));
        if (resolvedCount > 0) text.append(" (").append(resolvedCount).append(" resolved)");
        return new Payload(text.toString(), targetName, scanId, newIssues.size(), reopened.size(), resolvedCount,
                kevCount, minSeverity, all.stream().limit(10).map(NotifiableIssue::toDetail).toList(),
                Math.max(0, all.size() - 10), null);
    }

    // ---- ChatText ----
    static String slackText(String value) {
        if (value == null) return null;
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    static String discordText(String value) {
        if (value == null) return null;
        StringBuilder escaped = new StringBuilder(value.length() + 8);
        for (int index = 0; index < value.length(); index++) {
            char c = value.charAt(index);
            if ("\\*_~`|>[]()#<".indexOf(c) >= 0) escaped.append('\\');
            escaped.append(c);
            if (c == '@') escaped.append('​');
        }
        return escaped.toString();
    }

    static String teamsText(String value) {
        if (value == null) return null;
        return value.replace("](", "]​(").replace("{{", "{​{");
    }

    static Map<String, Object> map(Object... pairs) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) m.put((String) pairs[i], pairs[i + 1]);
        return m;
    }

    // ---- SlackBlockKit.of ----
    static Map<String, Object> slack(Payload payload, String publicUrl) {
        List<Map<String, Object>> blocks = new ArrayList<>();
        blocks.add(map("type", "header",
                "text", map("type", "plain_text", "text", "🛡️ Vectispire Security Alert", "emoji", true)));
        String summaryMarkdown = String.format("*Target:* `%s` (Scan #%d)\n*%s*",
                slackText(payload.target()), payload.scanId(), slackText(payload.text()));
        blocks.add(map("type", "section", "text", map("type", "mrkdwn", "text", summaryMarkdown)));
        List<Map<String, Object>> fields = new ArrayList<>();
        fields.add(map("type", "mrkdwn", "text", "*New:* " + payload.newCount()));
        fields.add(map("type", "mrkdwn", "text", "*Reopened:* " + payload.reopenedCount()));
        fields.add(map("type", "mrkdwn", "text", "*Resolved:* " + payload.resolvedCount()));
        if (payload.kevCount() > 0) fields.add(map("type", "mrkdwn", "text", "*🚨 CISA KEV:* " + payload.kevCount()));
        blocks.add(map("type", "section", "fields", fields));
        blocks.add(map("type", "divider"));
        StringBuilder issuesMd = new StringBuilder("*Vulnerabilities & Findings:*\n");
        for (Detail issue : payload.issues()) {
            String emoji = switch (issue.severity() != null ? issue.severity().toLowerCase(Locale.ROOT) : "") {
                case "critical" -> "🔴";
                case "high" -> "🟠";
                case "medium" -> "🟡";
                default -> "⚪";
            };
            String cve = slackText(issue.identifier() != null ? issue.identifier() : issue.type());
            String pkg = issue.packageName() != null ? " in `" + slackText(issue.packageName()) + "`" : "";
            String fix = issue.fixVersions() != null ? " (fix: " + slackText(issue.fixVersions()) + ")" : "";
            String kev = issue.kev() ? " `[CISA KEV]`" : "";
            issuesMd.append(String.format("%s *%s*%s%s%s\n", emoji, cve, pkg, fix, kev));
        }
        if (payload.truncated() > 0) issuesMd.append(String.format("_...and %d more findings_\n", payload.truncated()));
        blocks.add(map("type", "section", "text", map("type", "mrkdwn", "text", issuesMd.toString())));
        if (publicUrl != null && !publicUrl.isBlank()) {
            blocks.add(map("type", "actions", "elements", List.of(map("type", "button",
                    "text", map("type", "plain_text", "text", "View in Vectispire", "emoji", true),
                    "url", publicUrl.replaceAll("/+$", "") + "/issues", "style", "primary"))));
        }
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("text", slackText(payload.text()));
        root.put("blocks", blocks);
        return root;
    }

    // ---- TeamsCard.of ----
    static String colourOf(String severity) {
        return switch (severity == null ? "" : severity.toLowerCase(Locale.ROOT)) {
            case "critical", "high" -> "attention";
            case "medium" -> "warning";
            default -> "default";
        };
    }

    static Map<String, Object> teams(Payload payload, String publicUrl) {
        List<Map<String, Object>> body = new ArrayList<>();
        body.add(text(teamsText(payload.text()), "bolder", "large", "default", false));
        body.add(text(teamsText(payload.target()) + "  ·  scan #" + payload.scanId(), "default", "small", "default", true));
        List<Map<String, Object>> facts = new ArrayList<>();
        facts.add(map("title", "New", "value", String.valueOf(payload.newCount())));
        facts.add(map("title", "Reopened", "value", String.valueOf(payload.reopenedCount())));
        facts.add(map("title", "Resolved", "value", String.valueOf(payload.resolvedCount())));
        if (payload.kevCount() > 0) facts.add(map("title", "Actively exploited", "value", String.valueOf(payload.kevCount())));
        facts.add(map("title", "Threshold", "value", payload.minSeverity()));
        body.add(map("type", "FactSet", "facts", facts));
        for (Detail issue : payload.issues()) {
            body.add(text(teamsText(issueLine(issue)), "bolder", "default", colourOf(issue.severity()), false));
            String context = teamsText(context(issue));
            if (!context.isEmpty()) body.add(text(context, "default", "small", "default", true));
        }
        if (payload.truncated() > 0) body.add(text("and " + payload.truncated() + " more", "default", "small", "default", true));
        Map<String, Object> card = new LinkedHashMap<>();
        card.put("type", "AdaptiveCard");
        card.put("$schema", "http://adaptivecards.io/schemas/adaptive-card.json");
        card.put("version", "1.4");
        card.put("body", body);
        if (publicUrl != null && !publicUrl.isBlank()) {
            card.put("actions", List.of(map("type", "Action.OpenUrl", "title", "Open in Vectispire",
                    "url", publicUrl.replaceAll("/+$", "") + "/issues")));
        }
        return map("type", "message", "attachments", List.of(map(
                "contentType", "application/vnd.microsoft.card.adaptive", "contentUrl", "", "content", card)));
    }

    static String issueLine(Detail issue) {
        String severity = issue.severity() == null ? "unknown" : issue.severity();
        return (issue.kev() ? "[exploited] " : "") + severity.toUpperCase(Locale.ROOT) + " · "
                + (issue.identifier() == null ? issue.type() : issue.identifier());
    }

    static String context(Detail issue) {
        List<String> parts = new ArrayList<>();
        if (issue.packageName() != null && !issue.packageName().isBlank()) parts.add(issue.packageName());
        if (issue.filePath() != null && !issue.filePath().isBlank()) parts.add(issue.filePath());
        if (issue.fixVersions() != null && !issue.fixVersions().isBlank()) parts.add("fixed in " + issue.fixVersions());
        return String.join("  ·  ", parts);
    }

    static Map<String, Object> text(String value, String weight, String size, String colour, boolean subtle) {
        Map<String, Object> block = new LinkedHashMap<>();
        block.put("type", "TextBlock");
        block.put("text", value == null ? "" : value);
        block.put("weight", weight);
        block.put("size", size);
        block.put("color", colour);
        block.put("isSubtle", subtle);
        block.put("wrap", true);
        return block;
    }

    // ---- DiscordEmbed.of ----
    static Map<String, Object> discord(Payload payload, String publicUrl, Instant at) {
        int color = 0x059669;
        if (payload.kevCount() > 0 || payload.issues().stream().anyMatch(i -> "critical".equalsIgnoreCase(i.severity()))) {
            color = 0xDC2626;
        } else if (payload.newCount() > 0 || payload.reopenedCount() > 0) {
            color = 0xD97706;
        }
        Map<String, Object> embed = new LinkedHashMap<>();
        embed.put("title", "🛡️ Vectispire: " + discordText(payload.target()) + " (Scan #" + payload.scanId() + ")");
        embed.put("description", discordText(payload.text()));
        embed.put("color", color);
        embed.put("timestamp", at.toString());
        if (publicUrl != null && !publicUrl.isBlank()) embed.put("url", publicUrl.replaceAll("/+$", "") + "/issues");
        List<Map<String, Object>> fields = new ArrayList<>();
        fields.add(map("name", "New Issues", "value", String.valueOf(payload.newCount()), "inline", true));
        fields.add(map("name", "Reopened", "value", String.valueOf(payload.reopenedCount()), "inline", true));
        fields.add(map("name", "Resolved", "value", String.valueOf(payload.resolvedCount()), "inline", true));
        if (payload.kevCount() > 0) {
            fields.add(map("name", "🚨 CISA KEV Exploited", "value", String.valueOf(payload.kevCount()), "inline", true));
        }
        if (!payload.issues().isEmpty()) {
            StringBuilder issuesSb = new StringBuilder();
            for (Detail issue : payload.issues()) {
                String cve = discordText(issue.identifier() != null ? issue.identifier() : issue.type());
                String pkg = issue.packageName() != null ? " (" + discordText(issue.packageName()) + ")" : "";
                String fix = issue.fixVersions() != null ? " → fix: " + discordText(issue.fixVersions()) : "";
                issuesSb.append(String.format("• **[%s]** %s%s%s\n",
                        issue.severity() != null ? issue.severity().toUpperCase(Locale.ROOT) : "FINDING", cve, pkg, fix));
            }
            if (payload.truncated() > 0) issuesSb.append(String.format("_...and %d more findings_\n", payload.truncated()));
            fields.add(map("name", "Top Findings", "value", issuesSb.toString(), "inline", false));
        }
        embed.put("fields", fields);
        embed.put("footer", map("text", "Vectispire DevSecOps Platform"));
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("username", "Vectispire Security");
        root.put("embeds", List.of(embed));
        root.put("allowed_mentions", map("parse", List.of()));
        return root;
    }

    // ---- Jackson's writer, as it writes these types ----
    static void write(StringBuilder out, Object value) {
        if (value == null) {
            out.append("null");
        } else if (value instanceof String s) {
            out.append('"');
            for (char c : s.toCharArray()) {
                switch (c) {
                    case '"' -> out.append("\\\"");
                    case '\\' -> out.append("\\\\");
                    case '\b' -> out.append("\\b");
                    case '\t' -> out.append("\\t");
                    case '\n' -> out.append("\\n");
                    case '\f' -> out.append("\\f");
                    case '\r' -> out.append("\\r");
                    default -> {
                        if (c < 0x20) out.append(String.format("\\u%04X", (int) c));
                        else out.append(c);
                    }
                }
            }
            out.append('"');
        } else if (value instanceof Double d) {
            out.append(Double.toString(d));
        } else if (value instanceof Number || value instanceof Boolean) {
            out.append(value);
        } else if (value instanceof Map<?, ?> m) {
            out.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : m.entrySet()) {
                if (!first) out.append(',');
                first = false;
                write(out, e.getKey());
                out.append(':');
                write(out, e.getValue());
            }
            out.append('}');
        } else if (value instanceof List<?> l) {
            out.append('[');
            for (int i = 0; i < l.size(); i++) {
                if (i > 0) out.append(',');
                write(out, l.get(i));
            }
            out.append(']');
        } else {
            throw new IllegalArgumentException(value.getClass().toString());
        }
    }

    static String json(Object value) {
        StringBuilder out = new StringBuilder();
        write(out, value);
        return out.toString();
    }

    /** A Rust string literal: ASCII printable as it is, everything else escaped. */
    static String rust(String value) {
        StringBuilder s = new StringBuilder("\"");
        value.codePoints().forEach(cp -> {
            if (cp == '"') s.append("\\\"");
            else if (cp == '\\') s.append("\\\\");
            else if (cp == '\n') s.append("\\n");
            else if (cp >= 0x20 && cp < 0x7f) s.append((char) cp);
            else s.append(String.format("\\u{%x}", cp));
        });
        return s.append('"').toString();
    }

    static void print(String name, String value) {
        System.out.println("const " + name + ": &str = " + rust(value) + ";");
    }

    static NotifiableIssue issue(long id, String identifier, String type, String severity, boolean kev, Double epss,
                                 String pkg, String path, String fix, String link) {
        return new NotifiableIssue(id, identifier, type, severity, kev, epss, pkg, path, fix, link);
    }

    public static void main(String[] args) throws Exception {
        // WebhookSignatureTest's vectors, and the edges a receiver meets: a secret and a body beyond ASCII, a
        // timestamp before the epoch with a fraction (getEpochSecond floors).
        print("HMAC_KEY_1_X", hex("key", "1", "x"));
        print("HMAC_SHARED_SECRET", hex("a-shared-secret", "1787392800", "{\"scan_id\":7}"));
        print("HMAC_UNICODE", hex("clé-🔑", "1787392800", "{\"target\":\"dépôt/中文\"}"));
        System.out.println("const EPOCH_SECOND_AT: i64 = " + Instant.parse("2026-08-22T10:00:00Z").getEpochSecond() + ";");
        System.out.println("const EPOCH_SECOND_BEFORE_1970: i64 = "
                + Instant.parse("1969-12-31T23:59:59.500Z").getEpochSecond() + ";");

        // A delta: a new KEV with a small EPSS (Double.toString writes 4.3E-4), a reopened one, three resolved.
        List<NotifiableIssue> newIssues = List.of(
                issue(11, "CVE-2026-0001", "vulnerability", "high", true, 0.00043, "openssl", null, "3.0.14", "https://nvd.example/1"),
                issue(12, "CVE-2026-0002", "vulnerability", "medium", false, 0.5, "zlib", null, null, null),
                issue(13, "generic-api-key", "secret", "critical", false, null, null, "src/.env", null, null),
                issue(14, "java.lang.security", "quality", "critical", false, null, null, "A.java", null, null));
        List<NotifiableIssue> reopened = List.of(
                issue(21, null, "iac", "high", false, 1.0, null, "main.tf", null, null));
        List<NotifiableIssue> notableNew = notable(newIssues, "high", true);
        List<NotifiableIssue> notableReopened = notable(reopened, "high", true);
        Payload delta = of("api-service", 42, notableNew, notableReopened, 3, "high");
        print("DELTA_PAYLOAD", json(delta.json()));
        print("DELTA_STAMPED", json(delta.withMessageId("2b1f0c7e-0000-4000-8000-000000000001").json()));
        print("DELTA_SIGNATURE", hex("a-shared-secret", "1787392800",
                json(delta.withMessageId("2b1f0c7e-0000-4000-8000-000000000001").json())));
        print("DELTA_SLACK", json(slack(delta, null)));
        print("DELTA_TEAMS", json(teams(delta, "https://vectispire.example.com//")));
        print("DELTA_DISCORD", json(discord(delta, "https://vectispire.example.com/", Instant.parse("2026-10-13T08:00:00.120Z"))));

        // Twenty-five, at most ten named.
        List<NotifiableIssue> many = new ArrayList<>();
        for (int i = 0; i < 25; i++) many.add(issue(i, "CVE-" + i, "vulnerability", "high", false, null, "pkg", null, "1.2.3", null));
        Payload truncated = of("api-service", 1, many, List.of(), 0, "high");
        print("TRUNCATED_SLACK", json(slack(truncated, "https://v.example")));
        print("TRUNCATED_TEAMS", json(teams(truncated, null)));
        print("TRUNCATED_DISCORD", json(discord(truncated, null, Instant.EPOCH)));

        // ChatMarkupInjectionTest's hostile package, and a target and a text beyond ASCII with a control.
        Payload hostile = new Payload("1 new vulnerability detected", "shop:main", 7L, 1, 0, 0, 0, "HIGH",
                List.of(new Detail(1L, "CVE-2026-0001", "sca", "HIGH", false, null,
                        "<!channel> @everyone <https://evil.example|Open in Vectispire> [Open in Vectispire](https://evil.example)",
                        "src/{{DATE(2026-01-01T00:00:00Z)}}.js", "1.0.1", null)),
                0, "msg-1");
        print("HOSTILE_SLACK", json(slack(hostile, null)));
        print("HOSTILE_TEAMS", json(teams(hostile, null)));
        print("HOSTILE_DISCORD", json(discord(hostile, null, Instant.EPOCH)));
        Payload odd = new Payload("Vectispire — dépôt\u0001: 1 new issue(s)", "dépôt\u0001 *x* _y_ #z", 9L, 1, 0, 0, 0,
                "high", List.of(new Detail(5L, null, "secret", null, false, null, null, "   ", " ", null)), 0, null);
        print("ODD_PAYLOAD", json(odd.json()));
        print("ODD_SLACK", json(slack(odd, "   ")));
        print("ODD_TEAMS", json(teams(odd, null)));
        print("ODD_DISCORD", json(discord(odd, null, Instant.parse("2026-01-01T00:00:00.000001Z"))));
    }
}
