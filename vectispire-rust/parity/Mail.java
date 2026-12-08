// Golden vectors for what Vectispire mails and the token alert's other bodies: a scan's delta as an e-mail
// (`MailMessage`), a token's change of state as an e-mail and as the webhook's, Slack's, Teams' and Discord's bodies
// (`TokenAlert`, `TokenAlertMessages`), the weekly posture report — its line, its subject, its mail and its webhook
// body (`PostureDigest`, `String.format("%.1f")` included) — and the weekly checklist reminders (`ChecklistReminder`).
//
// **Not JDK only**: the classes are vectispire-common's own, compiled from the sources of this commit, on the
// Jackson the build reads them with. Each line printed is one case as JSON: its inputs as the Rust side reads them
// (the payload and the alert as Jackson writes them — the outbox's form), and what the JVM rendered.
//
//   R=vectispire-java/vectispire-common/src/main/java; M=~/.m2/repository; J=$M/com/fasterxml/jackson
//   CP=$J/core/jackson-databind/2.21.5/jackson-databind-2.21.5.jar:$J/core/jackson-core/2.21.5/jackson-core-2.21.5.jar:\
//   $J/core/jackson-annotations/2.21/jackson-annotations-2.21.jar:$J/datatype/jackson-datatype-jsr310/2.21.5/jackson-datatype-jsr310-2.21.5.jar
//   javac -nowarn -proc:none -d /tmp/mail -cp $CP -sourcepath $R $R/com/asmolabs/vectispire/common/domain/notifications/*.java \
//     $R/com/asmolabs/vectispire/common/domain/checklists/ChecklistReminder.java
//   java -Duser.language=en -Duser.country=US -cp /tmp/mail:$CP vectispire-rust/parity/Mail.java
//
// **In an English locale**: `String.format("%.1f")` writes the JVM's default locale's decimal separator — "2,3" on a
// French machine. The control plane's image sets no locale, so production writes "2.3", which is what Rust writes.
//
// Output: JSON lines to paste into vectispire-domain/tests/java_parity_mail.rs.
import com.asmolabs.vectispire.common.domain.checklists.ChecklistReminder;
import com.asmolabs.vectispire.common.domain.notifications.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import java.time.Instant;
import java.time.LocalDate;
import java.util.*;

public class Mail {

    static final ObjectMapper JSON = new ObjectMapper().registerModule(new JavaTimeModule())
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);

    static final String[] URLS = {null, "", "  ", "https://vectispire.example.org///"};

    static NotificationPayload.Detail detail(long id, String identifier, String type, String severity, boolean kev,
            String pkg, String path, String fix) {
        return new NotificationPayload.Detail(id, identifier, type, severity, kev, 0.5, pkg, path, fix, null);
    }

    static void payloads() throws Exception {
        List<NotificationPayload> payloads = List.of(
            new NotificationPayload("Vectispire — api: 2 new issue(s), 1 actively exploited", "api", 42L, 2, 0, 3, 1L,
                    "high", List.of(
                        detail(1, "CVE-2021-44228", "vulnerability", "critical", true, "org.apache:log4j", "pom.xml", "2.17.1"),
                        detail(2, null, "secret", null, false, " ", "src/a.env", null),
                        detail(3, null, null, "high", false, null, "", "  ")), 0, "6b0c-1"),
            new NotificationPayload("Vectispire — web: 1 reappeared", "web\r\nBcc: evil@example.org", 7L, 0, 1, 0, 0L,
                    "medium", List.of(detail(4, "GHSA-xxxx", "vulnerability", "medium", false, "lodash", null, "4.17.21")),
                    37, "m-2"),
            new NotificationPayload("Vectispire — empty", "empty", 1L, 0, 0, 0, 0L, "high", List.of(), 0, null),
            new NotificationPayload("Vectispire — é ✓", "dépôt ✓", 9L, 1, 2, 0, 3L, "low",
                    List.of(detail(5, "RULE-1", "sast", "low", true, "naïve", "src/é.py", "1.0")), 0, "x"));
        for (NotificationPayload payload : payloads) {
            for (String url : URLS) {
                MailMessage.Content content = MailMessage.of(payload, url);
                ObjectNode line = JSON.createObjectNode();
                line.put("kind", "scan_delta");
                line.set("payload", JSON.valueToTree(payload));
                line.put("publicUrl", url);
                line.put("subject", content.subject());
                line.put("body", content.body());
                System.out.println(JSON.writeValueAsString(line));
            }
        }
    }

    static void alerts() throws Exception {
        Instant observed = Instant.parse("2026-12-08T10:15:30.250Z");
        List<TokenAlert> alerts = new ArrayList<>();
        for (TokenAlert.Notice notice : TokenAlert.Notice.values()) {
            for (TokenAlert.Notice previous : List.of(TokenAlert.Notice.NONE, TokenAlert.Notice.EXPIRES_SOON)) {
                boolean refused = notice == TokenAlert.Notice.REFUSED;
                alerts.add(new TokenAlert(TokenAlert.Credential.TRACKER_TOKEN, "ticket_token", "GitLab", "GitLab", notice,
                        previous, notice == TokenAlert.Notice.NONE ? null : Instant.parse("2026-12-20T00:00:00Z"),
                        refused ? 401 : null, refused ? Instant.parse("2026-12-08T09:00:00Z") : null, observed));
                alerts.add(new TokenAlert(TokenAlert.Credential.FORGE_CONNECTION,
                        "6f1e2d3c-0000-4000-8000-000000000001", "Prod <!channel> *forge*\r\n[x](http://e) {{f}} @here",
                        "GitLab at https://gitlab.example.org", notice, previous,
                        Instant.parse("2027-01-31T00:00:00Z"), refused ? 403 : null,
                        refused ? Instant.parse("2026-12-07T23:59:59.999Z") : null, observed));
            }
        }
        // A refusal whose start nobody recorded, and a name long enough for Slack's header to matter.
        alerts.add(new TokenAlert(TokenAlert.Credential.TRACKER_TOKEN, "ticket_token", "Jira", "Jira",
                TokenAlert.Notice.REFUSED, TokenAlert.Notice.NONE, null, null, null, observed));
        alerts.add(new TokenAlert(TokenAlert.Credential.FORGE_CONNECTION, "id", "x".repeat(300), " GitHub\u0007",
                TokenAlert.Notice.EXPIRED, TokenAlert.Notice.EXPIRES_SOON, Instant.parse("2026-12-01T00:00:00Z"), null,
                null, observed));
        int index = 0;
        for (TokenAlert alert : alerts) {
            String url = URLS[index++ % URLS.length];
            String messageId = "msg-" + index;
            MailMessage.Content mail = TokenAlertMessages.mail(alert, url, messageId);
            ObjectNode line = JSON.createObjectNode();
            line.put("kind", "token_alert");
            line.set("alert", JSON.valueToTree(alert));
            line.put("publicUrl", url);
            line.put("messageId", messageId);
            line.put("subject", mail.subject());
            line.put("body", mail.body());
            line.put("webhook", JSON.writeValueAsString(TokenAlertMessages.webhook(alert, messageId)));
            line.set("slack", JSON.valueToTree(TokenAlertMessages.slack(alert, url)));
            line.set("teams", JSON.valueToTree(TokenAlertMessages.teams(alert, url)));
            line.set("discord", JSON.valueToTree(TokenAlertMessages.discord(alert, url)));
            System.out.println(JSON.writeValueAsString(line));
        }
    }

    static void digests() throws Exception {
        record Case(String week, long open, Map<String, Long> severities, long opened, long resolved, long overdue,
                int failing, int total, long never, long failed, Double mean) {}
        List<Case> cases = List.of(
            new Case("2026-12-07", 0, Map.of(), 0, 0, 0, 0, 0, 0, 0, null),
            new Case("2026-12-07", 41, Map.of("critical", 3L), 12, 9, 4, 2, 17, 1, 0, 2.25),
            new Case("2027-01-04", 5, Map.of("high", 5L), 1, 40, 0, 0, 3, 0, 2, 0.15),
            new Case("2027-03-01", 1000000, Map.of("unknown", 1000000L), 7, 7, 1, 17, 17, 0, 0, 9.95));
        for (Case c : cases) {
            PostureDigest digest = PostureDigest.of(LocalDate.parse(c.week()), new PostureDigest.Counts(c.open(),
                    c.severities(), c.opened(), c.resolved(), c.overdue(), c.failing(), c.total(), c.never(), c.failed(),
                    Optional.ofNullable(c.mean())));
            ObjectNode line = JSON.createObjectNode();
            line.put("kind", "digest");
            line.set("case", JSON.valueToTree(c));
            line.put("subject", digest.asSubject());
            line.put("body", digest.asPlainText());
            line.put("webhook", JSON.writeValueAsString(digest));
            System.out.println(JSON.writeValueAsString(line));
        }
        ObjectNode means = JSON.createObjectNode();
        means.put("kind", "one_decimal");
        ArrayNode values = means.putArray("values");
        for (double value : new double[] {0, 0.05, 0.15, 0.25, 0.35, 0.45, 0.95, 1.05, 1.45, 2.675, 9.95, 99.95, 1.0 / 3,
                2.0 / 3, 13.849999999999998, 0.04999999999999999, 123456.75, 1e-7, 7, 0.1 + 0.2}) {
            ObjectNode pair = values.addObject();
            pair.put("value", value);
            pair.put("formatted", String.format("%.1f", value));
        }
        System.out.println(JSON.writeValueAsString(means));
    }

    static void reminders() throws Exception {
        String longControl = "Le contrôle " + "très ".repeat(40) + "long";
        String surrogate = "x".repeat(157) + "😀" + "tail that is cut";
        List<ChecklistReminder.ProfileLines> one = List.of(new ChecklistReminder.ProfileLines(12, "Billing \"API\"", "PO",
                List.of(new ChecklistReminder.Line(3, "Is the data\r\nclassified?"))));
        List<ChecklistReminder.Line> many = new ArrayList<>();
        for (int i = 1; i <= 23; i++) {
            many.add(new ChecklistReminder.Line(i, i == 2 ? longControl : i == 3 ? surrogate : "Line " + i + "\t​ ok"));
        }
        List<ChecklistReminder.ProfileLines> several = List.of(
                new ChecklistReminder.ProfileLines(12, "Billing", "PO", many),
                new ChecklistReminder.ProfileLines(40, "Portal", "Arch", List.of(new ChecklistReminder.Line(9, "Encrypt?"))));
        List<Object[]> contacts = List.of(
                new Object[] {Optional.of("Ada Lovelace"), one, Optional.empty()},
                new Object[] {Optional.empty(), several, Optional.of("https://v.example.org//")});
        for (Object[] c : contacts) {
            @SuppressWarnings("unchecked")
            List<ChecklistReminder.ProfileLines> profiles = (List<ChecklistReminder.ProfileLines>) c[1];
            @SuppressWarnings("unchecked")
            Optional<String> name = (Optional<String>) c[0];
            @SuppressWarnings("unchecked")
            Optional<String> url = (Optional<String>) c[2];
            ChecklistReminder.Message message = ChecklistReminder.toContact(name, profiles, LocalDate.parse("2026-12-07"), url);
            ObjectNode line = JSON.createObjectNode();
            line.put("kind", "contact");
            line.put("name", name.orElse(null));
            line.set("profiles", JSON.valueToTree(profiles));
            line.put("publicUrl", url.orElse(null));
            line.put("subject", message.subject());
            line.put("body", message.body());
            System.out.println(JSON.writeValueAsString(line));
        }
        List<List<ChecklistReminder.Unreached>> cisos = List.of(
                List.of(new ChecklistReminder.Unreached(5, "Core", "BA", 1, ChecklistReminder.Gap.NOBODY_LINKED)),
                Arrays.stream(ChecklistReminder.Gap.values())
                        .map(gap -> new ChecklistReminder.Unreached(gap.ordinal() + 1, "P" + gap.ordinal(), "SII", gap.ordinal() + 2, gap))
                        .toList());
        int index = 0;
        for (List<ChecklistReminder.Unreached> unreached : cisos) {
            Optional<String> url = index++ == 0 ? Optional.empty() : Optional.of("https://v.example.org");
            ChecklistReminder.Message message = ChecklistReminder.toCiso(unreached, LocalDate.parse("2027-01-04"), url);
            ObjectNode line = JSON.createObjectNode();
            line.put("kind", "ciso");
            ArrayNode list = line.putArray("unreached");
            for (ChecklistReminder.Unreached u : unreached) {
                ObjectNode node = list.addObject();
                node.put("projectId", u.projectId());
                node.put("projectName", u.projectName());
                node.put("profile", u.profile());
                node.put("lines", u.lines());
                node.put("gap", u.gap().wireName());
            }
            line.put("publicUrl", url.orElse(null));
            line.put("subject", message.subject());
            line.put("body", message.body());
            System.out.println(JSON.writeValueAsString(line));
        }
    }

    public static void main(String[] args) throws Exception {
        payloads();
        alerts();
        digests();
        reminders();
    }
}
