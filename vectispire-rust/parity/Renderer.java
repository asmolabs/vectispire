// Golden vectors for a checklist's document (vectispire-domain/tests/java_parity_render.rs): Checklists.workbook(),
// its layout confirmed with "Done" / "Not done", a statement of five lines covering a person's answers, a negative
// with a comment to escape, an unanswered line, an automatic answer resting on its measurement, an answer carried and
// awaiting confirmation, proofs (a file, a link, a withdrawn one) — then:
//
//   - the statement as ChecklistDocumentService writes checklist.json: the real ObjectMapper's settings (JavaTimeModule,
//     dates as ISO text), writerWithDefaultPrettyPrinter — the bytes the sign-off signs;
//   - ChecklistRenderer.render's package, each entry by name, the SHA-256 of its content and whether it is stored. The
//     archive itself is not compared (zlib's deflate and miniz_oxide's differ, both valid): its parts are.
//
// **Not JDK only**: vectispire-common's own classes (and Checklists.java's workbook, in this directory), on Jackson and
// BouncyCastle as Checklists.java documents. With that classpath plus jackson-datatype-jsr310:
//
//   CP=$CP:$HOME/.m2/repository/com/fasterxml/jackson/datatype/jackson-datatype-jsr310/2.21.5/jackson-datatype-jsr310-2.21.5.jar
//   java -cp /tmp/common:$CP vectispire-rust/parity/Renderer.java
import com.asmolabs.vectispire.common.domain.checklists.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import java.io.ByteArrayInputStream;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.LocalDate;
import java.util.*;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public class Renderer {

    public static void main(String[] args) throws Exception {
        byte[] template = Checklists.workbook();
        Workbook read = Workbook.read(template, 10L * 1024 * 1024);
        ChecklistLayout layout = LayoutProposal.of(read).confirm(AnswerWords.of("Done", "Not done"));
        List<ChecklistItem> items = TemplateVersion.read(read, layout).items();
        Instant opened = Instant.parse("2026-05-02T08:00:00Z");
        Instant answered = Instant.parse("2026-05-03T09:30:15.123456Z");
        Instant signedOff = Instant.parse("2026-06-01T12:00:00Z");
        List<ChecklistStatement.Line> lines = new ArrayList<>();
        for (int i = 0; i < items.size(); i++) {
            ChecklistItem item = items.get(i);
            ChecklistStatement.Answer answer = switch (i) {
                case 0 -> new ChecklistStatement.Answer(10, "yes", "Done", "Directory checked", "alice", "person", answered,
                        null, null, null, false, false);
                case 1 -> new ChecklistStatement.Answer(11, "no", "Not done", "Pending <review> & \"sign\"\nsecond line",
                        "bob", "person", answered, null, null, null, false, false);
                case 3 -> new ChecklistStatement.Answer(13, "yes", "Done", null, "Vectispire", "system", answered, null,
                        null, null, false, false);
                case 4 -> new ChecklistStatement.Answer(14, "yes", "Done", "  ", "carol", "person", answered, 4L, "dave",
                        opened, true, false);
                default -> null;
            };
            ChecklistStatement.Measured measured = i == 3 ? new ChecklistStatement.Measured("sign_off", "sbom_published",
                    "d1", "{\"kind\":\"sbom_published\"}", "satisfied", null, answered, signedOff, "2 repositories publish an SBOM",
                    "e1", "{}") : i == 2 ? new ChecklistStatement.Measured("sign_off", "coverage", "d2", "{}", "no_data",
                    "never_scanned", null, signedOff, "nothing measured", "e2", "{}") : null;
            List<ChecklistStatement.Proof> proofs = i == 0 ? List.of(
                    new ChecklistStatement.Proof(1, "file", null, "report.pdf", "application/pdf", 1234L, "aa", LocalDate.of(2026, 5, 1),
                            LocalDate.of(2027, 5, 1), "alice", answered, null, null),
                    new ChecklistStatement.Proof(2, "link", "https://wiki.example/x", null, null, null, null, LocalDate.of(2026, 4, 1),
                            null, "alice", answered, null, null),
                    new ChecklistStatement.Proof(3, "link", "https://old.example", null, null, null, null, LocalDate.of(2026, 3, 1),
                            null, "alice", answered, "bob", signedOff)) : List.of();
            lines.add(new ChecklistStatement.Line(100 + i, item.key().value(), item.position(), item.row(), item.domain(),
                    item.objective(), item.control(), item.contact(), item.kpi(), item.contentDigest(),
                    item.evidence().kind().wireName(), item.evidence().validityMonths().orElse(null), answer,
                    answer == null ? List.of() : List.of(answer), measured,
                    measured == null ? Reconciliation.NOT_MEASURED_HERE.wireName() : "declared_not_measured", proofs));
        }
        ChecklistStatement statement = new ChecklistStatement(ChecklistStatement.FORM, "signed_off", true,
                new ChecklistStatement.Project(7, "Payments — été"), 3,
                new ChecklistStatement.Template("release", "Release checklist", 2, "v2 (2026)", read.sha256()),
                new ChecklistStatement.Header("Payments — été", "alice", signedOff),
                new ChecklistStatement.Act("alice", opened), new ChecklistStatement.Act("bob", answered),
                new ChecklistStatement.Act("erin", signedOff), true, "1.0.0", signedOff, lines);

        ObjectMapper json = new ObjectMapper().registerModule(new JavaTimeModule())
                .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
        byte[] text = json.writerWithDefaultPrettyPrinter().writeValueAsBytes(statement);
        System.out.println("pub const STATEMENT_JSON: &str = " + Checklists.q(new String(text, "UTF-8")) + ";");

        byte[] rendered = ChecklistRenderer.render(template, layout, statement);
        System.out.println("// ChecklistRenderer.render: name, SHA-256 of the content, stored");
        System.out.println("pub const RENDERED: &[(&str, &str, bool)] = &[");
        try (ZipInputStream zip = new ZipInputStream(new ByteArrayInputStream(rendered))) {
            for (ZipEntry entry = zip.getNextEntry(); entry != null; entry = zip.getNextEntry()) {
                byte[] content = zip.readAllBytes();
                System.out.println("    (" + Checklists.q(entry.getName()) + ", " + Checklists.q(HexFormat.of().formatHex(
                        MessageDigest.getInstance("SHA-256").digest(content))) + ", " + (entry.getMethod() == ZipEntry.STORED) + "),");
                if (args.length > 0 && entry.getName().equals(args[0])) {
                    System.err.println(new String(content, "UTF-8"));
                }
            }
        }
        System.out.println("];");
    }
}
