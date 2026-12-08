// The four PDF documents (vectispire-server/tests/java_parity_pdf.rs): what Java's own renderers draw —
// PostureReport (GET /targets/{kind}/{id}/posture.pdf), ComplianceReportPdf (GET /compliance/export.pdf),
// TriageHistoryReport (GET /history/repositories/{id}/export.pdf) and OwaspReportPdf
// (GET /repositories/{id}/owasp-review/export.pdf) — on fixed inputs, and ReportCursor's measurements.
//
//   java … Reports.java metrics        — prints the Rust table of what PDFBox's Standard-14 Helvetica and
//                                         Helvetica-Bold can encode (ReportCursor.canEncode) and each
//                                         character's width (PDFont.getStringWidth), and A4's float sides:
//                                         vectispire-server/src/pdf/helvetica.rs.
//   java … Reports.java render <dir>   — writes each fixture's PDF into <dir>, the files
//                                         vectispire-server/tests/java_pdf/*.pdf. The Rust test renders the
//                                         same inputs and compares, page by page, every string drawn, its
//                                         position, size, weight and colour, and every rule and band.
//
// The PDFs are not compared byte for byte (PDFBox and pdf-writer write different files): what is compared
// is what a reader sees. **The inputs below are written again in the Rust test**: a change to one is a
// change to the other.
//
// **Not JDK only**: the renderers are vectispire-core's own classes, on PDFBox 3.0.8 as the build pins it,
// and vectispire-common's, compiled from source with this driver. From the repository's root:
//
//   J=vectispire-java; M=~/.m2/repository; P=<a directory holding the five jars below>
//   CP=$P/pdfbox-3.0.8.jar:$P/pdfbox-io-3.0.8.jar:$P/fontbox-3.0.8.jar:$P/commons-logging-1.3.5.jar:\
//   $P/jackson-annotations-2.22.jar:$M/io/swagger/core/v3/swagger-annotations-jakarta/2.2.28/swagger-annotations-jakarta-2.2.28.jar
//   javac -nowarn -proc:none -d /tmp/reports -cp $CP \
//     -sourcepath $J/vectispire-common/src/main/java:$J/vectispire-core/src/main/java vectispire-rust/parity/Reports.java
//   java -cp /tmp/reports:$CP Reports render vectispire-rust/crates/vectispire-server/tests/java_pdf
//   java -cp /tmp/reports:$CP Reports metrics > vectispire-rust/crates/vectispire-server/src/pdf/helvetica.rs
//
// (the jars: Maven Central's org.apache.pdfbox:{pdfbox,pdfbox-io,fontbox}:3.0.8,
// commons-logging:commons-logging:1.3.5 and com.fasterxml.jackson.core:jackson-annotations:2.22, their SHA-1
// checked against the repository's. PDFBox logs that it indexes the system's fonts on its first run: the
// Standard-14 widths it measures with come from its own AFM files, not from them.)
import com.asmolabs.vectispire.common.domain.aireview.AdviceLanguage;
import com.asmolabs.vectispire.common.domain.compliance.ComplianceControl;
import com.asmolabs.vectispire.common.domain.compliance.ComplianceEvaluation;
import com.asmolabs.vectispire.common.domain.compliance.ComplianceFramework;
import com.asmolabs.vectispire.common.domain.exports.ExportableIssue;
import com.asmolabs.vectispire.common.domain.gate.Observation;
import com.asmolabs.vectispire.common.domain.issues.FindingType;
import com.asmolabs.vectispire.common.domain.issues.RemediationSla;
import com.asmolabs.vectispire.common.domain.issues.Severity;
import com.asmolabs.vectispire.common.domain.issues.TriageStatus;
import com.asmolabs.vectispire.common.domain.owasp.OwaspCoverage;
import com.asmolabs.vectispire.common.domain.plugins.Language;
import com.asmolabs.vectispire.common.domain.targets.ScanTarget;
import com.asmolabs.vectispire.core.compliance.internal.ComplianceReportPdf;
import com.asmolabs.vectispire.core.compliance.internal.OwaspReportPdf;
import com.asmolabs.vectispire.core.exports.internal.PostureReport;
import com.asmolabs.vectispire.core.issues.TriageHistory;
import com.asmolabs.vectispire.core.issues.TriageHistoryReport;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.font.PDFont;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;

public class Reports {

    static final Instant GENERATED = Instant.parse("2026-06-01T12:00:00Z");

    public static void main(String[] args) throws Exception {
        switch (args[0]) {
            case "metrics" -> metrics();
            case "render" -> render(Path.of(args[1]));
            default -> throw new IllegalArgumentException(args[0]);
        }
    }

    // ------------------------------------------------------------------------------------------ metrics

    static void metrics() throws Exception {
        PDFont regular = new PDType1Font(Standard14Fonts.FontName.HELVETICA);
        PDFont bold = new PDType1Font(Standard14Fonts.FontName.HELVETICA_BOLD);
        System.out.println("// Generated by `java vectispire-rust/parity/Reports.java metrics` (PDFBox 3.0.8): every UTF-16 unit");
        System.out.println("// `ReportCursor.canEncode` accepts for Standard-14 Helvetica, with `PDFont.getStringWidth` of it in");
        System.out.println("// Helvetica and in Helvetica-Bold, in thousandths of the font size. Do not edit by hand.");
        System.out.println();
        System.out.println("/// A4's sides as PDFBox computes them in `float` (`PDRectangle.A4`).");
        System.out.println("pub const A4_WIDTH: f32 = " + PDRectangle.A4.getWidth() + ";");
        System.out.println("pub const A4_HEIGHT: f32 = " + PDRectangle.A4.getHeight() + ";");
        System.out.println();
        System.out.println("/// `(unit, regular width, bold width)`, sorted by unit.");
        System.out.println("pub const WIDTHS: &[(u16, f32, f32)] = &[");
        for (int c = 0; c <= 0xFFFF; c++) {
            String s = String.valueOf((char) c);
            if (c < 32 || !encodes(regular, s)) {
                continue;
            }
            if (!encodes(bold, s)) {
                throw new IllegalStateException("bold differs at " + c);
            }
            System.out.printf("    (0x%04X, %s, %s),%n", c, Float.toString(regular.getStringWidth(s)),
                    Float.toString(bold.getStringWidth(s)));
        }
        System.out.println("];");
    }

    static boolean encodes(PDFont font, String s) {
        try {
            font.encode(s);
            return true;
        } catch (Exception unsupported) {
            return false;
        }
    }

    // ------------------------------------------------------------------------------------------- render

    static void render(Path dir) throws Exception {
        Files.createDirectories(dir);
        Files.write(dir.resolve("posture-observed.pdf"), postureObserved());
        Files.write(dir.resolve("posture-unobserved.pdf"), postureUnobserved());
        Files.write(dir.resolve("posture-long.pdf"), postureLong());
        Files.write(dir.resolve("compliance-estate.pdf"), complianceEstate());
        Files.write(dir.resolve("compliance-unmeasured.pdf"), complianceUnmeasured());
        Files.write(dir.resolve("history-decided.pdf"), historyDecided());
        Files.write(dir.resolve("history-undecided.pdf"), historyUndecided());
        Files.write(dir.resolve("owasp-english.pdf"), owaspEnglish());
        Files.write(dir.resolve("owasp-french.pdf"), owaspFrench());
        Files.write(dir.resolve("owasp-long.pdf"), owaspLong());
    }

    static final RemediationSla SLA = new RemediationSla(Map.of(
            Severity.CRITICAL, Duration.ofDays(15),
            Severity.HIGH, Duration.ofDays(30),
            Severity.MEDIUM, Duration.ofDays(90),
            Severity.LOW, Duration.ofDays(180)));

    static byte[] postureObserved() {
        List<ExportableIssue> issues = List.of(
                ExportableIssue.builder().id(1).identifier("CVE-2026-1234").severity(Severity.HIGH).kev(true)
                        .packageName("openssl").packageVersion("3.0.1").fixVersions("3.0.14")
                        .triageStatus(TriageStatus.UNDER_REVIEW).firstSeenAt(Instant.parse("2026-04-01T00:00:00Z")).build(),
                ExportableIssue.builder().id(2).identifier("GHSA-abcd-efgh-ijkl-and-a-long-tail").severity(Severity.CRITICAL)
                        .packageName("com.example.some-very-long-artifact-name-that-overflows").packageVersion("1.2.3-SNAPSHOT")
                        .fixVersions("1.2.4, 1.3.0, 2.0.0-beta.1, 2.0.0").triageStatus(TriageStatus.UNDER_REVIEW)
                        .firstSeenAt(Instant.parse("2026-05-30T00:00:00Z")).build(),
                ExportableIssue.builder().id(3).severity(Severity.MEDIUM).filePath("src/main/java/App.java")
                        .triageStatus(TriageStatus.NOT_AFFECTED).firstSeenAt(Instant.parse("2025-01-01T00:00:00Z")).build(),
                ExportableIssue.builder().id(4).identifier("  ").severity(Severity.LOW).packageName("zlib").fixVersions(" ")
                        .resolved(true).firstSeenAt(Instant.parse("2025-01-01T00:00:00Z")).build(),
                ExportableIssue.builder().id(5).identifier("VECTI-EOL-1").severity(Severity.UNKNOWN)
                        .packageName("Café € — «déjà»").packageVersion("1.0").build(),
                ExportableIssue.builder().id(6).identifier("CVE-2026-9").severity(Severity.CRITICAL).kev(true)
                        .packageName("log4j-core").packageVersion("2.14.1").triageStatus(TriageStatus.AFFECTED)
                        .firstSeenAt(Instant.parse("2026-05-01T00:00:00Z")).build());
        return PostureReport.render(new PostureReport.Subject(
                "org/project", "repository", false, true, "ok", "the global policy v3",
                Instant.parse("2026-05-02T10:15:30Z"), GENERATED, "Vectispire"), issues, SLA);
    }

    static byte[] postureUnobserved() {
        return PostureReport.render(new PostureReport.Subject(
                "registry.example/app:1.0", "container", true, false, "never scanned",
                "the application's default policy", null, GENERATED, " "), List.of(), SLA);
    }

    static byte[] postureLong() {
        List<ExportableIssue> issues = new ArrayList<>();
        for (int i = 0; i < 130; i++) {
            issues.add(ExportableIssue.builder().id(i + 1).identifier("CVE-2026-" + (1000 + i))
                    .severity(Severity.values()[i % 6]).packageName("package-" + i).packageVersion("1." + i)
                    .fixVersions(i % 3 == 0 ? null : "1." + (i + 1)).triageStatus(TriageStatus.UNDER_REVIEW)
                    .firstSeenAt(GENERATED.minus(Duration.ofDays(i))).build());
        }
        return PostureReport.render(new PostureReport.Subject(
                "Acme Sécurité Platform", "repository", false, false, "last scan failed", "the target's policy v12",
                Instant.parse("2026-05-31T23:59:59Z"), GENERATED, "Acme Sécurité"), issues, SLA);
    }

    // ------------------------------------------------------------------------------------------ compliance

    static final ComplianceControl.Status[] CYCLE = {
        ComplianceControl.Status.COMPLIANT, ComplianceControl.Status.PARTIAL,
        ComplianceControl.Status.NON_COMPLIANT, ComplianceControl.Status.NO_DATA
    };

    /** Every framework, every control, the four statuses in turn; the texts long enough to wrap. */
    static List<ComplianceEvaluation> evaluations(int shift) {
        List<ComplianceEvaluation> evaluations = new ArrayList<>();
        int f = 0;
        for (ComplianceFramework framework : ComplianceFramework.values()) {
            List<ComplianceEvaluation.ControlAssessment> controls = new ArrayList<>();
            int c = 0;
            for (ComplianceControl control : framework.getControls()) {
                ComplianceControl.Status status = CYCLE[(c + shift) % 4];
                int score = status == ComplianceControl.Status.NO_DATA ? 0 : 100 - 27 * ((c + shift) % 4);
                controls.add(new ComplianceEvaluation.ControlAssessment(control, status, score,
                        c % 2 == 0
                                ? "3 of 7 monitored targets carry open critical findings past their window."
                                : "Measured over 12 targets: every one of them was scanned within the freshness window of 30 days, and none carries an open finding of this kind.",
                        c % 3 == 0 ? "None required." : "Triage the open findings, fix or accept them with a justification, and rescan."));
                c++;
            }
            ComplianceControl.Status overall = CYCLE[(f + shift) % 4];
            evaluations.add(new ComplianceEvaluation(framework,
                    overall == ComplianceControl.Status.NO_DATA ? 0 : 91 - 20 * ((f + shift) % 4), overall, controls));
            f++;
        }
        return evaluations;
    }

    static byte[] complianceEstate() {
        return ComplianceReportPdf.render(new ComplianceReportPdf.Subject(GENERATED, 7, 4, 12.5, 3, "Vectispire"),
                evaluations(0));
    }

    static byte[] complianceUnmeasured() {
        return ComplianceReportPdf.render(new ComplianceReportPdf.Subject(GENERATED, 0, 0, null, 0, "Acme Sécurité"),
                evaluations(3).subList(0, 2));
    }

    // ------------------------------------------------------------------------------------------- history

    static final Instant DETECTED = Instant.parse("2026-03-03T08:00:00Z");
    static final Instant DECIDED = Instant.parse("2026-03-07T14:30:00Z");

    static byte[] historyDecided() {
        TriageHistory.Repository repository = new TriageHistory.Repository(4L, "Arm Libs Spring",
                "ssh://bitbucket.example.com/art/basalt-libs-spring.git", "master", "2.4.1", "maven", 3, DECIDED, 2, 4);
        List<TriageHistory.Decision> decisions = List.of(
                new TriageHistory.Decision("under_review", "not_affected", "vulnerable_code_not_in_execute_path",
                        "The affected module is not compiled in.", "alice", "manual", DECIDED, null, 12L, "2.4.1", null, null),
                new TriageHistory.Decision("fixed", "under_review", null, null, null, "reopen",
                        Instant.parse("2026-03-09T00:00:00Z"), null, 12L, null, Instant.parse("2026-03-05T09:00:00Z"), null),
                new TriageHistory.Decision("not_affected", "under_review", null, "  ", null, "expiry",
                        Instant.parse("2026-04-09T00:00:00Z"), null, null, null, null, null),
                new TriageHistory.Decision("under_review", "pending_approval", "inline_mitigations_already_exist",
                        "A comment long enough to be cut at a hundred and ten characters, with \"quotes\" and a formula =1+1 inside it.",
                        "bob-the-reviewer-with-a-long-name", "manual", DECIDED, null, 12L, "2.4.1-SNAPSHOT-with-a-long-suffix", null,
                        "will_not_fix"));
        TriageHistory.ObservedIssue decided = new TriageHistory.ObservedIssue(7L, "vulnerability", "CVE-2026-1234", "high",
                "org.springframework:spring-web", "6.1.2", null, "open", "pending_approval", DETECTED, null, decisions);
        TriageHistory.ObservedIssue untouched = new TriageHistory.ObservedIssue(8L, "sast", null, null, null, null,
                "src/main/java/com/example/very/deep/package/Controller.java", "resolved", null, DETECTED, DECIDED, List.of());
        TriageHistory.ObservedIssue blank = new TriageHistory.ObservedIssue(9L, "secret", " ", " ", "left-pad", null, null,
                " ", " ", DETECTED, null, List.of());
        List<TriageHistory.Scan> scans = List.of(
                new TriageHistory.Scan(12L, "completed", "master", "2.4.1", "maven", DECIDED, 1200L, 1, 1, 0,
                        null, List.of(decided, untouched, blank)),
                new TriageHistory.Scan(11L, "completed", "release/2.4", null, null, DETECTED, null, 2, 0, 1,
                        "The SBOM step did not run: syft exited with status 1 after reading the lockfile, which was malformed at line 3.",
                        List.of(untouched)),
                new TriageHistory.Scan(10L, "failed", "master", "2.4.0", "maven", Instant.parse("2026-03-01T00:00:00Z"), null,
                        0, 0, 0, " ", List.of()));
        return TriageHistoryReport.render(repository, scans, GENERATED, "Vectispire");
    }

    static byte[] historyUndecided() {
        TriageHistory.Repository repository = new TriageHistory.Repository(5L,
                "https://git.example.com/team/app.git", "https://git.example.com/team/app.git", null, null, null, 0, null, 0, 0);
        return TriageHistoryReport.render(repository, List.of(), GENERATED, "Acme Sécurité");
    }

    // --------------------------------------------------------------------------------------------- owasp

    /** OwaspReportPdfTest's grid. */
    static final OwaspCoverage.Grid GRID = OwaspCoverage.assess(new OwaspCoverage.Measurement(
            true,
            true,
            Map.of(FindingType.SECRET, 2L, FindingType.VULNERABILITY, 0L, FindingType.EOL, 0L, FindingType.IAC, 0L),
            Set.of("A03"),
            Map.of(),
            List.of(
                    new OwaspCoverage.Evidence(
                            new ScanTarget.Repository(1),
                            Observation.OK,
                            Optional.of(EnumSet.of(FindingType.VULNERABILITY, FindingType.EOL, FindingType.LICENSE,
                                    FindingType.SECRET, FindingType.SAST)),
                            Optional.of(Set.of(Language.JAVA)),
                            Optional.of(Set.of("A03"))),
                    OwaspCoverage.Evidence.neverScanned(new ScanTarget.Repository(2)))));

    static final String MARKDOWN = """
            # OWASP Top 10 review of Arm Libs Spring

            The **openssl** dependency is behind, and the scan read *every* module of the tree.

            ## A06 — Vulnerable and Outdated Components

            - Bump openssl to 3.0.14
            - Rebuild the base image, then rescan so that the backlog reflects what actually ships in production rather than what shipped last month
            1. Triage the backlog
            2. Close what is fixed

            > The model cannot see runtime configuration: what it says of A05 is a guess.

            ### Evidence

            | Identifier | Why it matters |
            |---|---|
            | CVE-2026-1234 | Remote code execution in a parser reachable from every public endpoint of the service. |
            | GHSA-1 |

            ## A03 — Injection
            A finding.
            Plain text that is neither a heading nor a list, kept as written.
            """;

    static final OwaspReportPdf.Subject SUBJECT = new OwaspReportPdf.Subject(
            "Arm Libs Spring", "master", "1.17.6", "gemma4:26b", 32L, Instant.parse("2026-08-21T05:03:00Z"),
            Instant.parse("2026-08-21T07:30:00Z"), 38, "Vectispire", false);

    static byte[] owaspEnglish() {
        return OwaspReportPdf.render(SUBJECT, MARKDOWN, GRID, AdviceLanguage.ENGLISH);
    }

    static byte[] owaspFrench() {
        OwaspReportPdf.Subject placed = new OwaspReportPdf.Subject(
                "Arm Libs Spring", "main", " ", "gemma4:e4b", 33L, null, Instant.parse("2026-08-22T00:00:00Z"), 0,
                "Acme Sécurité", true);
        return OwaspReportPdf.render(placed, "", GRID, AdviceLanguage.FRENCH);
    }

    static byte[] owaspLong() {
        StringBuilder markdown = new StringBuilder();
        for (int index = 0; index < 120; index++) {
            markdown.append("## A0").append((index % 9) + 1).append(" — Category\n")
                    .append("Finding number ").append(index).append(" with a sentence about it.\n\n");
        }
        return OwaspReportPdf.render(SUBJECT, markdown.toString(), GRID, AdviceLanguage.ENGLISH);
    }
}
