// Golden values for the compliance assessment a client reads on GET /api/v1/compliance/summary,
// GET /api/v1/compliance/frameworks/{framework} and GET /api/v1/projects/{id}/compliance — CI/CD contracts.
//
// The classes after `Compliance` are vectispire-common's ComplianceControl, ComplianceEvaluation,
// ComplianceFramework, ComplianceEngine and MttrCalculator **copied verbatim** (package, imports and the
// top-level `public` dropped; InvalidInputException is IllegalArgumentException; Severity is the enum's
// constants). JDK only, no classpath.
//
// Writes vectispire-domain/tests/golden/compliance_*.jsonl (parity/Jsonl.java), read by java_parity_compliance.rs:
// identifiers (fromIdentifier), platforms (the platform postures the assessments run on), assessments (each posture
// on a platform: the SHA-256 of evaluateAll's JSON and TargetScores.of), documents (two of those JSONs in full) and
// mttr (MttrCalculator.calculate).
// Regenerate: java vectispire-rust/parity/Compliance.java
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.*;

public class Compliance {

    public static void main(String[] args) throws Exception {
        identifiers();
        engine();
        mttr();
    }

    static Jsonl golden(String name) { return new Jsonl("vectispire-domain", name); }

    /** JSON as Jackson writes these records: components in declaration order, enums by name. */
    static String json(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.append('"').toString();
    }

    static String json(ComplianceEvaluation e) {
        StringBuilder b = new StringBuilder();
        b.append("{\"framework\":").append(json(e.framework().name()))
                .append(",\"scorePercentage\":").append(e.scorePercentage())
                .append(",\"overallStatus\":").append(json(e.overallStatus().name()))
                .append(",\"controls\":[");
        for (int i = 0; i < e.controls().size(); i++) {
            ComplianceEvaluation.ControlAssessment a = e.controls().get(i);
            if (i > 0) b.append(',');
            b.append("{\"control\":{\"id\":").append(json(a.control().id()))
                    .append(",\"name\":").append(json(a.control().name()))
                    .append(",\"requirement\":").append(json(a.control().requirement()))
                    .append(",\"category\":").append(json(a.control().category().name()))
                    .append("},\"status\":").append(json(a.status().name()))
                    .append(",\"scorePercentage\":").append(a.scorePercentage())
                    .append(",\"details\":").append(json(a.details()))
                    .append(",\"remediationGuidance\":").append(json(a.remediationGuidance()))
                    .append('}');
        }
        return b.append("]}").toString();
    }

    static String json(List<ComplianceEvaluation> all) {
        StringJoiner j = new StringJoiner(",", "[", "]");
        all.forEach(e -> j.add(json(e)));
        return j.toString();
    }

    static String sha(String v) throws Exception {
        StringBuilder s = new StringBuilder();
        for (byte x : MessageDigest.getInstance("SHA-256").digest(v.getBytes(StandardCharsets.UTF_8))) s.append(String.format("%02x", x));
        return s.toString();
    }

    static void identifiers() {
        String[] values = {"NIS2", "nis_2", "NIS-2", " iso-27001 ", "ISO_27001", "iso27001", "eu_cra", "EU-CRA", "dora",
                "DORA", "pci_dss", "PCI-DSS", "pcidss", "soc-2", "SOC_2", "soc2", "", " ", "gdpr", "NIS 2", "n-i-s-2",
                " dora", "dora\t", "ıso27001", "pcİ_dss", "nis\u001f2"};
        Jsonl out = golden("compliance_identifiers.jsonl");
        for (int i = 0; i < values.length; i++) {
            String v = values[i];
            try {
                out.add("identifier-%02d".formatted(i), "value", v, "framework", ComplianceFramework.fromIdentifier(v).name());
            } catch (IllegalArgumentException e) {
                out.add("identifier-%02d".formatted(i), "value", v, "error", e.getMessage());
            }
        }
        out.close();
    }

    /** ComplianceService.TargetScores.of, copied. */
    static Map<String, Object> targetScores(List<ComplianceEvaluation> evaluations) {
        Map<String, Integer> scores = new LinkedHashMap<>();
        evaluations.stream()
                .filter(evaluation -> evaluation.overallStatus().measured())
                .forEach(evaluation -> scores.put(evaluation.framework().name(), evaluation.scorePercentage()));
        if (scores.isEmpty()) {
            return Jsonl.obj("average", 0, "status", "NO_DATA");
        }
        int average = (int) Math.round(scores.values().stream().mapToInt(Integer::intValue).average().orElse(0));
        String status = average == 100 ? "COMPLIANT" : (average >= 70 ? "PARTIAL" : "NON_COMPLIANT");
        return Jsonl.obj("average", average, "status", status);
    }

    static final ComplianceEngine.PlatformPosture[] PLATFORMS = {
            ComplianceEngine.PlatformPosture.FULLY_ENABLED,
            new ComplianceEngine.PlatformPosture(false, false, false, false, false, true, new ComplianceEngine.PasswordAccounts(3, 2)),
            new ComplianceEngine.PlatformPosture(true, false, false, true, false, true, new ComplianceEngine.PasswordAccounts(4, 0)),
            new ComplianceEngine.PlatformPosture(true, false, true, false, false, true, new ComplianceEngine.PasswordAccounts(0, 0)),
            new ComplianceEngine.PlatformPosture(false, false, true, true, true, true, new ComplianceEngine.PasswordAccounts(0, 0)),
            new ComplianceEngine.PlatformPosture(true, false, false, false, false, true, new ComplianceEngine.PasswordAccounts(1, 1)),
    };

    static final String[] PLATFORM_NAMES = {"fully-enabled", "nothing-enabled", "encrypted-four-eyes",
            "encrypted-audit-mirror", "mirror-four-eyes-sso", "encrypted-one-account-without-mfa"};

    static Object[] platform(ComplianceEngine.PlatformPosture p) {
        return new Object[] {"encryptionConfigured", p.encryptionConfigured(), "externalKms", p.externalKms(),
                "auditMirrorConfigured", p.auditMirrorConfigured(), "fourEyesRequired", p.fourEyesRequired(),
                "singleSignOnConfigured", p.singleSignOnConfigured(), "passwordLoginOpen", p.passwordLoginOpen(),
                "passwordAccounts", Jsonl.obj("accounts", p.passwordAccounts().accounts(),
                        "withoutSecondFactor", p.passwordAccounts().withoutSecondFactor())};
    }

    static Map<String, Object> posture(long[] v) {
        return Jsonl.obj("totalTargets", v[0], "scannedTargets", v[1], "freshlyScannedTargets", v[2],
                "freshnessWindowDays", v[3], "gatePassingTargets", v[4], "criticalIssues", v[5], "highIssues", v[6],
                "mediumIssues", v[7], "lowIssues", v[8], "kevIssues", v[9], "overdueIssues", v[10], "secretIssues", v[11],
                "sastIssues", v[12], "iacIssues", v[13], "targetsWithSbom", v[14], "auditChainValid", v[15] == 1);
    }

    static void engine() throws Exception {
        List<long[]> inputs = new ArrayList<>();
        // total, scanned, fresh, window, passing, critical, high, medium, low, kev, overdue, secrets, sast, iac, sbom, audit
        long[][] fixed = {
                {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
                {0, 0, 0, 30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
                {3, 0, 0, 30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
                {1, 1, 1, 30, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1},
                {1, 1, 0, 30, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1},
                {1, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1},
                {10, 9, 7, 30, 6, 2, 6, 3, 1, 1, 3, 1, 4, 2, 5, 1},
                {10, 10, 10, 30, 10, 1, 5, 0, 0, 0, 0, 0, 0, 0, 10, 1},
                {7, 7, 7, 14, 3, 3, 9, 9, 9, 3, 5, 5, 17, 8, 2, 0},
                {3, 3, 3, 30, 2, 107374183, 1, 0, 0, 0, 0, 0, 0, 0, 3, 1},
                {3, 3, 3, 30, 2, 0, 0, 0, 0, 143165577, 0, 0, 0, 0, 3, 1},
                {3, 3, 3, 30, 2, 0, 0, 0, 0, 0, 214748365, 0, 0, 0, 3, 1},
                {3, 3, 3, 30, 2, 0, 0, 0, 0, 0, 0, 85899346, 0, 0, 3, 1},
                {3, 3, 3, 30, 2, 0, 0, 0, 0, 0, 0, 0, 429496730, 0, 3, 1},
                {3, 3, 3, 30, 2, 0, 0, 0, 0, 0, 0, 0, 0, 214748365, 3, 1},
                {3, 3, 3, 30, 2, 4294967297L, 0, 0, 0, 4294967298L, 0, 4294967299L, 4294967301L, 4294967303L, 3, 1},
                {3, 3, 3, 30, 2, -1, 0, 0, 0, 0, 0, 0, 0, 0, 3, 1},
                {3, 2, 5, 30, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 1},
                {6, 6, 5, 30, 5, 0, 6, 0, 0, 0, 0, 0, 0, 0, 5, 1},
                {6, 6, 6, 30, 5, 0, 5, 0, 0, 0, 0, 0, 0, 0, 5, 1},
                {200, 199, 198, 30, 133, 0, 0, 0, 0, 0, 1, 0, 0, 0, 199, 1},
                {3, 3, 3, 30, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1},
                {3, 3, 3, 30, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 1},
                {7, 7, 7, 30, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6, 1},
                {8, 8, 8, 30, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 1},
        };
        inputs.addAll(Arrays.asList(fixed));
        // A sweep, written out below: the Rust test reads the inputs, not a generator.
        Random random = new Random(20261207L);
        for (int i = 0; i < 300; i++) {
            long total = random.nextInt(12);
            long scanned = total == 0 ? 0 : random.nextInt((int) total + 1);
            long fresh = scanned == 0 ? 0 : random.nextInt((int) scanned + 1);
            long[] r = {total, scanned, fresh, random.nextBoolean() ? 30 : random.nextInt(4) * 7, total == 0 ? 0 : random.nextInt((int) total + 1),
                    random.nextInt(4), random.nextInt(9), random.nextInt(5), random.nextInt(5), random.nextInt(3), random.nextInt(6),
                    random.nextInt(5), random.nextInt(25), random.nextInt(9), total == 0 ? 0 : random.nextInt((int) total + 1), random.nextInt(8) == 0 ? 0 : 1};
            inputs.add(r);
        }
        Jsonl out = golden("compliance_assessments.jsonl");
        for (int n = 0; n < inputs.size(); n++) {
            long[] v = inputs.get(n);
            ComplianceEngine.PostureInput input = new ComplianceEngine.PostureInput((int) v[0], (int) v[1], (int) v[2], (int) v[3], (int) v[4],
                    v[5], v[6], v[7], v[8], v[9], v[10], v[11], v[12], v[13], (int) v[14], v[15] == 1);
            int p = n < fixed.length ? -1 : n % PLATFORMS.length;
            int[] platforms = p < 0 ? new int[] {0, 1, 2, 3, 4, 5} : new int[] {p};
            String name = n < fixed.length ? "fixed-%02d".formatted(n) : "sweep-%03d".formatted(n - fixed.length);
            for (int pi : platforms) {
                List<ComplianceEvaluation> all = ComplianceEngine.evaluateAll(input, PLATFORMS[pi]);
                out.add(name + "/" + PLATFORM_NAMES[pi], "posture", posture(v), "platform", PLATFORM_NAMES[pi],
                        "documentSha256", sha(json(all)), "targetScores", targetScores(all));
            }
        }
        out.close();
        Jsonl platforms = golden("compliance_platforms.jsonl");
        for (int i = 0; i < PLATFORMS.length; i++) platforms.add(PLATFORM_NAMES[i], platform(PLATFORMS[i]));
        platforms.close();
        // Two documents in full, so a divergence can be read rather than only detected.
        int[] shown = {6, 2};
        int[] on = {1, 0};
        Jsonl documents = golden("compliance_documents.jsonl");
        for (int i = 0; i < shown.length; i++) {
            long[] v = fixed[shown[i]];
            ComplianceEngine.PostureInput input = new ComplianceEngine.PostureInput((int) v[0], (int) v[1], (int) v[2], (int) v[3], (int) v[4],
                    v[5], v[6], v[7], v[8], v[9], v[10], v[11], v[12], v[13], (int) v[14], v[15] == 1);
            documents.add("fixed-%02d/%s".formatted(shown[i], PLATFORM_NAMES[on[i]]), "posture", posture(v),
                    "platform", PLATFORM_NAMES[on[i]], "document", Jsonl.raw(json(ComplianceEngine.evaluateAll(input, PLATFORMS[on[i]]))));
        }
        documents.close();
    }

    static void mttr() {
        Instant t = Instant.parse("2026-01-01T00:00:00Z");
        Object[][][] cases = {
                {},
                {{Severity.CRITICAL, 0L, 3600L}},
                {{Severity.CRITICAL, 0L, 86400L * 3}, {Severity.CRITICAL, 0L, 86400L * 4}, {Severity.HIGH, 0L, 86400L * 10 + 3599}},
                {{Severity.LOW, 0L, -1L}},
                {{Severity.LOW, 100L, null}, {Severity.MEDIUM, 0L, 86400L * 2 - 1}},
                {{Severity.UNKNOWN, 0L, 86400L * 7}, {Severity.NEGLIGIBLE, 0L, 86400L * 1}, {Severity.MEDIUM, 0L, 86400L * 5}, {Severity.MEDIUM, 0L, 86400L * 6}, {Severity.MEDIUM, 0L, 86400L * 6}},
                {{Severity.HIGH, 0L, 86400L * 1}, {Severity.HIGH, 0L, 86400L * 2}, {Severity.HIGH, 0L, 86400L * 2}},
                {{Severity.CRITICAL, 0L, 86400L * 400 + 86399}, {Severity.LOW, 5L, 5L}},
        };
        String[] names = {"nothing-resolved", "one-critical-in-an-hour", "two-critical-one-high-rounded",
                "resolved-before-first-seen", "one-unresolved-one-medium", "unknown-negligible-and-three-medium",
                "three-high", "four-hundred-days-and-a-zero"};
        Jsonl out = golden("compliance_mttr.jsonl");
        for (int n = 0; n < cases.length; n++) {
            List<MttrCalculator.ResolvedIssue> issues = new ArrayList<>();
            List<Object> in = new ArrayList<>();
            for (Object[] i : cases[n]) {
                Long r = (Long) i[2];
                issues.add(new MttrCalculator.ResolvedIssue((Severity) i[0], t.plusSeconds((Long) i[1]), r == null ? null : t.plusSeconds(r)));
                in.add(Jsonl.obj("severity", ((Severity) i[0]).name(), "firstSeenSeconds", i[1], "resolvedSeconds", r));
            }
            MttrCalculator.MttrResult m = MttrCalculator.calculate(issues);
            List<Object> by = new ArrayList<>();
            for (Severity s : Severity.values()) if (m.mttrBySeverityDays().containsKey(s)) by.add(Jsonl.obj("severity", s.name(), "days", m.mttrBySeverityDays().get(s)));
            out.add(names[n], "issues", in, "bySeverityDays", by, "overallDays", m.overallMttrDays(), "resolvedCount", m.resolvedCount());
        }
        out.close();
    }
}

enum Severity { CRITICAL, HIGH, MEDIUM, LOW, NEGLIGIBLE, UNKNOWN }

class InvalidInputException extends IllegalArgumentException {
    InvalidInputException(String message) { super(message); }
}

/**
 * A specific compliance requirement / control within a regulatory framework.
 */
record ComplianceControl(
        String id,
        String name,
        String requirement,
        Category category) {

    public enum Category {
        VULNERABILITY_MANAGEMENT,
        SUPPLY_CHAIN,
        SECRETS_MANAGEMENT,
        SECURE_CODING,
        INFRASTRUCTURE_AS_CODE,
        GOVERNANCE,
        AUDIT_AND_LOGGING
    }

    /**
     * A control's verdict, and a framework's.
     *
     * <p>The first three are a scale, best to worst, and their order is read ({@code worseOf} in the
     * engine). {@link #NO_DATA} is not on it: nothing was observed for the control to rest on.
     */
    public enum Status {
        COMPLIANT,
        PARTIAL,
        NON_COMPLIANT,
        /**
         * Nothing measured this control: no target has been scanned successfully (decision 0007 —
         * absent is not empty). <b>The engine read an empty estate as a clean one</b>: with no scan at
         * all, ISO 27001's secure coding, configuration and secrets controls read compliant on zero
         * findings nobody looked for, and the SoA called a declaration consistent with that.
         */
        NO_DATA;

        /** Whether this is a verdict at all — every status but {@link #NO_DATA}. */
        public boolean measured() {
            return this != NO_DATA;
        }
    }
}


/**
 * Result of evaluating one compliance framework.
 *
 * <p>{@code scorePercentage} is zero wherever the status is {@link ComplianceControl.Status#NO_DATA}, on
 * a control and on the framework: no measurement, not a measured zero — read the status first.
 */
record ComplianceEvaluation(
        ComplianceFramework framework,
        int scorePercentage,
        ComplianceControl.Status overallStatus,
        List<ControlAssessment> controls) {

    public record ControlAssessment(
            ComplianceControl control,
            ComplianceControl.Status status,
            int scorePercentage,
            String details,
            String remediationGuidance) {}
}


/**
 * Security and regulatory frameworks evaluated by Vectispire.
 */
enum ComplianceFramework {
    NIS_2(
            "NIS 2 Directive",
            "EU 2022/2555 — Cybersecurity Risk-Management & Supply Chain Security",
            List.of(
                    new ComplianceControl(
                            "NIS2-ART21-VULN",
                            "Vulnerability Handling & Remediation",
                            "All known vulnerabilities must be tracked with strict SLAs and zero unmitigated critical CVEs.",
                            ComplianceControl.Category.VULNERABILITY_MANAGEMENT),
                    new ComplianceControl(
                            "NIS2-ART21-SUPPLY",
                            "Supply Chain Security & Software Bill of Materials",
                            "Every software component and container image must maintain an active SBOM (Software Bill of Materials).",
                            ComplianceControl.Category.SUPPLY_CHAIN),
                    new ComplianceControl(
                            "NIS2-ART21-CRYPTO",
                            "Cryptography & Secrets Management",
                            "No plaintext credentials or hardcoded cryptographic keys in source code repositories.",
                            ComplianceControl.Category.SECRETS_MANAGEMENT),
                    new ComplianceControl(
                            "NIS2-ART21-GOV",
                            "Security Governance & Gate Enforcement",
                            "Deployment gates must enforce blocking security policies across all release artifacts.",
                            ComplianceControl.Category.GOVERNANCE))),

    ISO_27001(
            "ISO/IEC 27001:2022",
            "Information Security Management Systems — Annex A Controls",
            List.of(
                    new ComplianceControl(
                            "ISO-A.8.8",
                            "Management of Technical Vulnerabilities",
                            "Information about technical vulnerabilities must be obtained in a timely manner and evaluated.",
                            ComplianceControl.Category.VULNERABILITY_MANAGEMENT),
                    new ComplianceControl(
                            "ISO-A.8.28",
                            "Secure Coding Practices",
                            "Secure coding principles must be applied to software development through automated SAST analysis.",
                            ComplianceControl.Category.SECURE_CODING),
                    new ComplianceControl(
                            "ISO-A.8.9",
                            "Configuration & Infrastructure-as-Code Security",
                            "Security configurations in deployment manifests and infrastructure must be continuously validated.",
                            ComplianceControl.Category.INFRASTRUCTURE_AS_CODE),
                    new ComplianceControl(
                            "ISO-A.5.15",
                            "Access Control & Secrets Protection",
                            "Credentials, private keys, and API tokens must be strictly protected and never leaked in code.",
                            ComplianceControl.Category.SECRETS_MANAGEMENT))),

    EU_CRA(
            "Cyber Resilience Act (EU CRA)",
            "EU Cyber Resilience Act — Mandatory Cybersecurity Requirements for Digital Products",
            List.of(
                    new ComplianceControl(
                            "CRA-ART14-NOTIF",
                            "Actively Exploited Vulnerabilities — Art. 14(1) (CISA KEV)",
                            "Open critical, CISA KEV-listed and overdue vulnerabilities are counted: the starting point "
                                    + "of an Article 14 notification, applicable since 11 September 2026. The notification "
                                    + "itself is neither made nor tracked here.",
                            ComplianceControl.Category.VULNERABILITY_MANAGEMENT),
                    new ComplianceControl(
                            "CRA-ANNEX1-SBOM",
                            "Machine-Readable SBOM — Annex I, Part II (1)",
                            "All distributed software and container images must provide an active, machine-readable SBOM.",
                            ComplianceControl.Category.SUPPLY_CHAIN),
                    new ComplianceControl(
                            "CRA-ART13-LIFECYCLE",
                            "Third-Party Components & Support Period — Art. 13(5), 13(8)",
                            "Third-party packages and base images must be monitored for active security support and end-of-life status.",
                            ComplianceControl.Category.SUPPLY_CHAIN),
                    new ComplianceControl(
                            "CRA-ANNEX1-VULN",
                            "Vulnerability Handling & Security Updates — Annex I, Part II (2); Art. 13(8)",
                            "Zero unmitigated critical vulnerabilities and automated security patch availability.",
                            ComplianceControl.Category.VULNERABILITY_MANAGEMENT))),

    DORA(
            "DORA",
            "EU 2022/2554 — Digital Operational Resilience Act for Financial Entities",
            List.of(
                    new ComplianceControl(
                            "DORA-ART09-ICT",
                            "ICT Risk Management & Continuous Testing",
                            "Continuous automated vulnerability assessment must be conducted on all digital assets.",
                            ComplianceControl.Category.VULNERABILITY_MANAGEMENT),
                    new ComplianceControl(
                            "DORA-ART11-THIRD",
                            "Third-Party ICT Risk & Dependency Governance",
                            "External dependencies must be inventoried and monitored for critical vulnerabilities and end-of-life.",
                            ComplianceControl.Category.SUPPLY_CHAIN),
                    new ComplianceControl(
                            "DORA-ART13-SECRETS",
                            "Access Control & Secret Leakage Prevention",
                            "System authentication tokens and deployment keys must not be exposed in code or build pipelines.",
                            ComplianceControl.Category.SECRETS_MANAGEMENT),
                    new ComplianceControl(
                            "DORA-ART16-INCIDENT",
                            "Audit Trail & Evidence Retention",
                            "Security scans, findings, and triage decisions must maintain a tamper-evident audit trail.",
                            ComplianceControl.Category.AUDIT_AND_LOGGING))),

    PCI_DSS(
            "PCI-DSS v4.0",
            "Payment Card Industry Data Security Standard",
            List.of(
                    new ComplianceControl(
                            "PCI-REQ-6.3",
                            "Security in Software Development",
                            "Software development lifecycle must include automated scanning for vulnerabilities and common flaws.",
                            ComplianceControl.Category.SECURE_CODING),
                    new ComplianceControl(
                            "PCI-REQ-6.4",
                            "Public Vulnerability Remediation",
                            "High-risk and critical vulnerabilities must be resolved within established compliance windows.",
                            ComplianceControl.Category.VULNERABILITY_MANAGEMENT),
                    new ComplianceControl(
                            "PCI-REQ-6.5",
                            "Protection against Software Flaws & Secrets",
                            "Custom software must be free of exposed secrets and injection flaws prior to production release.",
                            ComplianceControl.Category.SECRETS_MANAGEMENT),
                    new ComplianceControl(
                            "PCI-REQ-10.2",
                            "Audit Log Implementation",
                            "Automated audit trails must record security-relevant events and access modifications.",
                            ComplianceControl.Category.AUDIT_AND_LOGGING))),

    SOC_2(
            "SOC 2",
            "AICPA Trust Services Criteria — Security, Availability & Confidentiality",
            List.of(
                    new ComplianceControl(
                            "SOC2-CC6.8",
                            "Preventing Unauthorized Changes & Malicious Code",
                            "Software development lifecycle must enforce automated code quality, SAST analysis, and deployment gate policies.",
                            ComplianceControl.Category.SECURE_CODING),
                    new ComplianceControl(
                            "SOC2-CC7.1",
                            "Vulnerability Assessment & Threat Detection",
                            "Continuous vulnerability scanning and remediation must be enforced with zero unmitigated critical CVEs.",
                            ComplianceControl.Category.VULNERABILITY_MANAGEMENT),
                    new ComplianceControl(
                            "SOC2-CC6.6",
                            "Logical Access & Secrets Management",
                            "Credentials, encryption keys, and authentication tokens must not be exposed in source repositories.",
                            ComplianceControl.Category.SECRETS_MANAGEMENT),
                    new ComplianceControl(
                            "SOC2-CC7.2",
                            "Security Incident Monitoring & Audit Logging",
                            "A tamper-evident audit trail, verified by its hash chain, must record sign-ins, decisions and configuration changes.",
                            ComplianceControl.Category.AUDIT_AND_LOGGING)));

    private final String title;
    private final String description;
    private final List<ComplianceControl> controls;

    ComplianceFramework(String title, String description, List<ComplianceControl> controls) {
        this.title = title;
        this.description = description;
        this.controls = controls;
    }

    public String getTitle() {
        return title;
    }

    public String getDescription() {
        return description;
    }

    public List<ComplianceControl> getControls() {
        return controls;
    }

    /**
     * The framework a path segment names, spelt the way people spell it: {@code ISO-27001},
     * {@code iso_27001} and {@code NIS2} all name one.
     *
     * <p>Upper-cased with {@link java.util.Locale#ROOT}: under a Turkish default locale {@code
     * "dora"} becomes {@code "DORA"} but {@code "pci_dss"} keeps a dotted capital I and names
     * nothing — which is how the route that parsed this with a bare {@code toUpperCase()} would have
     * refused a framework depending on the server's locale.
     *
     * @throws InvalidInputException for a value that names no framework, with the list of those
     *     that exist
     */
    public static ComplianceFramework fromIdentifier(String value) {
        String wanted = value == null ? "" : squeeze(value);
        return java.util.Arrays.stream(values())
                .filter(framework -> squeeze(framework.name()).equals(wanted))
                .findFirst()
                .orElseThrow(() -> new InvalidInputException("Unknown framework \"" + value + "\". Expected one of: "
                        + String.join(", ", java.util.Arrays.stream(values()).map(Enum::name).toList()) + "."));
    }

    /** Separators dropped and capitals kept, so the spellings above compare equal. */
    private static String squeeze(String value) {
        return value.trim().toUpperCase(java.util.Locale.ROOT).replace("-", "").replace("_", "");
    }
}


/**
 * Pure evaluation engine that assesses regulatory compliance from security state.
 */
final class ComplianceEngine {

    private ComplianceEngine() {}

    /**
     * Aggregated security posture input for compliance assessment.
     *
     * @param scannedTargets targets observed at all, ever. <b>This was declared and never read</b>
     *     until the freshness cap below: coverage was not a weak signal in the assessment, it was
     *     absent from it, and an estate nobody had scanned scored on its zero findings exactly
     *     like one that was genuinely clean
     * @param freshlyScannedTargets targets observed inside {@code freshnessWindowDays}.
     *     <b>Ever-scanned is a memory, not a control</b>: a repository looked at once two years
     *     ago satisfies "has been scanned" and says nothing about today, while every framework
     *     here carries a continuous-monitoring obligation that asks whether observation is current
     * @param freshnessWindowDays how recent an observation has to be to count. The operator's
     *     number, not this engine's — how often an estate must be looked at is a policy question
     */
    public record PostureInput(
            int totalTargets,
            int scannedTargets,
            int freshlyScannedTargets,
            int freshnessWindowDays,
            int gatePassingTargets,
            long criticalIssues,
            long highIssues,
            long mediumIssues,
            long lowIssues,
            long kevIssues,
            long overdueIssues,
            long secretIssues,
            long sastIssues,
            long iacIssues,
            int targetsWithSbom,
            boolean auditChainValid) {}

    /**
     * What the control plane has switched on, as opposed to what it found in the fleet.
     *
     * <p><b>Why this is a second input and not four more fields.</b> Everything in
     * {@link PostureInput} is a measurement of somebody else's code. Everything here is a
     * property of <em>this</em> deployment: whether it can encrypt what it stores, whether its
     * audit log has a second copy, whether it requires two people to grant an exemption. They are
     * different kinds of evidence and an assessor treats them differently — the first is a
     * finding, the second is a control.
     *
     * <p><b>The defect this closes.</b> The engine scored the fleet and never looked at the
     * platform. An instance running with no encryption key at all — deployment SSH keys it cannot
     * protect — scored 100/100 on "Access Control &amp; Secret Leakage Prevention", because the
     * only thing that control counted was how many secrets Gitleaks found in the repositories it
     * scanned. That is the same criticism this project makes of a CI pipeline that reports other
     * people's vulnerable dependencies and never looks at its own.
     *
     * @param encryptionConfigured a key is present, so a secret stored here can actually be
     *     encrypted. Without it the application still reads what it already holds and refuses new
     *     writes — which is why the absence is quiet and has to be reported here
     * @param externalKms key custody is Vault Transit rather than a local derivation. Not required
     *     by any control below, but it is what separates "encrypted" from "encrypted with a key
     *     held on the same host"
     * @param auditMirrorConfigured the audit log has a second copy outside the database. **The
     *     chain alone cannot detect the deletion of an entry nobody descends from** — the last one
     *     written, which is precisely the one an attacker wants gone. The mirror is what closes
     *     that, and an instance without one has an audit trail weaker than its score suggests
     * @param fourEyesRequired an exemption raised by a developer needs a second person. Off, the
     *     gate is advisory: whoever finds a vulnerability can dismiss it
     * @param singleSignOnConfigured an identity provider vouches for who is signing in. **The audit
     *     chain proves an entry was not altered; it does not prove the name on it.** That name is
     *     only worth what the sign-in behind it was worth, and this posture had no opinion on
     *     authentication at all — so a deployment could be reported compliant against PCI DSS and
     *     SOC 2, both of which require a second factor, while accepting a password and nothing else
     * @param passwordLoginOpen a local password is still exchangeable for a session. Beside a
     *     configured provider this is not neutral: it is a way around whatever second factor the
     *     realm enforces, which is the reason {@code VECTISPIRE_PASSWORD_LOGIN=false} exists
     * @param passwordAccounts the accounts that sign in with a local password, and how many of them
     *     have no TOTP second factor. <b>Without a provider this is what decides the identity
     *     ceiling</b>: the ceiling used to say "no second factor" for every such deployment, while
     *     each account can enrol one and sign-in then demands it
     */
    public record PlatformPosture(
            boolean encryptionConfigured,
            boolean externalKms,
            boolean auditMirrorConfigured,
            boolean fourEyesRequired,
            boolean singleSignOnConfigured,
            boolean passwordLoginOpen,
            PasswordAccounts passwordAccounts) {

        /**
         * Everything on. Named rather than written as four literals so a test that does not care
         * about the platform says so, and a test that does care is impossible to misread.
         */
        public static final PlatformPosture FULLY_ENABLED =
                new PlatformPosture(true, true, true, true, true, false, new PasswordAccounts(0, 0));
    }

    /**
     * @param accounts the active accounts holding a local password
     * @param withoutSecondFactor of those, the ones with no TOTP second factor enrolled
     */
    public record PasswordAccounts(long accounts, long withoutSecondFactor) {}

    /**
     * Evaluates all supported regulatory frameworks.
     */
    public static List<ComplianceEvaluation> evaluateAll(PostureInput input, PlatformPosture platform) {
        List<ComplianceEvaluation> evaluations = new ArrayList<>();
        for (ComplianceFramework framework : ComplianceFramework.values()) {
            evaluations.add(evaluate(framework, input, platform));
        }
        return List.copyOf(evaluations);
    }

    /**
     * Evaluates a single regulatory framework.
     */
    public static ComplianceEvaluation evaluate(
            ComplianceFramework framework, PostureInput input, PlatformPosture platform) {
        List<ComplianceEvaluation.ControlAssessment> assessments = new ArrayList<>();

        for (ComplianceControl control : framework.getControls()) {
            assessments.add(cappedByPlatform(evaluateControl(control, input), platform));
        }

        // A control with no data makes the framework's verdict no data too, even beside a measured
        // one: the only control measured on an unobserved estate is the audit trail's, and a framework
        // scored on it alone — SOC 2 "partial, 65 %" with nothing scanned — would present the
        // platform's sign-in policy as the estate's posture. The controls keep their own statuses.
        if (assessments.stream().anyMatch(assessment -> !assessment.status().measured())) {
            return new ComplianceEvaluation(framework, 0, ComplianceControl.Status.NO_DATA, assessments);
        }

        int totalScore = 0;
        int nonCompliantCount = 0;
        int partialCount = 0;

        for (ComplianceEvaluation.ControlAssessment assessment : assessments) {
            totalScore += assessment.scorePercentage();
            if (assessment.status() == ComplianceControl.Status.NON_COMPLIANT) {
                nonCompliantCount++;
            } else if (assessment.status() == ComplianceControl.Status.PARTIAL) {
                partialCount++;
            }
        }

        int overallScore = assessments.isEmpty() ? 100 : Math.round((float) totalScore / assessments.size());
        ComplianceControl.Status overallStatus;
        if (nonCompliantCount > 0 || overallScore < 70) {
            overallStatus = ComplianceControl.Status.NON_COMPLIANT;
        } else if (partialCount > 0 || overallScore < 95) {
            overallStatus = ComplianceControl.Status.PARTIAL;
        } else {
            overallStatus = ComplianceControl.Status.COMPLIANT;
        }

        return new ComplianceEvaluation(framework, overallScore, overallStatus, assessments);
    }

    private static ComplianceEvaluation.ControlAssessment evaluateControl(ComplianceControl control, PostureInput input) {
        if (control.category() != ComplianceControl.Category.AUDIT_AND_LOGGING && input.scannedTargets() == 0) {
            return noData(control, input);
        }
        return switch (control.category()) {
            case VULNERABILITY_MANAGEMENT -> evaluateVulnerabilities(control, input);
            case SUPPLY_CHAIN -> evaluateSupplyChain(control, input);
            case SECRETS_MANAGEMENT -> evaluateSecrets(control, input);
            case SECURE_CODING -> evaluateSecureCoding(control, input);
            case INFRASTRUCTURE_AS_CODE -> evaluateIaC(control, input);
            case GOVERNANCE -> evaluateGovernance(control, input);
            case AUDIT_AND_LOGGING -> evaluateAudit(control, input);
        };
    }

    /**
     * A control of the estate with no target ever observed: not measured, whatever the counts say.
     *
     * <p><b>Every control but the audit trail's reads the estate</b>, and on an estate nobody has
     * scanned each read something it had not seen. Secure coding, configuration and secrets scored
     * zero findings as compliant; vulnerability management, capped by coverage, read "1 target(s)
     * have never been scanned" as non-compliant on an instance with no target at all (the service
     * handed the engine at least one, to divide by); the SBOM and gate ratios failed on 0/1. None of
     * them measured anything. The audit trail's control reads this platform's own chain, which exists
     * without a scan, and is left to measure it.
     *
     * <p>Only when <em>nothing</em> was observed. An estate observed in part keeps the coverage cap,
     * which reads a never-scanned target as a failure of monitoring beside targets that were watched.
     */
    private static ComplianceEvaluation.ControlAssessment noData(ComplianceControl control, PostureInput input) {
        String details = input.totalTargets() == 0
                ? "No target is registered: nothing here measures this control yet."
                : "None of the " + input.totalTargets() + " target(s) has ever been scanned successfully: nothing "
                        + "here measures this control yet.";
        return new ComplianceEvaluation.ControlAssessment(control, ComplianceControl.Status.NO_DATA, 0, details,
                "Register and scan the estate: a control cannot be evidenced before anything has been observed.");
    }

    /**
     * Lowers an assessment when the platform capability the control rests on is switched off.
     *
     * <p><b>A cap, not a penalty.</b> The finding-based score keeps its meaning — zero leaked
     * secrets is still zero leaked secrets — but a control cannot be reported <em>compliant</em>
     * on the strength of evidence that does not cover it. The ceiling is deliberately generous:
     * the point is to stop the green tick, not to invent a number.
     *
     * <p><b>Why this is worth the noise it creates.</b> A compliance report is read by somebody
     * who will sign something on the strength of it. "Compliant" against a control whose
     * mechanism is off is worse than no report at all — it is the reader's own diligence,
     * returned to them as a conclusion. Every cap below therefore says which switch to flip.
     */
    private static ComplianceEvaluation.ControlAssessment cappedByPlatform(
            ComplianceEvaluation.ControlAssessment assessment, PlatformPosture platform) {

        return switch (assessment.control().category()) {
            case SECRETS_MANAGEMENT -> platform.encryptionConfigured()
                    ? assessment
                    : capped(assessment, 60,
                            "No encryption key is configured, so secrets stored by Vectispire itself "
                                    + "(deployment SSH keys, integration tokens) cannot be encrypted at rest — "
                                    + "this control counts only what was found in the scanned repositories",
                            "Set ENCRYPTION_KEY (or ENCRYPTION_KEY_FILE) and re-save the stored credentials.");

            // **Two ceilings here, and the second is about identity.** The first comes from what
            // the chain cannot prove of itself — that no entry was deleted. The second comes from
            // what it does not prove either: that the name an entry carries is that of the person
            // who acted. An intact chain on top of a shareable password is weaker traceability than
            // its score.
            case AUDIT_AND_LOGGING -> authenticationCap(platform.auditMirrorConfigured()
                    ? assessment
                    : capped(assessment, 70,
                            "No audit mirror is configured. The hash chain makes a modified entry detectable, "
                                    + "but it cannot detect the deletion of an entry nobody descends from — "
                                    + "the last one written, which is the one an attacker removes",
                            "Configure vectispire.audit.mirror-path and ship the file off the host, so the "
                                    + "deletion has to be performed twice in two media."), platform);

            case GOVERNANCE -> platform.fourEyesRequired()
                    ? assessment
                    : capped(assessment, 75,
                            "Four-eyes approval is disabled, so the account that raises an exemption can also "
                                    + "grant it — the gate verdict below is advisory rather than enforced",
                            "Enable triage_four_eyes_required so a dismissal needs a second person.");

            default -> assessment;
        };
    }

    /**
     * The ceiling that identity puts on accountability.
     *
     * <p>No provider and an account signing in with a password alone is the weakest: whoever signs
     * the report is vouching for that password. <b>A local TOTP second factor counts</b> — sign-in
     * demands the code of every account that enrolled one — so a deployment whose every password
     * account has enrolled is not "no second factor", which this ceiling used to say of every
     * deployment without a provider, sending its reader to a provider for a factor they already had.
     * It is still not the state the control describes, because each account chooses it: nothing
     * requires it of the next account, or keeps one from switching it off. That is the weakness of a
     * provider <em>beside</em> an open password — a second factor that can be walked around, the whole
     * reason {@code VECTISPIRE_PASSWORD_LOGIN=false} exists — and it takes the same ceiling. Both doors
     * closed but one is the state the control describes, and it is left alone.
     */
    private static ComplianceEvaluation.ControlAssessment authenticationCap(
            ComplianceEvaluation.ControlAssessment assessment, PlatformPosture platform) {

        if (!platform.singleSignOnConfigured()) {
            PasswordAccounts local = platform.passwordAccounts();
            if (local.accounts() > 0 && local.withoutSecondFactor() == 0) {
                return capped(assessment, 85,
                        "No identity provider is configured. Every one of the " + local.accounts() + " active "
                                + "account(s) holding a local password has enrolled a TOTP second factor, "
                                + "but each account chooses it: nothing here requires it of the next account, or "
                                + "keeps one from switching it off",
                        "Set VECTISPIRE_OIDC_ISSUER so the organisation's own authentication policy — "
                                + "including its second factor — stands behind every entry in this log.");
            }
            return capped(assessment, 65,
                    "No identity provider is configured, and " + local.withoutSecondFactor() + " of the "
                            + local.accounts() + " active account(s) holding a local password have no "
                            + "second factor. The audit chain proves an entry was not altered; it cannot prove "
                            + "the name on it belongs to the person who acted",
                    "Set VECTISPIRE_OIDC_ISSUER so the organisation's own authentication policy — "
                            + "including its second factor — stands behind every entry in this log, or have "
                            + "every account enrol a TOTP second factor under Account.");
        }
        if (platform.passwordLoginOpen()) {
            return capped(assessment, 85,
                    "An identity provider is configured, and local password sign-in is still open "
                            + "beside it. Whatever second factor the realm enforces can be walked "
                            + "around through the other door",
                    "Set VECTISPIRE_PASSWORD_LOGIN=false once single sign-on is verified working. "
                            + "It is refused, loudly, while no provider is configured.");
        }
        return assessment;
    }

    /**
     * Keeps the lower of the two scores, and never reports better than PARTIAL. A control with no data
     * keeps it — a cap stops a green tick, and there is none to stop; the note still says which switch
     * is off.
     */
    private static ComplianceEvaluation.ControlAssessment capped(
            ComplianceEvaluation.ControlAssessment assessment, int ceiling, String why, String how) {

        int score = Math.min(assessment.scorePercentage(), ceiling);
        ComplianceControl.Status status = switch (assessment.status()) {
            case NON_COMPLIANT, NO_DATA -> assessment.status();
            case COMPLIANT, PARTIAL -> ComplianceControl.Status.PARTIAL;
        };

        return new ComplianceEvaluation.ControlAssessment(
                assessment.control(),
                status,
                score,
                assessment.details() + " " + why + ".",
                why.isEmpty() ? assessment.remediationGuidance() : how + " " + assessment.remediationGuidance());
    }

    private static ComplianceEvaluation.ControlAssessment evaluateVulnerabilities(ComplianceControl control, PostureInput input) {
        int score = 100;
        List<String> notes = new ArrayList<>();
        List<String> guidance = new ArrayList<>();

        if (input.criticalIssues() > 0) {
            score -= Math.min(50, (int) input.criticalIssues() * 20);
            notes.add(input.criticalIssues() + " critical CVE(s) detected");
            guidance.add("Remediate or triage all critical CVEs immediately.");
        }
        if (input.kevIssues() > 0) {
            score -= Math.min(30, (int) input.kevIssues() * 15);
            notes.add(input.kevIssues() + " actively exploited CISA KEV vulnerability(ies)");
            guidance.add("Apply patches for CISA Known Exploited Vulnerabilities.");
        }
        if (input.overdueIssues() > 0) {
            score -= Math.min(40, (int) input.overdueIssues() * 10);
            notes.add(input.overdueIssues() + " vulnerability(ies) in SLA breach (overdue)");
            guidance.add("Resolve overdue findings to maintain compliance windows.");
        }
        if (input.highIssues() > 5) {
            score -= 10;
            notes.add(input.highIssues() + " high severity findings in backlog");
        }

        score = Math.max(0, score);
        ComplianceControl.Status status = statusForScore(score);
        String details = notes.isEmpty() ? "All vulnerabilities are within SLA thresholds with zero unmitigated criticals." : String.join(", ", notes) + ".";
        String remGuidance = guidance.isEmpty() ? "Maintain continuous vulnerability scanning and remediation cadence." : String.join(" ", guidance);

        return withCoverage(
                new ComplianceEvaluation.ControlAssessment(control, status, score, details, remGuidance), input);
    }

    /**
     * How many targets carry a component inventory, over how many exist.
     *
     * <p><b>{@code targetsWithSbom} used to be handed the observed-target count.</b> The two
     * arrive as the same kind of number in the same constructor, so nothing was wrong to look at:
     * the control simply read "was this scanned" and printed "has a Software Bill of Materials".
     * A scan that ran and produced no inventory counted as evidence of one, and the sentence below
     * went into the evidence bundle as written.
     *
     * <p><b>It is not wrapped in {@link #withCoverage}, unlike the controls around it, and here
     * that is right.</b> A target nobody ever scanned has no components, so it already lands in
     * the denominator and not the numerator — the coverage cap exists for controls scored on the
     * <em>absence</em> of findings, where never having looked is indistinguishable from having
     * found nothing. This one is scored on a presence, which is the one shape that reads a
     * never-scanned target correctly on its own.
     */
    private static ComplianceEvaluation.ControlAssessment evaluateSupplyChain(ComplianceControl control, PostureInput input) {
        int total = Math.max(1, input.totalTargets());
        int withSbom = input.targetsWithSbom();
        int ratio = Math.round(((float) withSbom / total) * 100);

        int score = ratio;
        ComplianceControl.Status status = statusForScore(score);
        String details = withSbom + "/" + total + " monitored targets have an active Software Bill of Materials (SBOM).";
        String guidance = ratio < 100
                ? "Scan the remaining targets: a target with no recorded components has no inventory to exhibit, "
                        + "whether it was never scanned or its scan produced none."
                : "SBOM inventory is complete across all targets.";

        return new ComplianceEvaluation.ControlAssessment(control, status, score, details, guidance);
    }

    private static ComplianceEvaluation.ControlAssessment evaluateSecrets(ComplianceControl control, PostureInput input) {
        long secrets = input.secretIssues();
        int score = secrets == 0 ? 100 : Math.max(0, 100 - (int) secrets * 25);
        ComplianceControl.Status status = secrets == 0 ? ComplianceControl.Status.COMPLIANT : ComplianceControl.Status.NON_COMPLIANT;
        String details = secrets == 0 ? "Zero exposed plaintext credentials or tokens detected." : secrets + " plaintext secret(s) or API key(s) detected in source code.";
        String guidance = secrets == 0 ? "Maintain automated Gitleaks pre-commit and pipeline verification." : "Rotate all leaked secrets immediately and purge from Git history.";

        return withCoverage(
                new ComplianceEvaluation.ControlAssessment(control, status, score, details, guidance), input);
    }

    private static ComplianceEvaluation.ControlAssessment evaluateSecureCoding(ComplianceControl control, PostureInput input) {
        long sast = input.sastIssues();
        int score = sast == 0 ? 100 : Math.max(20, 100 - (int) sast * 5);
        ComplianceControl.Status status = statusForScore(score);
        String details = sast == 0 ? "No high-severity static analysis (SAST) flaws identified." : sast + " code quality / SAST finding(s) detected by Semgrep.";
        String guidance = sast == 0 ? "Continue enforcing automated Semgrep rules in development pipelines." : "Remediate static analysis findings in custom application code.";

        return withCoverage(
                new ComplianceEvaluation.ControlAssessment(control, status, score, details, guidance), input);
    }

    private static ComplianceEvaluation.ControlAssessment evaluateIaC(ComplianceControl control, PostureInput input) {
        long iac = input.iacIssues();
        int score = iac == 0 ? 100 : Math.max(30, 100 - (int) iac * 10);
        ComplianceControl.Status status = statusForScore(score);
        String details = iac == 0 ? "Infrastructure-as-Code manifests conform to security baselines." : iac + " IaC security misconfiguration(s) detected by Checkov.";
        String guidance = iac == 0 ? "Keep IaC configurations locked to CIS security baselines." : "Remediate Terraform / Kubernetes / Dockerfile misconfigurations.";

        return withCoverage(
                new ComplianceEvaluation.ControlAssessment(control, status, score, details, guidance), input);
    }

    private static ComplianceEvaluation.ControlAssessment evaluateGovernance(ComplianceControl control, PostureInput input) {
        int total = Math.max(1, input.totalTargets());
        int passing = input.gatePassingTargets();
        int score = Math.round(((float) passing / total) * 100);
        ComplianceControl.Status status = statusForScore(score);
        String details = passing + "/" + total + " monitored targets pass active Gate release policies.";
        String guidance = score < 100 ? "Resolve blocking gate violations before deploying targets to production." : "All targets currently satisfy gate security policies.";

        return new ComplianceEvaluation.ControlAssessment(control, status, score, details, guidance);
    }

    private static ComplianceEvaluation.ControlAssessment evaluateAudit(ComplianceControl control, PostureInput input) {
        int score = input.auditChainValid() ? 100 : 0;
        ComplianceControl.Status status = input.auditChainValid() ? ComplianceControl.Status.COMPLIANT : ComplianceControl.Status.NON_COMPLIANT;
        String details = input.auditChainValid() ? "The audit log's SHA-256 hash chain verifies intact: no entry was modified or removed selectively." : "Audit log integrity check failed or tampering detected.";
        String guidance = input.auditChainValid() ? "Audit logs are continuously sealed and tamper-evident." : "Investigate audit log integrity anomaly immediately.";

        return new ComplianceEvaluation.ControlAssessment(control, status, score, details, guidance);
    }

    /**
     * Caps a finding-based verdict by how much of the estate was actually looked at.
     *
     * <p><b>A backlog of zero is not evidence of anything on its own.</b> Every control scored
     * from issue counts reads "no findings" as "compliant", and an estate nobody has scanned has
     * no findings — so silence scored the same as cleanliness, which is the most expensive false
     * positive a security dashboard can produce.
     *
     * <p><b>A cap rather than a penalty, and the distinction is the point.</b> Subtracting points
     * would say the target is <em>less compliant</em>; it is not, it is <em>unassessed</em>, and
     * those are different sentences to put in front of an auditor. So a verdict resting on
     * incomplete observation cannot read {@code COMPLIANT} however good the numbers are, and the
     * detail says which part of the estate the verdict does not cover.
     *
     * <p><b>Four categories carry it: vulnerabilities, secrets, secure coding and IaC</b> — every
     * control scored on an absence of findings, in every framework that maps one. For a while only
     * vulnerability management did: an estate of ten targets with one scanned clean read ISO 27001
     * A.8.28, A.8.9 and A.5.15 (and NIS 2, DORA, PCI DSS and SOC 2's controls of the same categories)
     * compliant on the silence of nine targets nobody looked at, beside an A.8.8 that said so.
     *
     * <p><b>It counts targets scanned, not targets whose step examined the type.</b> The sharper
     * count exists — a scan records the built-in types whose step produced ({@code examined_types}) —
     * and was weighed and left: the engine does not receive it, it is recorded for repositories only
     * while containers sit in this denominator and never carry a code, IaC or secrets step, and every
     * scan older than the record would read as unexamined, so an estate scanned last week would drop
     * on the day of an upgrade for a reason the upgrade invented. The cost accepted: a repository whose
     * IaC or SAST step was absent in an otherwise completed scan still counts as covered here. The
     * security checklists measure per step, and are the place that question is answered.
     *
     * <p>Nothing is capped when the whole estate was observed inside the window, which is the
     * case the control is written for.
     */
    private static ComplianceEvaluation.ControlAssessment withCoverage(
            ComplianceEvaluation.ControlAssessment assessment, PostureInput input) {

        int total = Math.max(1, input.totalTargets());
        int never = Math.max(0, total - input.scannedTargets());
        int stale = Math.max(0, input.scannedTargets() - input.freshlyScannedTargets());
        if (never == 0 && stale == 0) {
            return assessment;
        }

        List<String> gaps = new ArrayList<>();
        if (never > 0) {
            gaps.add(never + " target(s) have never been scanned");
        }
        if (stale > 0) {
            gaps.add(stale + " target(s) were last scanned more than " + input.freshnessWindowDays() + " days ago");
        }

        // Never scanned is the harder failure: a stale observation is out of date, an absent one
        // was never made. The first can still describe the estate; the second describes nothing.
        ComplianceControl.Status capped = never > 0
                ? ComplianceControl.Status.NON_COMPLIANT
                : worseOf(assessment.status(), ComplianceControl.Status.PARTIAL);

        return new ComplianceEvaluation.ControlAssessment(
                assessment.control(),
                capped,
                Math.min(assessment.scorePercentage(), Math.round(((float) input.freshlyScannedTargets() / total) * 100)),
                assessment.details() + " Assessment covers " + input.freshlyScannedTargets() + "/" + total
                        + " target(s) observed within " + input.freshnessWindowDays() + " days — "
                        + String.join(", ", gaps) + ".",
                "Scan the targets named above: a control cannot be evidenced on an estate it has "
                        + "not observed. " + assessment.remediationGuidance());
    }

    /**
     * The worse of two statuses, so a cap can never improve a verdict.
     *
     * <p>Declared order is best to worst — {@code COMPLIANT}, {@code PARTIAL},
     * {@code NON_COMPLIANT} — so the higher ordinal is the worse one. Written out because the
     * opposite reading is the natural one and would turn this cap into a whitewash. {@code NO_DATA}
     * is last and no verdict: it never reaches here, {@link #noData} having answered first.
     */
    private static ComplianceControl.Status worseOf(ComplianceControl.Status left, ComplianceControl.Status right) {
        return left.ordinal() >= right.ordinal() ? left : right;
    }

    private static ComplianceControl.Status statusForScore(int score) {
        if (score >= 90) return ComplianceControl.Status.COMPLIANT;
        if (score >= 60) return ComplianceControl.Status.PARTIAL;
        return ComplianceControl.Status.NON_COMPLIANT;
    }
}


/**
 * Pure calculation of Mean Time to Remediate (MTTR) across resolved issues.
 */
final class MttrCalculator {

    private MttrCalculator() {}

    public record ResolvedIssue(Severity severity, Instant firstSeenAt, Instant resolvedAt) {}

    public record MttrResult(
            Map<Severity, Double> mttrBySeverityDays,
            Double overallMttrDays,
            int resolvedCount) {}

    public static MttrResult calculate(List<ResolvedIssue> resolvedIssues) {
        if (resolvedIssues == null || resolvedIssues.isEmpty()) {
            return new MttrResult(Map.of(), null, 0);
        }

        Map<Severity, List<Long>> daysBySeverity = new EnumMap<>(Severity.class);
        long totalDays = 0;
        int validCount = 0;

        for (ResolvedIssue issue : resolvedIssues) {
            if (issue.firstSeenAt() != null && issue.resolvedAt() != null && !issue.resolvedAt().isBefore(issue.firstSeenAt())) {
                long hours = Duration.between(issue.firstSeenAt(), issue.resolvedAt()).toHours();
                long days = Math.max(1, hours / 24);
                totalDays += days;
                validCount++;

                if (issue.severity() != null) {
                    daysBySeverity.computeIfAbsent(issue.severity(), k -> new java.util.ArrayList<>()).add(days);
                }
            }
        }

        if (validCount == 0) {
            return new MttrResult(Map.of(), null, 0);
        }

        Map<Severity, Double> resultBySeverity = new EnumMap<>(Severity.class);
        daysBySeverity.forEach((severity, list) -> {
            OptionalDouble avg = list.stream().mapToLong(Long::longValue).average();
            if (avg.isPresent()) {
                resultBySeverity.put(severity, Math.round(avg.getAsDouble() * 10.0) / 10.0);
            }
        });

        double overall = Math.round(((double) totalDays / validCount) * 10.0) / 10.0;
        return new MttrResult(Map.copyOf(resultBySeverity), overall, validCount);
    }
}
