package com.asmolabs.vectispire.common.scanning;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

/**
 * The redaction of the scanners' reports before they leave the executor as evidence (decision 0049 §2) — a
 * security boundary, tested as one: a report carrying a planted value in every field that is not allowed through
 * must come out with that value nowhere in it, neither in the document nor in the list of what was removed, and
 * neither once compressed and decompressed as a record keeps it.
 */
@DisplayName("the evidence redaction")
class EvidenceRedactionTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    /** The planted value: no field, known or unknown, may carry it out. */
    private static final String CANARY = "AKIA-CANARY-7f3e9b2c";

    @Nested
    @DisplayName("of Gitleaks' report, by allowlist")
    class Gitleaks {

        /**
         * Every field Gitleaks v8 writes, the value in each that may carry it, a field a later version could add,
         * an allowed field of the wrong shape, nested values, and a key that is no identifier.
         */
        private static final String REPORT = """
                [{
                  "RuleID": "aws-access-token",
                  "Description": "AWS access key",
                  "StartLine": 3, "EndLine": 3, "StartColumn": 10, "EndColumn": 30,
                  "Match": "key = %1$s",
                  "Secret": "%1$s",
                  "Line": "aws_key = %1$s # prod",
                  "File": "/repo/source/config.py",
                  "SymlinkFile": "",
                  "Commit": "%1$s", "Author": "%1$s", "Email": "%1$s", "Date": "%1$s", "Message": "%1$s",
                  "Link": "https://example.invalid/%1$s",
                  "Entropy": 4.2,
                  "Tags": ["key", "aws"],
                  "Fingerprint": "config.py:aws-access-token:3",
                  "FutureSecretField": {"value": "%1$s", "nested": ["%1$s"]},
                  "Redacted": "%1$s",
                  "SecretHash": "%1$s",
                  "a key with %1$s in it": "x"
                }, {
                  "RuleID": {"surprise": "%1$s"},
                  "Tags": {"value": "%1$s"},
                  "StartLine": "%1$s",
                  "Entropy": "%1$s",
                  "File": "/repo/source/b.env",
                  "Secret": "%1$s"
                }]""".formatted(CANARY);

        @Test
        @DisplayName("lets through the fields that locate a finding, and no value of any other — known, new or misshapen")
        void noValueLeaves() throws Exception {
            EvidenceRedaction.Redacted redacted = EvidenceRedaction.gitleaks(JSON.readTree(REPORT)).orElseThrow();

            String written = JSON.writeValueAsString(redacted.document());
            assertThat(written).doesNotContain(CANARY);
            assertThat(String.join(",", redacted.removed())).doesNotContain(CANARY);
            JsonNode first = redacted.document().path(0);
            assertThat(first.properties()).extracting(java.util.Map.Entry::getKey).containsExactlyInAnyOrder(
                    "RuleID", "Description", "StartLine", "EndLine", "StartColumn", "EndColumn", "File",
                    "SymlinkFile", "Entropy", "Tags", "Fingerprint");
            assertThat(first.path("Fingerprint").asText()).isEqualTo("config.py:aws-access-token:3");
            assertThat(redacted.document().path(1).properties()).extracting(java.util.Map.Entry::getKey)
                    .as("an allowed name of another shape is dropped like any other field")
                    .containsExactly("File");
            assertThat(redacted.removed()).contains("Secret", "Match", "Line", "Commit", "FutureSecretField",
                    "SecretHash", "RuleID", "Tags", "(a field whose name is not an identifier)");
        }

        @Test
        @DisplayName("and nothing of it survives the record either: kept, compressed and read back")
        void noValueInTheRecord() throws Exception {
            EvidenceRaw.Kept kept = EvidenceRaw.keep(EvidenceTool.GITLEAKS, REPORT);

            ByteArrayOutputStream back = new ByteArrayOutputStream();
            EvidenceRaw.inflate(kept.gzip().orElseThrow(), Long.MAX_VALUE, back);
            assertThat(back.toString(StandardCharsets.UTF_8)).doesNotContain(CANARY).contains("aws-access-token");
            assertThat(kept.absentReason()).isEmpty();
            assertThat(String.join(",", kept.removed())).doesNotContain(CANARY);
        }

        @Test
        @DisplayName("a report of another shape is not kept at all — what cannot be redacted does not leave")
        void anotherShapeIsNotKept() {
            for (String report : new String[] {
                    "{\"Secret\": \"%s\"}".formatted(CANARY),
                    "[\"%s\"]".formatted(CANARY),
                    "[{\"Secret\": \"%s\"}] trailing".formatted(CANARY),
                    "not json %s".formatted(CANARY)}) {
                EvidenceRaw.Kept kept = EvidenceRaw.keep(EvidenceTool.GITLEAKS, report);
                assertThat(kept.gzip()).as(report).isEmpty();
                assertThat(kept.sha256()).as("not even a digest of the secrets").isEmpty();
                assertThat(kept.absentReason()).as(report).isPresent();
            }
        }

        @Test
        @DisplayName("a clean report is kept as the empty array it is")
        void cleanIsKept() throws Exception {
            EvidenceRaw.Kept kept = EvidenceRaw.keep(EvidenceTool.GITLEAKS, "[]");
            ByteArrayOutputStream back = new ByteArrayOutputStream();
            EvidenceRaw.inflate(kept.gzip().orElseThrow(), Long.MAX_VALUE, back);
            assertThat(back.toString(StandardCharsets.UTF_8)).isEqualTo("[]");
        }
    }

    @Nested
    @DisplayName("of Semgrep's report")
    class Semgrep {

        private static final String REPORT = """
                {
                  "version": "1.102.0",
                  "results": [{
                    "check_id": "python.secrets.hardcoded-token",
                    "path": "/repo/source/app.py",
                    "start": {"line": 4, "col": 1, "offset": 40},
                    "end": {"line": 4, "col": 30, "offset": 70},
                    "extra": {
                      "message": "Hard-coded token",
                      "severity": "ERROR",
                      "metadata": {"category": "security"},
                      "lines": "token = '%1$s'",
                      "fingerprint": "%1$s",
                      "match_based_id": "%1$s",
                      "fix": "token = os.environ['%1$s']",
                      "fixed_lines": ["%1$s"],
                      "metavars": {
                        "$TOKEN": {
                          "start": {"line": 4}, "end": {"line": 4},
                          "abstract_content": "%1$s",
                          "unique_id": {"type": "AST", "md5sum": "%1$s"},
                          "propagated_value": {"svalue_abstract_content": "%1$s", "svalue_start": {"line": 2}}
                        }
                      },
                      "dataflow_trace": {
                        "taint_source": ["CliLoc", [{"path": "app.py"}, "%1$s"]],
                        "intermediate_vars": [{"content": "%1$s"}]
                      },
                      "engine_kind": "OSS"
                    }
                  }],
                  "errors": [{"type": "Syntax error", "level": "warn", "message": "`%1$s` was unexpected",
                              "path": "/repo/source/bad.py"}],
                  "paths": {"scanned": ["/repo/source/app.py"]}
                }""".formatted(CANARY);

        @Test
        @DisplayName("loses every place the matched source is quoted, or digested, and keeps the finding")
        void noSourceLeaves() throws Exception {
            EvidenceRedaction.Redacted redacted = EvidenceRedaction.semgrep(JSON.readTree(REPORT)).orElseThrow();

            assertThat(JSON.writeValueAsString(redacted.document())).doesNotContain(CANARY);
            JsonNode result = redacted.document().at("/results/0");
            assertThat(result.path("check_id").asText()).isEqualTo("python.secrets.hardcoded-token");
            assertThat(result.at("/extra/message").asText()).isEqualTo("Hard-coded token");
            assertThat(result.at("/extra/metavars/$TOKEN/start/line").asInt()).isEqualTo(4);
            assertThat(redacted.document().at("/errors/0/path").asText()).isEqualTo("/repo/source/bad.py");
            assertThat(redacted.document().path("version").asText()).isEqualTo("1.102.0");
            assertThat(redacted.removed()).contains("results.extra.lines", "results.extra.metavars.*.abstract_content",
                    "results.extra.dataflow_trace", "errors.message");
        }

        @Test
        @DisplayName("a report whose results are not a list of objects is not kept")
        void anotherShapeIsNotKept() throws Exception {
            assertThat(EvidenceRedaction.semgrep(JSON.readTree("{\"results\": [\"%s\"]}".formatted(CANARY)))).isEmpty();
            assertThat(EvidenceRedaction.semgrep(JSON.readTree("[\"%s\"]".formatted(CANARY)))).isEmpty();
            assertThat(EvidenceRaw.keep(EvidenceTool.SEMGREP, "lines: " + CANARY).gzip()).isEmpty();
        }
    }

    @Test
    @DisplayName("Checkov's code blocks are removed wherever they are")
    void checkovCodeBlocks() throws Exception {
        String report = """
                [{"check_type": "secrets", "results": {"failed_checks": [
                  {"check_id": "CKV_SECRET_2", "file_path": "/main.tf", "code_block": [[3, "key = %1$s"]]}]},
                  "summary": {"checkov_version": "3.3.9"}}]""".formatted(CANARY);
        EvidenceRedaction.Redacted redacted = EvidenceRedaction.checkov(JSON.readTree(report)).orElseThrow();

        assertThat(JSON.writeValueAsString(redacted.document())).doesNotContain(CANARY).contains("CKV_SECRET_2");
        assertThat(redacted.removed()).containsExactly("**.code_block");
    }
}
