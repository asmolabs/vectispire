// Writes `../fingerprint_rules.jsonl`: what the Java 1.0 control plane fingerprinted, computed by its own classes.
//
// The Java tree left this branch; its sources are in the history at d0d24f642. To regenerate — never edit
// the golden file — extract the classes this driver imports and run it against them:
//
//   S=$(mktemp -d); B=vectispire-java/vectispire-common/src/main/java; P=com/asmolabs/vectispire/common/domain
//   for f in issues/IssueFingerprint issues/FindingType issues/ToolKeys crypto/Digests targets/ScanTarget \
//            sarif/SarifPaths sarif/InvalidSarifException errors/InvalidInputException; do
//     mkdir -p "$S/$P/$(dirname $f)"; git show "d0d24f642:$B/$P/$f.java" > "$S/$P/$f.java"; done
//   javac -cp bcprov-jdk18on-1.86.jar -d "$S/out" $(find "$S" -name '*.java') FingerprintRules.java
//   java -cp "$S/out:bcprov-jdk18on-1.86.jar" FingerprintRules > ../fingerprint_rules.jsonl
//
// Every input below is what a rule of the identity turns on: the fallback to the name, each finding type,
// the tool key's trimming and lower-casing, each step of a SARIF path's normalisation. A case added here
// is a case `fingerprint_rules_match_the_jvm` (tests/regression.rs) then holds Rust to.

import com.asmolabs.vectispire.common.domain.issues.FindingType;
import com.asmolabs.vectispire.common.domain.issues.IssueFingerprint;
import com.asmolabs.vectispire.common.domain.issues.ToolKeys;
import com.asmolabs.vectispire.common.domain.sarif.SarifPaths;
import com.asmolabs.vectispire.common.domain.targets.ScanTarget;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

public final class FingerprintRules {

    private static final PrintStream OUT = new PrintStream(System.out, false, StandardCharsets.UTF_8);

    public static void main(String[] args) {
        ScanTarget repo = new ScanTarget.Repository(42);
        ScanTarget image = new ScanTarget.Container(7);

        // The package's place: a non-empty purl, else the name — and blank is not empty.
        packaged("purl-wins-over-the-name", repo, "vulnerability", "CVE-2024-1", "pkg:npm/a", "a", "package-lock.json");
        packaged("empty-purl-falls-back-to-the-name", repo, "vulnerability", "CVE-2024-1", "", "a", "package-lock.json");
        packaged("absent-purl-falls-back-to-the-name", repo, "vulnerability", "CVE-2024-1", null, "a", "package-lock.json");
        packaged("blank-purl-is-not-empty", repo, "vulnerability", "CVE-2024-1", " ", "a", "package-lock.json");
        packaged("neither-purl-nor-name", repo, "vulnerability", "CVE-2024-1", null, null, "package-lock.json");
        packaged("empty-purl-and-no-name", repo, "vulnerability", "CVE-2024-1", "", null, null);
        packaged("empty-name-is-kept-empty", repo, "vulnerability", "CVE-2024-1", null, "", null);
        packaged("no-identifier", repo, "license", null, "pkg:npm/a", "a", null);
        packaged("empty-identifier-is-not-absent", repo, "license", "", "pkg:npm/a", "a", null);
        packaged("purl-with-qualifiers-as-the-tool-wrote-it", image, "vulnerability", "GHSA-xxxx-yyyy-zzzz",
                "pkg:apk/alpine/busybox@1.36.1-r0?arch=x86_64&distro=alpine-3.18.0", "busybox", null);
        packaged("scoped-npm-purl-percent-encoded", repo, "vulnerability", "CVE-2023-45133",
                "pkg:npm/%40babel/traverse@7.22.0", "@babel/traverse", "package-lock.json");
        packaged("identifier-case-is-kept", repo, "vulnerability", "cve-2024-1", "pkg:npm/a", "a", null);
        packaged("a-bar-is-no-separator", repo, "secret", "generic|api", null, null, "a|b.env");
        packaged("identifier-longer-than-any-column", repo, "sast", "r".repeat(600), null, null, "p/".repeat(300) + "x.py");
        packaged("non-ascii-name-and-path", image, "license", "GPL-3.0-only", null, "bibliothèque-été", "opt/日本語/LICENSE");

        // Every package-scoped type spells itself in the hash.
        for (String type : List.of("vulnerability", "secret", "iac", "license", "eol", "sast", "ai_review", "quality")) {
            packaged("type-" + type, repo, type, "RULE-1", null, "thing", "src/a.py");
        }
        packaged("eol-identifier-as-java-built-it", repo, "eol", "EOL-python-3.8", "pkg:pypi/python", "python", null);
        packaged("the-target-kind-is-in-the-hash", image, "sast", "RULE-1", null, "thing", "src/a.py");

        // Tool-scoped types: the key in the package's place, trimmed, the tool's name lower-cased.
        plugin("plugin-key", repo, "trivy-plus", "AVD-1", "Dockerfile");
        plugin("plugin-key-is-trimmed-not-lowercased", repo, "  Trivy-Plus\t", "AVD-1", "Dockerfile");
        plugin("plugin-finding-without-a-path", image, "trivy-plus", "AVD-1", null);
        imported("import-key", repo, "nightly", "eslint", "no-eval", "src/a.js");
        imported("import-tool-name-is-lowercased-source-is-not", repo, " Nightly ", "  ESLint  ", "no-eval", "src/a.js");
        imported("import-tool-name-non-ascii-lowercased", repo, "nightly", "ÉCLAIR İ", "R1", "src/a.js");
        imported("import-rule-id-whole", repo, "nightly", "codeql", "java/sql-injection ", " src/A.java");

        // A SARIF location, normalised, then hashed as a plugin finding's path.
        List<String> none = List.of();
        List<String> work = List.of("/work", "/github/workspace");
        sarif("sarif-relative", "src/main/A.java", none);
        sarif("sarif-percent-decoded-as-utf8", "src%2Fmain/a%20b/%C3%A9t%C3%A9.java", none);
        sarif("sarif-plus-is-a-plus", "a+b/c++.h", none);
        sarif("sarif-backslash-is-a-separator", "src\\win\\A.cs", none);
        sarif("sarif-encoded-backslash", "src%5Cwin%5CA.cs", none);
        sarif("sarif-dot-and-empty-segments-dropped", "./src//./main/./A.java/", none);
        sarif("sarif-stripped", "  src/a.py \t", none);
        sarif("sarif-file-scheme-under-a-root", "file:///work/src/a.py", work);
        sarif("sarif-file-scheme-localhost", "FILE://localhost/github/workspace/src/a.py", work);
        sarif("sarif-absolute-under-a-root", "/github/workspace/src/a.py", work);
        sarif("sarif-the-root-itself-names-no-file", "file:///work", work);
        sarif("sarif-only-dots-names-no-file", "././", none);
        sarif("sarif-blank-names-no-file", "   ", none);
        sarif("sarif-absent-names-no-file", null, none);
        sarif("sarif-case-is-kept", "SRC/Main/a.PY", none);
        sarif("sarif-non-ascii-kept", "src/日本語/été.py", none);
        sarif("sarif-drive-letter-is-a-scheme-refused", "C:\\work\\a.cs", work);
        sarif("sarif-dot-dot-refused", "src/../a.py", none);
        sarif("sarif-encoded-dot-dot-refused", "src/%2e%2e/a.py", none);
        sarif("sarif-other-scheme-refused", "https://example.org/a.py", none);
        sarif("sarif-absolute-outside-the-roots-refused", "/etc/passwd", work);
        sarif("sarif-other-host-refused", "file://build-7/work/src/a.py", work);
        sarif("sarif-control-character-refused", "src/a%0Ab.py", none);
        OUT.flush();
    }

    private static void packaged(String id, ScanTarget target, String type, String identifier, String purl, String name, String path) {
        FindingType kind = FindingType.fromWireName(type).orElseThrow();
        String fingerprint = IssueFingerprint.of(new IssueFingerprint.Input(target, kind, identifier, purl, name, path));
        line(id, target, type, identifier, purl, name, null, null, null, null, null, false, null, path, fingerprint);
    }

    private static void plugin(String id, ScanTarget target, String pluginId, String rule, String path) {
        String key = ToolKeys.plugin(pluginId);
        String fingerprint = IssueFingerprint.ofTool(target, FindingType.PLUGIN, key, rule, path);
        line(id, target, "plugin", rule, null, null, pluginId, null, null, null, null, false, key, path, fingerprint);
    }

    private static void imported(String id, ScanTarget target, String source, String tool, String rule, String path) {
        String key = ToolKeys.imported(source, tool);
        String fingerprint = IssueFingerprint.ofTool(target, FindingType.IMPORTED, key, rule, path);
        line(id, target, "imported", rule, null, null, null, source, tool, null, null, false, key, path, fingerprint);
    }

    private static void sarif(String id, String uri, List<String> roots) {
        ScanTarget target = new ScanTarget.Repository(42);
        String key = ToolKeys.plugin("linter");
        String path;
        try {
            path = SarifPaths.normalize(uri, roots);
        } catch (RuntimeException refused) {
            line(id, target, "plugin", "R1", null, null, "linter", null, null, uri, roots, true, key, null, null);
            return;
        }
        String fingerprint = IssueFingerprint.ofTool(target, FindingType.PLUGIN, key, "R1", path);
        line(id, target, "plugin", "R1", null, null, "linter", null, null, uri, roots, false, key, path, fingerprint);
    }

    private static void line(String id, ScanTarget target, String type, String identifier, String purl, String name,
            String pluginId, String source, String tool, String uri, List<String> roots, boolean refused,
            String key, String path, String fingerprint) {
        StringBuilder json = new StringBuilder("{");
        member(json, "id", id).append(',');
        member(json, "target", target.fingerprintKey()).append(',');
        member(json, "type", type).append(',');
        member(json, "identifier", identifier).append(',');
        member(json, "purl", purl).append(',');
        member(json, "packageName", name).append(',');
        member(json, "pluginId", pluginId).append(',');
        member(json, "importSource", source).append(',');
        member(json, "importTool", tool).append(',');
        member(json, "sarifUri", uri).append(',');
        json.append("\"sarifRoots\":");
        if (roots == null) {
            json.append("null");
        } else {
            json.append('[');
            for (int i = 0; i < roots.size(); i++) {
                json.append(i == 0 ? "" : ",").append(quoted(roots.get(i)));
            }
            json.append(']');
        }
        json.append(",\"refused\":").append(refused).append(',');
        member(json, "toolKey", key).append(',');
        member(json, "path", path).append(',');
        member(json, "fingerprint", fingerprint).append('}');
        OUT.println(json);
    }

    private static StringBuilder member(StringBuilder json, String name, String value) {
        return json.append('"').append(name).append("\":").append(value == null ? "null" : quoted(value));
    }

    private static String quoted(String value) {
        StringBuilder out = new StringBuilder("\"");
        for (char c : value.toCharArray()) {
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        return out.append('"').toString();
    }
}
