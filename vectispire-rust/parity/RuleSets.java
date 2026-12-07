// Golden vectors for uploaded Semgrep rule sets: the generated file names, the content hash an executor
// caches on (t_semgrep_rule_set.content_hash, every task's rulesHash, the key of GET /api/v1/agent/rules/{hash})
// and the advisory rule ids, by the JVM's own String.trim, regex and UTF-8 encoder. The logic is copied from
// vectispire-common's RuleSet.accept, ruleIdsIn, ruleIdsOf and contentHash, with Digests.sha256Hex (SHA-256
// from the JDK rather than BouncyCastle: the same standard) — JDK only, no classpath.
//
// Each case prints, as a Rust tuple: the uploaded files (name, content), then either the accepted set —
// its stored paths, content hash, rule ids, size in bytes — or the refusal's message.
// Regenerate: java vectispire-rust/parity/RuleSets.java
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.regex.*;

public class RuleSets {

    static final int MAX_FILES = 8_000;
    static final int MAX_FILE_BYTES = 512 * 1024;
    static final int MAX_TOTAL_BYTES = 32 * 1024 * 1024;
    static final Pattern YAML_NAME = Pattern.compile("\\.ya?ml$", Pattern.CASE_INSENSITIVE);
    static final Pattern RULE_ID = Pattern.compile("^\\s*-?\\s*id:\\s*[\"']?([A-Za-z0-9._\\-/]+)[\"']?\\s*$");

    record Stored(String path, String originalName, String content) {}

    static List<Stored> accept(List<String[]> files) {
        if (files == null || files.isEmpty()) {
            throw new IllegalArgumentException("No file was uploaded.");
        }
        long total = 0;
        List<Stored> stored = new ArrayList<>();
        for (int index = 0; index < files.size(); index++) {
            String[] file = files.get(index);
            String name = file[0] == null ? "" : file[0].trim();
            if (!YAML_NAME.matcher(name).find()) {
                throw new IllegalArgumentException("\"" + (name.isEmpty() ? "(unnamed)" : name)
                        + "\" is not a YAML file. Semgrep rules are .yaml or .yml.");
            }
            String content = file[1] == null ? "" : file[1];
            int bytes = content.getBytes(StandardCharsets.UTF_8).length;
            if (bytes == 0) {
                throw new IllegalArgumentException("\"" + name + "\" is empty.");
            }
            if (bytes > MAX_FILE_BYTES) {
                throw new IllegalArgumentException("\"" + name + "\" is " + bytes + " bytes, over the "
                        + MAX_FILE_BYTES + " limit for one file.");
            }
            total += bytes;
            stored.add(new Stored(String.format(Locale.ROOT, "rule-%04d.yaml", index + 1), name, content));
        }
        return stored;
    }

    static List<String> ruleIdsIn(String content) {
        List<String> ids = new ArrayList<>();
        for (String line : content.split("\n")) {
            Matcher match = RULE_ID.matcher(line);
            if (match.matches()) {
                ids.add(match.group(1));
            }
        }
        return ids;
    }

    static Set<String> ruleIdsOf(List<Stored> files) {
        Set<String> ids = new LinkedHashSet<>();
        for (Stored file : files) {
            ids.addAll(ruleIdsIn(file.content()));
        }
        return ids;
    }

    static String contentHash(List<Stored> files) throws Exception {
        StringBuilder joined = new StringBuilder();
        for (Stored file : files) {
            joined.append(file.path()).append('\0').append(file.content()).append('\0');
        }
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(joined.toString().getBytes(StandardCharsets.UTF_8));
        StringBuilder hex = new StringBuilder();
        for (byte b : digest) {
            hex.append(String.format("%02x", b));
        }
        return hex.toString();
    }

    static String rust(String value) {
        if (value == null) {
            return "None";
        }
        StringBuilder out = new StringBuilder("\"");
        value.codePoints().forEach(cp -> {
            if (cp == '"' || cp == '\\') {
                out.append('\\').appendCodePoint(cp);
            } else if (cp >= 0x20 && cp < 0x7f) {
                out.appendCodePoint(cp);
            } else {
                out.append(String.format("\\u{%x}", cp));
            }
        });
        return out.append('"').toString();
    }

    static void print(List<String[]> files) throws Exception {
        StringBuilder upload = new StringBuilder("&[");
        for (String[] file : files) {
            upload.append("(").append(rust(file[0])).append(", ").append(rust(file[1])).append("), ");
        }
        upload.append("]");
        try {
            List<Stored> stored = accept(files);
            StringBuilder paths = new StringBuilder("&[");
            stored.forEach(s -> paths.append(rust(s.path())).append(", "));
            paths.append("]");
            StringBuilder ids = new StringBuilder("&[");
            ruleIdsOf(stored).forEach(id -> ids.append(rust(id)).append(", "));
            ids.append("]");
            long size = stored.stream().mapToLong(s -> s.content().getBytes(StandardCharsets.UTF_8).length).sum();
            System.out.println("    (" + upload + ", Ok((" + paths + ", \"" + contentHash(stored) + "\", " + ids
                    + ", " + size + "))),");
        } catch (IllegalArgumentException refused) {
            System.out.println("    (" + upload + ", Err(" + rust(refused.getMessage()) + ")),");
        }
    }

    static List<String[]> files(String... pairs) {
        List<String[]> files = new ArrayList<>();
        for (int i = 0; i < pairs.length; i += 2) {
            files.add(new String[] {pairs[i], pairs[i + 1]});
        }
        return files;
    }

    public static void main(String[] args) throws Exception {
        List<List<String[]>> cases = List.of(
                files("java/sqli.yaml", "rules:\n  - id: java.sqli\n    pattern: x\n"),
                files("a.yml", "rules:\n- id: \"quoted.one\"\n- id: 'single/slash'\n  - id:tight\n", "B.YAML",
                        "rules:\r\n  - id: crlf.rule\r\n  - id: quoted.one\n"),
                files("x.yaml", "\t-\tid:\ttabs\u000b\n - id: bad id\n - id: ok-é\n  -  id: \"half\n id: dash-_./ok   \n"),
                files("unicode.yaml", "# règles — naïve 日本\nrules:\n  - id: uni.code\n    message: \" \"\n"),
                files("  padded.yaml  ", "id: one\n", "second.YML", "- id: two\n- id: one\n"),
                files("nul.yaml", "a\u0000b\n- id: nul.rule\n"),
                files("sep.yml ", "- id: after.separator\n"),
                files("readme.md", "rules: []\n"),
                files("", "rules: []\n"),
                files("empty.yaml", ""),
                files("cr.yaml", "- id: lone\r- id: cr\r"));
        for (List<String[]> c : cases) {
            print(c);
        }
        print(new ArrayList<>());
    }
}
