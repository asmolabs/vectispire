// Golden vectors for the change-review readings (decision 0037, lot G3): the evidence a reading stores
// (ChangeReviewEvidence.json, `t_forge_review_reading.evidence`) and its SHA-256 (`evidence_sha256`), which a
// checklist line names as its look. vectispire-common's own record, written by its own ObjectNode — the escapes,
// the members' order, an absent source written null, an instant by Instant.toString.
//
// **Not JDK only**: the record is vectispire-common's, compiled from this commit's sources with Jackson and
// BouncyCastle exactly as parity/Checklists.java says, then:
//
//   java -Duser.language=en -Duser.country=US -cp /tmp/common:$CP vectispire-rust/parity/ChangeReviews.java
//
// Output: Rust tuples (evidence as built, its JSON, its digest) to paste into
// vectispire-domain/tests/java_parity_change_reviews.rs.
import com.asmolabs.vectispire.common.domain.checklists.ChangeReviewEvidence;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;

public class ChangeReviews {

    static String q(String s) {
        StringBuilder out = new StringBuilder("\"");
        s.codePoints().forEach(c -> {
            if (c == '"' || c == '\\') {
                out.append('\\').appendCodePoint(c);
            } else if (c < 0x20 || c > 0x7e) {
                out.append(String.format("\\u{%x}", c));
            } else {
                out.appendCodePoint(c);
            }
        });
        return out.append('"').toString();
    }

    static String sha(String s) throws Exception {
        byte[] d = MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
        StringBuilder hex = new StringBuilder();
        for (byte b : d) hex.append(String.format("%02x", b));
        return hex.toString();
    }

    public static void main(String[] args) throws Exception {
        List<ChangeReviewEvidence> cases = List.of(
            new ChangeReviewEvidence("gitlab", "group/app", "main", 30, Optional.empty(),
                Optional.of("GitLab answers no approval settings (HTTP 404): Community Edition or Free tier, which has no approval rule — judged on the history"),
                Optional.of(new ChangeReviewEvidence.History(true, List.of(
                    new ChangeReviewEvidence.MergedChange("!3", Instant.parse("2026-10-02T12:00:00Z"), 2, false),
                    new ChangeReviewEvidence.MergedChange("!2", Instant.parse("2026-09-28T12:00:00.123Z"), 0, true),
                    new ChangeReviewEvidence.MergedChange("!1", Instant.parse("2026-09-27T12:00:00.000004500Z"), 1, false)))),
                Optional.empty()),
            new ChangeReviewEvidence("github", "acme/été \"quoted\" \\ back", "release/2026", 90,
                Optional.of(new ChangeReviewEvidence.Settings(2, true, true, "rulesets require 2 approvals, branch protection requires 0 approvals on release/2026, author approval prevented by GitHub")),
                Optional.empty(), Optional.empty(),
                Optional.of("GitHub refused the pull requests to this token (HTTP 403): a fine-grained token needs Pull requests: read")),
            new ChangeReviewEvidence("gitlab", "ctl\u0001\u001f\t\n\r\b\f\u007f  emoji 😀", "", 1,
                Optional.of(new ChangeReviewEvidence.Settings(0, false, false, "")), Optional.empty(),
                Optional.of(new ChangeReviewEvidence.History(false, List.of())), Optional.empty()));
        for (ChangeReviewEvidence evidence : cases) {
            String json = evidence.json();
            System.out.println("    (" + q(json) + ", " + q(sha(json)) + "),");
        }
    }
}
