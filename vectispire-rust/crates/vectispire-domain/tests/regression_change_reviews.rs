//! The change-review evidence as stored — `ChangeReviewEvidence.json`, `t_forge_review_reading.evidence`, and its
//! SHA-256, which a checklist line names as its look — against **values the JVM computed**: vectispire-common's own
//! record written by its own `ObjectNode`, `parity/ChangeReviews.java`, run in an English locale with the classpath
//! `parity/Checklists.java` gives. Never derived from the Rust writer.

#![expect(clippy::expect_used)]

use vectispire_domain::checklists::measurement::{
    ChangeReviewEvidence, MergedChange, ReviewHistory, ReviewSettings,
};
use vectispire_kernel::digest::sha256_hex;
use vectispire_kernel::instant::Instant;

/// `(json, sha256)` per case, pasted from the JVM's output.
const JVM: [(&str, &str); 3] = [
    (
        "{\"forge\":\"gitlab\",\"project\":\"group/app\",\"branch\":\"main\",\"windowDays\":30,\"settings\":null,\"settingsUnread\":\"GitLab answers no approval settings (HTTP 404): Community Edition or Free tier, which has no approval rule \u{2014} judged on the history\",\"history\":{\"complete\":true,\"changes\":[{\"reference\":\"!3\",\"mergedAt\":\"2026-10-02T12:00:00Z\",\"peerApprovals\":2,\"authorApproved\":false},{\"reference\":\"!2\",\"mergedAt\":\"2026-09-28T12:00:00.123Z\",\"peerApprovals\":0,\"authorApproved\":true},{\"reference\":\"!1\",\"mergedAt\":\"2026-09-27T12:00:00.000004500Z\",\"peerApprovals\":1,\"authorApproved\":false}]},\"historyUnread\":null}",
        "897b763a13ae887986722d84b0574dee4b3701cd415f29d66ecd3279d2a2df1f",
    ),
    (
        "{\"forge\":\"github\",\"project\":\"acme/\u{e9}t\u{e9} \\\"quoted\\\" \\\\ back\",\"branch\":\"release/2026\",\"windowDays\":90,\"settings\":{\"requiredApprovals\":2,\"authorApprovalPrevented\":true,\"directPushRefused\":true,\"described\":\"rulesets require 2 approvals, branch protection requires 0 approvals on release/2026, author approval prevented by GitHub\"},\"settingsUnread\":null,\"history\":null,\"historyUnread\":\"GitHub refused the pull requests to this token (HTTP 403): a fine-grained token needs Pull requests: read\"}",
        "d136d6a4161eb0311c1b18121589b89f7fbc01b474264c06515573e74b445ad1",
    ),
    (
        "{\"forge\":\"gitlab\",\"project\":\"ctl\\u0001\\u001F\\t\\n\\r\\b\\f\u{7f}\u{2028} emoji \u{1f600}\",\"branch\":\"\",\"windowDays\":1,\"settings\":{\"requiredApprovals\":0,\"authorApprovalPrevented\":false,\"directPushRefused\":false,\"described\":\"\"},\"settingsUnread\":null,\"history\":{\"complete\":false,\"changes\":[]},\"historyUnread\":null}",
        "ea01bff845ace3f4b51dafa1ecb06f1f7c0783c6b0dbeb9caaa8aa2ca5e64efb",
    ),
];

fn at(text: &str) -> Instant {
    Instant::parse(text).expect("instant")
}

fn change(reference: &str, merged_at: &str, peers: i64, author: bool) -> MergedChange {
    MergedChange {
        reference: reference.into(),
        merged_at: at(merged_at),
        peer_approvals: peers,
        author_approved: author,
    }
}

/// The cases `parity/ChangeReviews.java` builds, the same values.
fn cases() -> [ChangeReviewEvidence; 3] {
    [
        ChangeReviewEvidence {
            forge: "gitlab".into(),
            project: "group/app".into(),
            branch: "main".into(),
            window_days: 30,
            settings: None,
            settings_unread: Some("GitLab answers no approval settings (HTTP 404): Community Edition or Free tier, which has no approval rule \u{2014} judged on the history".into()),
            history: Some(ReviewHistory {
                complete: true,
                changes: vec![
                    change("!3", "2026-10-02T12:00:00Z", 2, false),
                    change("!2", "2026-09-28T12:00:00.123Z", 0, true),
                    change("!1", "2026-09-27T12:00:00.000004500Z", 1, false),
                ],
            }),
            history_unread: None,
        },
        ChangeReviewEvidence {
            forge: "github".into(),
            project: "acme/\u{e9}t\u{e9} \"quoted\" \\ back".into(),
            branch: "release/2026".into(),
            window_days: 90,
            settings: Some(ReviewSettings {
                required_approvals: 2,
                author_approval_prevented: true,
                direct_push_refused: true,
                described: "rulesets require 2 approvals, branch protection requires 0 approvals on release/2026, author approval prevented by GitHub".into(),
            }),
            settings_unread: None,
            history: None,
            history_unread: Some("GitHub refused the pull requests to this token (HTTP 403): a fine-grained token needs Pull requests: read".into()),
        },
        ChangeReviewEvidence {
            forge: "gitlab".into(),
            project: "ctl\u{1}\u{1f}\t\n\r\u{8}\u{c}\u{7f}\u{2028} emoji \u{1f600}".into(),
            branch: String::new(),
            window_days: 1,
            settings: Some(ReviewSettings {
                required_approvals: 0,
                author_approval_prevented: false,
                direct_push_refused: false,
                described: String::new(),
            }),
            settings_unread: None,
            history: Some(ReviewHistory {
                complete: false,
                changes: Vec::new(),
            }),
            history_unread: None,
        },
    ]
}

#[test]
fn the_evidence_is_stored_and_digested_as_the_jvm_writes_it() {
    for (evidence, (json, digest)) in cases().iter().zip(JVM) {
        assert_eq!(evidence.json(), json);
        assert_eq!(sha256_hex(evidence.json()), digest);
        // And read back as the checklists read it, to the same value.
        assert_eq!(ChangeReviewEvidence::read(json).as_ref(), Some(evidence));
    }
}
