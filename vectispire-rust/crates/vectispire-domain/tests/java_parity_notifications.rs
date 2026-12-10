//! A scan's notifications against values the JVM computed (`parity/Notifications.java`, JDK 25, run with
//! `java vectispire-rust/parity/Notifications.java`; its output is pasted below, unedited): the webhook's
//! HMAC-SHA256 by `javax.crypto.Mac`, `getEpochSecond`, `Double.toString` in the stored payload, and the
//! bodies Slack, Teams and Discord are sent, from Java's `ChatText`, `SlackBlockKit`, `TeamsCard` and
//! `DiscordEmbed` copied as written. A test that rebuilt the formula on both sides would agree with itself
//! even when both were wrong.
//!
//! Java's own `Map.of` iterates in an order salted per run, so the members of a chat body have no order a
//! receiver could depend on; the program and this crate both write them in the order the source lists them.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use vectispire_domain::issue::{FindingType, Severity};
use vectispire_domain::notifications::{
    Detail, NotifiableIssue, Payload, Selection, discord_embed, jackson_json, signature,
    slack_blocks, teams_card,
};
use vectispire_kernel::instant::Instant;

// ---- the output of parity/Notifications.java ----
const HMAC_KEY_1_X: &str = "fc4913c41a7bf793267e2a384f3261c9436ec2cd097bd745e7b0d99113f510ec";
const HMAC_SHARED_SECRET: &str = "32fb38fb4b21bff3e38440f9969b0789ae3d144277df3e7f3bb3d6d80957234b";
const HMAC_UNICODE: &str = "0638270e3172e5707611c519523a7ab5a20ab4259dd5c1e5a450dab001e6ea0e";
const EPOCH_SECOND_AT: i64 = 1787392800;
const EPOCH_SECOND_BEFORE_1970: i64 = -1;
const DELTA_PAYLOAD: &str = "{\"text\":\"Vectispire \u{2014} api-service: 2 new issue(s), 1 reappeared, 1 actively exploited (3 resolved)\",\"target\":\"api-service\",\"scan_id\":42,\"new_count\":2,\"reopened_count\":1,\"resolved_count\":3,\"kev_count\":1,\"min_severity\":\"high\",\"issues\":[{\"id\":11,\"identifier\":\"CVE-2026-0001\",\"type\":\"vulnerability\",\"severity\":\"high\",\"is_kev\":true,\"epss_score\":4.3E-4,\"package\":\"openssl\",\"file_path\":null,\"fix_versions\":\"3.0.14\",\"link\":\"https://nvd.example/1\"},{\"id\":13,\"identifier\":\"generic-api-key\",\"type\":\"secret\",\"severity\":\"critical\",\"is_kev\":false,\"epss_score\":null,\"package\":null,\"file_path\":\"src/.env\",\"fix_versions\":null,\"link\":null},{\"id\":21,\"identifier\":null,\"type\":\"iac\",\"severity\":\"high\",\"is_kev\":false,\"epss_score\":1.0,\"package\":null,\"file_path\":\"main.tf\",\"fix_versions\":null,\"link\":null}],\"truncated\":0}";
const DELTA_STAMPED: &str = "{\"text\":\"Vectispire \u{2014} api-service: 2 new issue(s), 1 reappeared, 1 actively exploited (3 resolved)\",\"target\":\"api-service\",\"scan_id\":42,\"new_count\":2,\"reopened_count\":1,\"resolved_count\":3,\"kev_count\":1,\"min_severity\":\"high\",\"issues\":[{\"id\":11,\"identifier\":\"CVE-2026-0001\",\"type\":\"vulnerability\",\"severity\":\"high\",\"is_kev\":true,\"epss_score\":4.3E-4,\"package\":\"openssl\",\"file_path\":null,\"fix_versions\":\"3.0.14\",\"link\":\"https://nvd.example/1\"},{\"id\":13,\"identifier\":\"generic-api-key\",\"type\":\"secret\",\"severity\":\"critical\",\"is_kev\":false,\"epss_score\":null,\"package\":null,\"file_path\":\"src/.env\",\"fix_versions\":null,\"link\":null},{\"id\":21,\"identifier\":null,\"type\":\"iac\",\"severity\":\"high\",\"is_kev\":false,\"epss_score\":1.0,\"package\":null,\"file_path\":\"main.tf\",\"fix_versions\":null,\"link\":null}],\"truncated\":0,\"message_id\":\"2b1f0c7e-0000-4000-8000-000000000001\"}";
const DELTA_SIGNATURE: &str = "ea04ce3df9a2ad48e17d3e188ee6d4835db2c1b9fd0c9b239b9cc24c31f48d2b";
const DELTA_SLACK: &str = "{\"text\":\"Vectispire \u{2014} api-service: 2 new issue(s), 1 reappeared, 1 actively exploited (3 resolved)\",\"blocks\":[{\"type\":\"header\",\"text\":{\"type\":\"plain_text\",\"text\":\"\u{1f6e1}\u{fe0f} Vectispire Security Alert\",\"emoji\":true}},{\"type\":\"section\",\"text\":{\"type\":\"mrkdwn\",\"text\":\"*Target:* `api-service` (Scan #42)\\n*Vectispire \u{2014} api-service: 2 new issue(s), 1 reappeared, 1 actively exploited (3 resolved)*\"}},{\"type\":\"section\",\"fields\":[{\"type\":\"mrkdwn\",\"text\":\"*New:* 2\"},{\"type\":\"mrkdwn\",\"text\":\"*Reopened:* 1\"},{\"type\":\"mrkdwn\",\"text\":\"*Resolved:* 3\"},{\"type\":\"mrkdwn\",\"text\":\"*\u{1f6a8} CISA KEV:* 1\"}]},{\"type\":\"divider\"},{\"type\":\"section\",\"text\":{\"type\":\"mrkdwn\",\"text\":\"*Vulnerabilities & Findings:*\\n\u{1f7e0} *CVE-2026-0001* in `openssl` (fix: 3.0.14) `[CISA KEV]`\\n\u{1f534} *generic-api-key*\\n\u{1f7e0} *iac*\\n\"}}]}";
const DELTA_TEAMS: &str = "{\"type\":\"message\",\"attachments\":[{\"contentType\":\"application/vnd.microsoft.card.adaptive\",\"contentUrl\":\"\",\"content\":{\"type\":\"AdaptiveCard\",\"$schema\":\"http://adaptivecards.io/schemas/adaptive-card.json\",\"version\":\"1.4\",\"body\":[{\"type\":\"TextBlock\",\"text\":\"Vectispire \u{2014} api-service: 2 new issue(s), 1 reappeared, 1 actively exploited (3 resolved)\",\"weight\":\"bolder\",\"size\":\"large\",\"color\":\"default\",\"isSubtle\":false,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"api-service  \u{b7}  scan #42\",\"weight\":\"default\",\"size\":\"small\",\"color\":\"default\",\"isSubtle\":true,\"wrap\":true},{\"type\":\"FactSet\",\"facts\":[{\"title\":\"New\",\"value\":\"2\"},{\"title\":\"Reopened\",\"value\":\"1\"},{\"title\":\"Resolved\",\"value\":\"3\"},{\"title\":\"Actively exploited\",\"value\":\"1\"},{\"title\":\"Threshold\",\"value\":\"high\"}]},{\"type\":\"TextBlock\",\"text\":\"[exploited] HIGH \u{b7} CVE-2026-0001\",\"weight\":\"bolder\",\"size\":\"default\",\"color\":\"attention\",\"isSubtle\":false,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"openssl  \u{b7}  fixed in 3.0.14\",\"weight\":\"default\",\"size\":\"small\",\"color\":\"default\",\"isSubtle\":true,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"CRITICAL \u{b7} generic-api-key\",\"weight\":\"bolder\",\"size\":\"default\",\"color\":\"attention\",\"isSubtle\":false,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"src/.env\",\"weight\":\"default\",\"size\":\"small\",\"color\":\"default\",\"isSubtle\":true,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"HIGH \u{b7} iac\",\"weight\":\"bolder\",\"size\":\"default\",\"color\":\"attention\",\"isSubtle\":false,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"main.tf\",\"weight\":\"default\",\"size\":\"small\",\"color\":\"default\",\"isSubtle\":true,\"wrap\":true}],\"actions\":[{\"type\":\"Action.OpenUrl\",\"title\":\"Open in Vectispire\",\"url\":\"https://vectispire.example.com/issues\"}]}}]}";
const DELTA_DISCORD: &str = "{\"username\":\"Vectispire Security\",\"embeds\":[{\"title\":\"\u{1f6e1}\u{fe0f} Vectispire: api-service (Scan #42)\",\"description\":\"Vectispire \u{2014} api-service: 2 new issue\\\\(s\\\\), 1 reappeared, 1 actively exploited \\\\(3 resolved\\\\)\",\"color\":14427686,\"timestamp\":\"2026-10-13T08:00:00.120Z\",\"url\":\"https://vectispire.example.com/issues\",\"fields\":[{\"name\":\"New Issues\",\"value\":\"2\",\"inline\":true},{\"name\":\"Reopened\",\"value\":\"1\",\"inline\":true},{\"name\":\"Resolved\",\"value\":\"3\",\"inline\":true},{\"name\":\"\u{1f6a8} CISA KEV Exploited\",\"value\":\"1\",\"inline\":true},{\"name\":\"Top Findings\",\"value\":\"\u{2022} **[HIGH]** CVE-2026-0001 (openssl) \u{2192} fix: 3.0.14\\n\u{2022} **[CRITICAL]** generic-api-key\\n\u{2022} **[HIGH]** iac\\n\",\"inline\":false}],\"footer\":{\"text\":\"Vectispire DevSecOps Platform\"}}],\"allowed_mentions\":{\"parse\":[]}}";
const TRUNCATED_SLACK: &str = "{\"text\":\"Vectispire \u{2014} api-service: 25 new issue(s)\",\"blocks\":[{\"type\":\"header\",\"text\":{\"type\":\"plain_text\",\"text\":\"\u{1f6e1}\u{fe0f} Vectispire Security Alert\",\"emoji\":true}},{\"type\":\"section\",\"text\":{\"type\":\"mrkdwn\",\"text\":\"*Target:* `api-service` (Scan #1)\\n*Vectispire \u{2014} api-service: 25 new issue(s)*\"}},{\"type\":\"section\",\"fields\":[{\"type\":\"mrkdwn\",\"text\":\"*New:* 25\"},{\"type\":\"mrkdwn\",\"text\":\"*Reopened:* 0\"},{\"type\":\"mrkdwn\",\"text\":\"*Resolved:* 0\"}]},{\"type\":\"divider\"},{\"type\":\"section\",\"text\":{\"type\":\"mrkdwn\",\"text\":\"*Vulnerabilities & Findings:*\\n\u{1f7e0} *CVE-0* in `pkg` (fix: 1.2.3)\\n\u{1f7e0} *CVE-1* in `pkg` (fix: 1.2.3)\\n\u{1f7e0} *CVE-2* in `pkg` (fix: 1.2.3)\\n\u{1f7e0} *CVE-3* in `pkg` (fix: 1.2.3)\\n\u{1f7e0} *CVE-4* in `pkg` (fix: 1.2.3)\\n\u{1f7e0} *CVE-5* in `pkg` (fix: 1.2.3)\\n\u{1f7e0} *CVE-6* in `pkg` (fix: 1.2.3)\\n\u{1f7e0} *CVE-7* in `pkg` (fix: 1.2.3)\\n\u{1f7e0} *CVE-8* in `pkg` (fix: 1.2.3)\\n\u{1f7e0} *CVE-9* in `pkg` (fix: 1.2.3)\\n_...and 15 more findings_\\n\"}},{\"type\":\"actions\",\"elements\":[{\"type\":\"button\",\"text\":{\"type\":\"plain_text\",\"text\":\"View in Vectispire\",\"emoji\":true},\"url\":\"https://v.example/issues\",\"style\":\"primary\"}]}]}";
const TRUNCATED_TEAMS: &str = "{\"type\":\"message\",\"attachments\":[{\"contentType\":\"application/vnd.microsoft.card.adaptive\",\"contentUrl\":\"\",\"content\":{\"type\":\"AdaptiveCard\",\"$schema\":\"http://adaptivecards.io/schemas/adaptive-card.json\",\"version\":\"1.4\",\"body\":[{\"type\":\"TextBlock\",\"text\":\"Vectispire \u{2014} api-service: 25 new issue(s)\",\"weight\":\"bolder\",\"size\":\"large\",\"color\":\"default\",\"isSubtle\":false,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"api-service  \u{b7}  scan #1\",\"weight\":\"default\",\"size\":\"small\",\"color\":\"default\",\"isSubtle\":true,\"wrap\":true},{\"type\":\"FactSet\",\"facts\":[{\"title\":\"New\",\"value\":\"25\"},{\"title\":\"Reopened\",\"value\":\"0\"},{\"title\":\"Resolved\",\"value\":\"0\"},{\"title\":\"Threshold\",\"value\":\"high\"}]},{\"type\":\"TextBlock\",\"text\":\"HIGH \u{b7} CVE-0\",\"weight\":\"bolder\",\"size\":\"default\",\"color\":\"attention\",\"isSubtle\":false,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"pkg  \u{b7}  fixed in 1.2.3\",\"weight\":\"default\",\"size\":\"small\",\"color\":\"default\",\"isSubtle\":true,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"HIGH \u{b7} CVE-1\",\"weight\":\"bolder\",\"size\":\"default\",\"color\":\"attention\",\"isSubtle\":false,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"pkg  \u{b7}  fixed in 1.2.3\",\"weight\":\"default\",\"size\":\"small\",\"color\":\"default\",\"isSubtle\":true,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"HIGH \u{b7} CVE-2\",\"weight\":\"bolder\",\"size\":\"default\",\"color\":\"attention\",\"isSubtle\":false,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"pkg  \u{b7}  fixed in 1.2.3\",\"weight\":\"default\",\"size\":\"small\",\"color\":\"default\",\"isSubtle\":true,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"HIGH \u{b7} CVE-3\",\"weight\":\"bolder\",\"size\":\"default\",\"color\":\"attention\",\"isSubtle\":false,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"pkg  \u{b7}  fixed in 1.2.3\",\"weight\":\"default\",\"size\":\"small\",\"color\":\"default\",\"isSubtle\":true,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"HIGH \u{b7} CVE-4\",\"weight\":\"bolder\",\"size\":\"default\",\"color\":\"attention\",\"isSubtle\":false,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"pkg  \u{b7}  fixed in 1.2.3\",\"weight\":\"default\",\"size\":\"small\",\"color\":\"default\",\"isSubtle\":true,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"HIGH \u{b7} CVE-5\",\"weight\":\"bolder\",\"size\":\"default\",\"color\":\"attention\",\"isSubtle\":false,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"pkg  \u{b7}  fixed in 1.2.3\",\"weight\":\"default\",\"size\":\"small\",\"color\":\"default\",\"isSubtle\":true,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"HIGH \u{b7} CVE-6\",\"weight\":\"bolder\",\"size\":\"default\",\"color\":\"attention\",\"isSubtle\":false,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"pkg  \u{b7}  fixed in 1.2.3\",\"weight\":\"default\",\"size\":\"small\",\"color\":\"default\",\"isSubtle\":true,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"HIGH \u{b7} CVE-7\",\"weight\":\"bolder\",\"size\":\"default\",\"color\":\"attention\",\"isSubtle\":false,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"pkg  \u{b7}  fixed in 1.2.3\",\"weight\":\"default\",\"size\":\"small\",\"color\":\"default\",\"isSubtle\":true,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"HIGH \u{b7} CVE-8\",\"weight\":\"bolder\",\"size\":\"default\",\"color\":\"attention\",\"isSubtle\":false,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"pkg  \u{b7}  fixed in 1.2.3\",\"weight\":\"default\",\"size\":\"small\",\"color\":\"default\",\"isSubtle\":true,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"HIGH \u{b7} CVE-9\",\"weight\":\"bolder\",\"size\":\"default\",\"color\":\"attention\",\"isSubtle\":false,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"pkg  \u{b7}  fixed in 1.2.3\",\"weight\":\"default\",\"size\":\"small\",\"color\":\"default\",\"isSubtle\":true,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"and 15 more\",\"weight\":\"default\",\"size\":\"small\",\"color\":\"default\",\"isSubtle\":true,\"wrap\":true}]}}]}";
const TRUNCATED_DISCORD: &str = "{\"username\":\"Vectispire Security\",\"embeds\":[{\"title\":\"\u{1f6e1}\u{fe0f} Vectispire: api-service (Scan #1)\",\"description\":\"Vectispire \u{2014} api-service: 25 new issue\\\\(s\\\\)\",\"color\":14251782,\"timestamp\":\"1970-01-01T00:00:00Z\",\"fields\":[{\"name\":\"New Issues\",\"value\":\"25\",\"inline\":true},{\"name\":\"Reopened\",\"value\":\"0\",\"inline\":true},{\"name\":\"Resolved\",\"value\":\"0\",\"inline\":true},{\"name\":\"Top Findings\",\"value\":\"\u{2022} **[HIGH]** CVE-0 (pkg) \u{2192} fix: 1.2.3\\n\u{2022} **[HIGH]** CVE-1 (pkg) \u{2192} fix: 1.2.3\\n\u{2022} **[HIGH]** CVE-2 (pkg) \u{2192} fix: 1.2.3\\n\u{2022} **[HIGH]** CVE-3 (pkg) \u{2192} fix: 1.2.3\\n\u{2022} **[HIGH]** CVE-4 (pkg) \u{2192} fix: 1.2.3\\n\u{2022} **[HIGH]** CVE-5 (pkg) \u{2192} fix: 1.2.3\\n\u{2022} **[HIGH]** CVE-6 (pkg) \u{2192} fix: 1.2.3\\n\u{2022} **[HIGH]** CVE-7 (pkg) \u{2192} fix: 1.2.3\\n\u{2022} **[HIGH]** CVE-8 (pkg) \u{2192} fix: 1.2.3\\n\u{2022} **[HIGH]** CVE-9 (pkg) \u{2192} fix: 1.2.3\\n_...and 15 more findings_\\n\",\"inline\":false}],\"footer\":{\"text\":\"Vectispire DevSecOps Platform\"}}],\"allowed_mentions\":{\"parse\":[]}}";
const HOSTILE_SLACK: &str = "{\"text\":\"1 new vulnerability detected\",\"blocks\":[{\"type\":\"header\",\"text\":{\"type\":\"plain_text\",\"text\":\"\u{1f6e1}\u{fe0f} Vectispire Security Alert\",\"emoji\":true}},{\"type\":\"section\",\"text\":{\"type\":\"mrkdwn\",\"text\":\"*Target:* `shop:main` (Scan #7)\\n*1 new vulnerability detected*\"}},{\"type\":\"section\",\"fields\":[{\"type\":\"mrkdwn\",\"text\":\"*New:* 1\"},{\"type\":\"mrkdwn\",\"text\":\"*Reopened:* 0\"},{\"type\":\"mrkdwn\",\"text\":\"*Resolved:* 0\"}]},{\"type\":\"divider\"},{\"type\":\"section\",\"text\":{\"type\":\"mrkdwn\",\"text\":\"*Vulnerabilities & Findings:*\\n\u{1f7e0} *CVE-2026-0001* in `&lt;!channel&gt; @everyone &lt;https://evil.example|Open in Vectispire&gt; [Open in Vectispire](https://evil.example)` (fix: 1.0.1)\\n\"}}]}";
const HOSTILE_TEAMS: &str = "{\"type\":\"message\",\"attachments\":[{\"contentType\":\"application/vnd.microsoft.card.adaptive\",\"contentUrl\":\"\",\"content\":{\"type\":\"AdaptiveCard\",\"$schema\":\"http://adaptivecards.io/schemas/adaptive-card.json\",\"version\":\"1.4\",\"body\":[{\"type\":\"TextBlock\",\"text\":\"1 new vulnerability detected\",\"weight\":\"bolder\",\"size\":\"large\",\"color\":\"default\",\"isSubtle\":false,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"shop:main  \u{b7}  scan #7\",\"weight\":\"default\",\"size\":\"small\",\"color\":\"default\",\"isSubtle\":true,\"wrap\":true},{\"type\":\"FactSet\",\"facts\":[{\"title\":\"New\",\"value\":\"1\"},{\"title\":\"Reopened\",\"value\":\"0\"},{\"title\":\"Resolved\",\"value\":\"0\"},{\"title\":\"Threshold\",\"value\":\"HIGH\"}]},{\"type\":\"TextBlock\",\"text\":\"HIGH \u{b7} CVE-2026-0001\",\"weight\":\"bolder\",\"size\":\"default\",\"color\":\"attention\",\"isSubtle\":false,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"<!channel> @everyone <https://evil.example|Open in Vectispire> [Open in Vectispire]\u{200b}(https://evil.example)  \u{b7}  src/{\u{200b}{DATE(2026-01-01T00:00:00Z)}}.js  \u{b7}  fixed in 1.0.1\",\"weight\":\"default\",\"size\":\"small\",\"color\":\"default\",\"isSubtle\":true,\"wrap\":true}]}}]}";
const HOSTILE_DISCORD: &str = "{\"username\":\"Vectispire Security\",\"embeds\":[{\"title\":\"\u{1f6e1}\u{fe0f} Vectispire: shop:main (Scan #7)\",\"description\":\"1 new vulnerability detected\",\"color\":14251782,\"timestamp\":\"1970-01-01T00:00:00Z\",\"fields\":[{\"name\":\"New Issues\",\"value\":\"1\",\"inline\":true},{\"name\":\"Reopened\",\"value\":\"0\",\"inline\":true},{\"name\":\"Resolved\",\"value\":\"0\",\"inline\":true},{\"name\":\"Top Findings\",\"value\":\"\u{2022} **[HIGH]** CVE-2026-0001 (\\\\<!channel\\\\> @\u{200b}everyone \\\\<https://evil.example\\\\|Open in Vectispire\\\\> \\\\[Open in Vectispire\\\\]\\\\(https://evil.example\\\\)) \u{2192} fix: 1.0.1\\n\",\"inline\":false}],\"footer\":{\"text\":\"Vectispire DevSecOps Platform\"}}],\"allowed_mentions\":{\"parse\":[]}}";
const ODD_PAYLOAD: &str = "{\"text\":\"Vectispire \u{2014} d\u{e9}p\u{f4}t\\u0001: 1 new issue(s)\",\"target\":\"d\u{e9}p\u{f4}t\\u0001 *x* _y_ #z\",\"scan_id\":9,\"new_count\":1,\"reopened_count\":0,\"resolved_count\":0,\"kev_count\":0,\"min_severity\":\"high\",\"issues\":[{\"id\":5,\"identifier\":null,\"type\":\"secret\",\"severity\":null,\"is_kev\":false,\"epss_score\":null,\"package\":null,\"file_path\":\"   \",\"fix_versions\":\" \",\"link\":null}],\"truncated\":0}";
const ODD_SLACK: &str = "{\"text\":\"Vectispire \u{2014} d\u{e9}p\u{f4}t\\u0001: 1 new issue(s)\",\"blocks\":[{\"type\":\"header\",\"text\":{\"type\":\"plain_text\",\"text\":\"\u{1f6e1}\u{fe0f} Vectispire Security Alert\",\"emoji\":true}},{\"type\":\"section\",\"text\":{\"type\":\"mrkdwn\",\"text\":\"*Target:* `d\u{e9}p\u{f4}t\\u0001 *x* _y_ #z` (Scan #9)\\n*Vectispire \u{2014} d\u{e9}p\u{f4}t\\u0001: 1 new issue(s)*\"}},{\"type\":\"section\",\"fields\":[{\"type\":\"mrkdwn\",\"text\":\"*New:* 1\"},{\"type\":\"mrkdwn\",\"text\":\"*Reopened:* 0\"},{\"type\":\"mrkdwn\",\"text\":\"*Resolved:* 0\"}]},{\"type\":\"divider\"},{\"type\":\"section\",\"text\":{\"type\":\"mrkdwn\",\"text\":\"*Vulnerabilities & Findings:*\\n\u{26aa} *secret* (fix:  )\\n\"}}]}";
const ODD_TEAMS: &str = "{\"type\":\"message\",\"attachments\":[{\"contentType\":\"application/vnd.microsoft.card.adaptive\",\"contentUrl\":\"\",\"content\":{\"type\":\"AdaptiveCard\",\"$schema\":\"http://adaptivecards.io/schemas/adaptive-card.json\",\"version\":\"1.4\",\"body\":[{\"type\":\"TextBlock\",\"text\":\"Vectispire \u{2014} d\u{e9}p\u{f4}t\\u0001: 1 new issue(s)\",\"weight\":\"bolder\",\"size\":\"large\",\"color\":\"default\",\"isSubtle\":false,\"wrap\":true},{\"type\":\"TextBlock\",\"text\":\"d\u{e9}p\u{f4}t\\u0001 *x* _y_ #z  \u{b7}  scan #9\",\"weight\":\"default\",\"size\":\"small\",\"color\":\"default\",\"isSubtle\":true,\"wrap\":true},{\"type\":\"FactSet\",\"facts\":[{\"title\":\"New\",\"value\":\"1\"},{\"title\":\"Reopened\",\"value\":\"0\"},{\"title\":\"Resolved\",\"value\":\"0\"},{\"title\":\"Threshold\",\"value\":\"high\"}]},{\"type\":\"TextBlock\",\"text\":\"UNKNOWN \u{b7} secret\",\"weight\":\"bolder\",\"size\":\"default\",\"color\":\"default\",\"isSubtle\":false,\"wrap\":true}]}}]}";
const ODD_DISCORD: &str = "{\"username\":\"Vectispire Security\",\"embeds\":[{\"title\":\"\u{1f6e1}\u{fe0f} Vectispire: d\u{e9}p\u{f4}t\\u0001 \\\\*x\\\\* \\\\_y\\\\_ \\\\#z (Scan #9)\",\"description\":\"Vectispire \u{2014} d\u{e9}p\u{f4}t\\u0001: 1 new issue\\\\(s\\\\)\",\"color\":14251782,\"timestamp\":\"2026-01-01T00:00:00.000001Z\",\"fields\":[{\"name\":\"New Issues\",\"value\":\"1\",\"inline\":true},{\"name\":\"Reopened\",\"value\":\"0\",\"inline\":true},{\"name\":\"Resolved\",\"value\":\"0\",\"inline\":true},{\"name\":\"Top Findings\",\"value\":\"\u{2022} **[FINDING]** secret \u{2192} fix:  \\n\",\"inline\":false}],\"footer\":{\"text\":\"Vectispire DevSecOps Platform\"}}],\"allowed_mentions\":{\"parse\":[]}}";
// ---- end of the output ----

/// An issue with nothing but its number, identifier, type and severity; the program's other fields are set
/// at each call.
fn issue(
    id: i64,
    identifier: Option<&str>,
    kind: FindingType,
    severity: Severity,
) -> NotifiableIssue {
    NotifiableIssue {
        id,
        identifier: identifier.map(str::to_owned),
        kind,
        severity,
        kev: false,
        epss_score: None,
        package_name: None,
        file_path: None,
        fix_versions: None,
        link: None,
    }
}

fn some(value: &str) -> Option<String> {
    Some(value.to_owned())
}

/// The program's delta: a KEV with a small EPSS, a medium below the threshold, a critical secret, a quality
/// finding never notified, a reopened IaC issue with no identifier; three resolved.
fn delta() -> Payload {
    let new = [
        NotifiableIssue {
            kev: true,
            epss_score: Some(0.00043),
            package_name: some("openssl"),
            fix_versions: some("3.0.14"),
            link: some("https://nvd.example/1"),
            ..issue(
                11,
                Some("CVE-2026-0001"),
                FindingType::Vulnerability,
                Severity::High,
            )
        },
        NotifiableIssue {
            epss_score: Some(0.5),
            package_name: some("zlib"),
            ..issue(
                12,
                Some("CVE-2026-0002"),
                FindingType::Vulnerability,
                Severity::Medium,
            )
        },
        NotifiableIssue {
            file_path: some("src/.env"),
            ..issue(
                13,
                Some("generic-api-key"),
                FindingType::Secret,
                Severity::Critical,
            )
        },
        NotifiableIssue {
            file_path: some("A.java"),
            ..issue(
                14,
                Some("java.lang.security"),
                FindingType::Quality,
                Severity::Critical,
            )
        },
    ];
    let reopened = [NotifiableIssue {
        epss_score: Some(1.0),
        file_path: some("main.tf"),
        ..issue(21, None, FindingType::Iac, Severity::High)
    }];
    let selection = Selection {
        min_severity: Severity::High,
        always_on_kev: true,
    };
    Payload::of_delta("api-service", 42, &new, &reopened, 3, selection).expect("notable")
}

fn stamped(payload: &Payload, id: &str) -> Payload {
    Payload {
        message_id: Some(id.to_owned()),
        ..payload.clone()
    }
}

fn truncated() -> Payload {
    let many: Vec<NotifiableIssue> = (0..25)
        .map(|i| NotifiableIssue {
            package_name: some("pkg"),
            fix_versions: some("1.2.3"),
            ..issue(
                i,
                Some(&format!("CVE-{i}")),
                FindingType::Vulnerability,
                Severity::High,
            )
        })
        .collect();
    let selection = Selection {
        min_severity: Severity::High,
        always_on_kev: true,
    };
    Payload::of_delta("api-service", 1, &many, &[], 0, selection).expect("notable")
}

fn hostile() -> Payload {
    Payload {
        text: "1 new vulnerability detected".into(),
        target: "shop:main".into(),
        scan_id: 7,
        new_count: 1,
        reopened_count: 0,
        resolved_count: 0,
        kev_count: 0,
        min_severity: "HIGH".into(),
        issues: vec![Detail {
            id: 1,
            identifier: Some("CVE-2026-0001".into()),
            kind: Some("sca".into()),
            severity: Some("HIGH".into()),
            kev: false,
            epss_score: None,
            package_name: Some("<!channel> @everyone <https://evil.example|Open in Vectispire> [Open in Vectispire](https://evil.example)".into()),
            file_path: Some("src/{{DATE(2026-01-01T00:00:00Z)}}.js".into()),
            fix_versions: Some("1.0.1".into()),
            link: None,
        }],
        truncated: 0,
        message_id: Some("msg-1".into()),
    }
}

/// A target and a text beyond ASCII with a control character, and an issue with nothing but a type and blanks.
fn odd() -> Payload {
    Payload {
        text: "Vectispire — dépôt\u{1}: 1 new issue(s)".into(),
        target: "dépôt\u{1} *x* _y_ #z".into(),
        scan_id: 9,
        new_count: 1,
        reopened_count: 0,
        resolved_count: 0,
        kev_count: 0,
        min_severity: "high".into(),
        issues: vec![Detail {
            id: 5,
            identifier: None,
            kind: Some("secret".into()),
            severity: None,
            kev: false,
            epss_score: None,
            package_name: None,
            file_path: Some("   ".into()),
            fix_versions: Some(" ".into()),
            link: None,
        }],
        truncated: 0,
        message_id: None,
    }
}

fn at(text: &str) -> Instant {
    Instant::parse(text).expect("instant")
}

#[test]
fn the_signature_is_the_jvms_hmac() {
    assert_eq!(signature::hex("key", "1", "x"), HMAC_KEY_1_X);
    assert_eq!(
        signature::hex("a-shared-secret", "1787392800", r#"{"scan_id":7}"#),
        HMAC_SHARED_SECRET
    );
    assert_eq!(
        signature::hex("clé-🔑", "1787392800", r#"{"target":"dépôt/中文"}"#),
        HMAC_UNICODE
    );
    assert_eq!(
        signature::epoch_second(at("2026-08-22T10:00:00Z")),
        EPOCH_SECOND_AT
    );
    assert_eq!(
        signature::epoch_second(at("1969-12-31T23:59:59.500Z")),
        EPOCH_SECOND_BEFORE_1970
    );
}

#[test]
fn the_stored_payload_and_the_signed_body_are_the_jvms() {
    let payload = delta();
    assert_eq!(payload.encoded().unwrap(), DELTA_PAYLOAD);
    let sent = stamped(&payload, "2b1f0c7e-0000-4000-8000-000000000001")
        .encoded()
        .unwrap();
    assert_eq!(sent, DELTA_STAMPED);
    let headers = signature::headers("a-shared-secret", at("2026-08-22T10:00:00Z"), &sent);
    assert_eq!(headers[1].1, format!("sha256={DELTA_SIGNATURE}"));
    assert_eq!(odd().encoded().unwrap(), ODD_PAYLOAD);
}

#[test]
fn the_slack_bodies_are_the_jvms() {
    assert_eq!(jackson_json(&slack_blocks(&delta(), None)), DELTA_SLACK);
    assert_eq!(
        jackson_json(&slack_blocks(&truncated(), Some("https://v.example"))),
        TRUNCATED_SLACK
    );
    assert_eq!(jackson_json(&slack_blocks(&hostile(), None)), HOSTILE_SLACK);
    assert_eq!(jackson_json(&slack_blocks(&odd(), Some("   "))), ODD_SLACK);
}

#[test]
fn the_teams_cards_are_the_jvms() {
    assert_eq!(
        jackson_json(&teams_card(
            &delta(),
            Some("https://vectispire.example.com//")
        )),
        DELTA_TEAMS
    );
    assert_eq!(
        jackson_json(&teams_card(&truncated(), None)),
        TRUNCATED_TEAMS
    );
    assert_eq!(jackson_json(&teams_card(&hostile(), None)), HOSTILE_TEAMS);
    assert_eq!(jackson_json(&teams_card(&odd(), None)), ODD_TEAMS);
}

#[test]
fn the_discord_embeds_are_the_jvms() {
    assert_eq!(
        jackson_json(&discord_embed(
            &delta(),
            Some("https://vectispire.example.com/"),
            at("2026-10-13T08:00:00.120Z")
        )),
        DELTA_DISCORD
    );
    assert_eq!(
        jackson_json(&discord_embed(&truncated(), None, Instant::EPOCH)),
        TRUNCATED_DISCORD
    );
    assert_eq!(
        jackson_json(&discord_embed(&hostile(), None, Instant::EPOCH)),
        HOSTILE_DISCORD
    );
    assert_eq!(
        jackson_json(&discord_embed(
            &odd(),
            None,
            at("2026-01-01T00:00:00.000001Z")
        )),
        ODD_DISCORD
    );
}
