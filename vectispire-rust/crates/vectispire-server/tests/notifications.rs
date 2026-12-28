//! A scan's notifications against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL — the same
//! tests on either): routed from a real fold, queued in `t_outbox_message`, delivered through a recording
//! `JsonPost`. Carries Java's `ProjectNotificationRoutingTest`, `TeamNotificationRoutingTest`,
//! `NotificationServiceTest` (the delivery's half), `WebhookSigningTest` and the outbox cases of
//! `NotificationChannelSwitchRoutesTest`. Fails without the URL: a suite that skips itself reports green
//! having checked nothing.

#![expect(clippy::expect_used, clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use vectispire_crypto::{Context, EncryptionKey};
use vectispire_domain::issue::{FindingType, Severity};
use vectispire_domain::notification_channel::ChannelKind;
use vectispire_domain::notifications::{
    MailRelay, Payload, discord_embed, jackson_json, setting, signature, slack_blocks, teams_card,
};
use vectispire_domain::observation::{Observation, ObservedFinding};
use vectispire_domain::outbound::Policy;
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::ids::{ContainerId, RepositoryId};
use vectispire_kernel::instant::Instant;
use vectispire_server::kms::Kms;
use vectispire_server::notify::{self, Channels, HANDLED, Undelivered};
use vectispire_server::send::{JsonPost, JsonRequest, SendError, Sent};
use vectispire_storage::backlog::{self, Fold};
use vectispire_storage::fixtures::{self, PendingScan};
use vectispire_storage::{Database, outbox, settings};

fn key(seed: u8) -> EncryptionKey {
    use base64::Engine as _;
    EncryptionKey::derive(&base64::engine::general_purpose::STANDARD.encode([seed; 32]))
        .expect("key")
}

fn now() -> Instant {
    Instant::utc(2026, 8, 22, 10, 0, 0).expect("instant")
}

async fn migrated(name: &str) -> Database {
    let url = std::env::var("VECTISPIRE_TEST_DB_URL")
        .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");

    fixtures::migrated_database(&url, &format!("vectispire_rust_notify_{name}"))
        .await
        .expect("a fresh database")
}

// ---- the recording sender ----

#[derive(Debug, Clone, PartialEq, Eq)]
struct Posted {
    url: String,
    body: String,
    policy: Policy,
    label: String,
    headers: Vec<(String, String)>,
}

#[derive(Debug, Default)]
struct Recorder {
    posted: Mutex<Vec<Posted>>,
    answer: Mutex<Option<SendError>>,
}

impl Recorder {
    fn posted(&self) -> Vec<Posted> {
        self.posted.lock().unwrap().clone()
    }

    fn last(&self) -> Posted {
        self.posted().last().cloned().expect("something was posted")
    }
}

impl JsonPost for Recorder {
    fn post_json<'a>(
        &'a self,
        request: JsonRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Sent> + Send + 'a>> {
        self.posted.lock().unwrap().push(Posted {
            url: request.url.to_owned(),
            body: request.body.to_owned(),
            policy: request.policy,
            label: request.label.to_owned(),
            headers: request.headers.to_vec(),
        });
        let answer = self.answer.lock().unwrap().clone();
        Box::pin(std::future::ready(
            answer.map_or_else(|| Ok(String::new()), Err),
        ))
    }
}

// ---- a scan, folded ----

fn finding(identifier: &str, kind: FindingType, severity: Severity, kev: bool) -> ObservedFinding {
    ObservedFinding {
        kind,
        source: "grype".to_owned(),
        identifier: Some(identifier.to_owned()),
        severity,
        package_name: Some("openssl".to_owned()),
        package_version: Some("3.0.0".to_owned()),
        purl: None,
        file_path: Some(format!("{identifier}.lock")),
        line: None,
        direct_dependency: None,
        owasp_category: None,
        cwes: None,
        asvs_refs: None,
        epss_score: None,
        cvss_score: None,
        cvss_vector: None,
        fix_state: None,
        fix_versions: Some("3.0.14".to_owned()),
        link: None,
        kev,
        description: None,
        tool: None,
        tool_name: None,
        tool_version: None,
        suppressed_in_source: None,
    }
}

/// A scan of `target` that observed `findings`, folded and committed; its id and the fold.
async fn folded(db: &Database, target: ScanTarget, findings: Vec<ObservedFinding>) -> (i64, Fold) {
    let (repository, container) = match target {
        ScanTarget::Repository(id) => (Some(id.0), None),
        ScanTarget::Container(id) => (None, Some(id.0)),
    };
    let scan_id = fixtures::pending_scan(
        db,
        &PendingScan {
            repository,
            container,
            required_label: None,
            created_at: now(),
            not_before: None,
        },
    )
    .await
    .expect("scan");
    let observation = Observation {
        scan_id,
        target,
        findings,
        scanned_types: BTreeSet::from([FindingType::Vulnerability, FindingType::Quality]),
        scanned_tools: BTreeSet::new(),
        descriptions: BTreeMap::new(),
    };
    (
        scan_id,
        backlog::fold(db, &observation, now()).await.expect("fold"),
    )
}

async fn repository(db: &Database, name: &str) -> ScanTarget {
    let id = fixtures::repository(db, &format!("https://example.invalid/{name}.git"), name)
        .await
        .expect("repository");
    ScanTarget::Repository(RepositoryId(id))
}

async fn set(db: &Database, key: &str, value: &str) {
    settings::put(db, key, value).await.expect("setting");
}

async fn switch(db: &Database, kind: ChannelKind, on: bool) {
    let value = if on { "true" } else { "false" };
    fixtures::execute(
        db,
        &format!(
            "update t_integration set enabled = {value} where integration_key = '{}'",
            kind.integration_key()
        ),
    )
    .await
    .expect("switch");
}

async fn routed(
    db: &Database,
    scan_id: i64,
    target: ScanTarget,
    fold: &Fold,
) -> Vec<(&'static str, Option<i64>)> {
    notify::messages(db, MailRelay::Absent, scan_id, target, fold)
        .await
        .expect("routed")
        .iter()
        .map(|addressed| (addressed.message.message_type(), addressed.team_id))
        .collect()
}

fn critical() -> Vec<ObservedFinding> {
    vec![finding(
        "CVE-2026-0606",
        FindingType::Vulnerability,
        Severity::Critical,
        false,
    )]
}

// ---- who listens ----

#[tokio::test]
async fn nobody_listening_queues_nothing_and_a_channel_of_its_own_needs_no_webhook() {
    let db = migrated("nobody").await;
    let target = repository(&db, "notified").await;
    let (scan_id, fold) = folded(&db, target, critical()).await;

    assert!(
        routed(&db, scan_id, target, &fold).await.is_empty(),
        "no destination, nothing queued"
    );

    // The webhook alone used to decide whether a delta was built: Slack configured on its own was never sent one.
    set(
        &db,
        setting::SLACK_WEBHOOK_URL.key,
        "https://hooks.slack.example/T/B/x",
    )
    .await;
    assert_eq!(
        routed(&db, scan_id, target, &fold).await,
        [("scan_delta_slack", None)]
    );
}

#[tokio::test]
async fn each_listening_channel_gets_a_row_of_its_own_and_one_switched_off_gets_none() {
    let db = migrated("channels").await;
    let target = repository(&db, "notified").await;
    let (scan_id, fold) = folded(&db, target, critical()).await;
    set(
        &db,
        setting::WEBHOOK_URL.key,
        "https://hooks.example.com/global",
    )
    .await;
    set(
        &db,
        setting::TEAMS_WEBHOOK_URL.key,
        "https://teams.example.com/flow",
    )
    .await;
    set(
        &db,
        setting::SLACK_WEBHOOK_URL.key,
        "https://hooks.slack.example/T/B/x",
    )
    .await;
    set(
        &db,
        setting::DISCORD_WEBHOOK_URL.key,
        "https://discord.example/api/webhooks/1/x",
    )
    .await;
    set(&db, setting::MAIL_RECIPIENTS.key, "soc@example.com").await;

    // One row per destination, so a partial failure is representable; none for mail on a deployment with no
    // relay — the recipients alone are half the channel.
    assert_eq!(
        routed(&db, scan_id, target, &fold).await,
        [
            ("scan_delta", None),
            ("scan_delta_teams", None),
            ("scan_delta_slack", None),
            ("scan_delta_discord", None)
        ]
    );
    // With a relay, mail is a destination like the others.
    let relayed: Vec<&str> = notify::messages(&db, MailRelay::Configured, scan_id, target, &fold)
        .await
        .expect("routed")
        .iter()
        .map(|addressed| addressed.message.message_type())
        .collect();
    assert_eq!(
        relayed,
        [
            "scan_delta",
            "scan_delta_teams",
            "scan_delta_slack",
            "scan_delta_discord",
            "scan_delta_mail"
        ]
    );

    // Switched off by the governor (decision 0040): a row for it would wait for as long as the switch stays off.
    switch(&db, ChannelKind::Slack, false).await;
    // Teams needs its own switch as well as its URL.
    set(&db, setting::TEAMS_ENABLED.key, "false").await;
    assert_eq!(
        routed(&db, scan_id, target, &fold).await,
        [("scan_delta", None), ("scan_delta_discord", None)]
    );

    // A key without a row reads off, as an integration added after the registry does.
    fixtures::execute(
        &db,
        "delete from t_integration where integration_key = 'notification.discord'",
    )
    .await
    .expect("delete");
    assert_eq!(
        routed(&db, scan_id, target, &fold).await,
        [("scan_delta", None)]
    );
}

#[tokio::test]
async fn the_threshold_and_the_exploited_rule_decide_whether_anything_is_said() {
    let db = migrated("threshold").await;
    let target = repository(&db, "notified").await;
    set(
        &db,
        setting::WEBHOOK_URL.key,
        "https://hooks.example.com/global",
    )
    .await;
    let (scan_id, fold) = folded(
        &db,
        target,
        vec![
            finding(
                "CVE-2026-1001",
                FindingType::Vulnerability,
                Severity::Medium,
                false,
            ),
            finding(
                "CVE-2026-1002",
                FindingType::Vulnerability,
                Severity::Low,
                true,
            ),
            finding(
                "java.lang.security",
                FindingType::Quality,
                Severity::Critical,
                false,
            ),
        ],
    )
    .await;
    assert_eq!(fold.new_issues.len(), 3);

    let named = |messages: &[vectispire_domain::notifications::Addressed]| -> Vec<String> {
        let payload: Payload = serde_json::from_str(&messages[0].message.stamped("m")).unwrap();
        payload
            .issues
            .iter()
            .filter_map(|d| d.identifier.clone())
            .collect()
    };

    // The default threshold is high: only the exploited low passes, and quality never does.
    let messages = notify::messages(&db, MailRelay::Absent, scan_id, target, &fold)
        .await
        .unwrap();
    assert_eq!(named(&messages), ["CVE-2026-1002"]);

    set(&db, setting::NOTIFY_ON_KEV.key, "false").await;
    assert!(
        notify::messages(&db, MailRelay::Absent, scan_id, target, &fold)
            .await
            .unwrap()
            .is_empty()
    );

    set(&db, setting::MIN_SEVERITY.key, "medium").await;
    assert_eq!(
        named(
            &notify::messages(&db, MailRelay::Absent, scan_id, target, &fold)
                .await
                .unwrap()
        ),
        ["CVE-2026-1001"]
    );

    // A misspelled threshold is the default, never `unknown`, which would let everything through.
    set(&db, setting::MIN_SEVERITY.key, "prettybad").await;
    assert!(
        notify::messages(&db, MailRelay::Absent, scan_id, target, &fold)
            .await
            .unwrap()
            .is_empty()
    );
    set(&db, setting::MIN_SEVERITY.key, "low").await;
    assert_eq!(
        named(
            &notify::messages(&db, MailRelay::Absent, scan_id, target, &fold)
                .await
                .unwrap()
        ),
        ["CVE-2026-1001", "CVE-2026-1002"]
    );
}

#[tokio::test]
async fn an_owning_team_with_a_channel_is_sent_a_copy_directly_or_through_its_project() {
    let db = migrated("teams").await;
    let filed = repository(&db, "routed").await;
    let unfiled = repository(&db, "elsewhere").await;
    let image = fixtures::container(&db, "routed", "1.0")
        .await
        .expect("container");
    let image = ScanTarget::Container(ContainerId(image));
    let project = fixtures::project(&db, "payments", now())
        .await
        .expect("project");
    fixtures::file_in_project(&db, true, filed.id(), project)
        .await
        .unwrap();
    fixtures::file_in_project(&db, false, image.id(), project)
        .await
        .unwrap();

    let direct = fixtures::team(&db, "direct", now()).await.unwrap();
    let silent = fixtures::team(&db, "silent", now()).await.unwrap();
    let through_project = fixtures::team(&db, "through-project", now()).await.unwrap();
    let stranger = fixtures::team(&db, "stranger", now()).await.unwrap();
    for (team, kind, target) in [
        (direct, "repository", filed.id()),
        (silent, "repository", filed.id()),
        (through_project, "project", project),
    ] {
        fixtures::grant(&db, None, Some(team), kind, target)
            .await
            .unwrap();
    }
    for team in [direct, through_project, stranger] {
        fixtures::team_webhook(&db, team, &format!("https://hooks.example.invalid/{team}"))
            .await
            .unwrap();
    }

    // No global webhook: the teams' copies go out on their own, the team without a channel gets none.
    let (scan_id, fold) = folded(&db, filed, critical()).await;
    let mut expected = vec![
        ("scan_delta", Some(direct)),
        ("scan_delta", Some(through_project)),
    ];
    expected.sort_by_key(|(_, team)| *team);
    assert_eq!(routed(&db, scan_id, filed, &fold).await, expected);

    let (scan_id, fold) = folded(&db, unfiled, critical()).await;
    assert!(
        routed(&db, scan_id, unfiled, &fold).await.is_empty(),
        "nobody owns it"
    );

    let (scan_id, fold) = folded(&db, image, critical()).await;
    assert_eq!(
        routed(&db, scan_id, image, &fold).await,
        [("scan_delta", Some(through_project))]
    );

    // A team's own webhook is the webhook channel: switched off, it holds the teams' copies too.
    switch(&db, ChannelKind::Webhook, false).await;
    assert!(routed(&db, scan_id, image, &fold).await.is_empty());
}

#[tokio::test]
async fn the_queued_rows_carry_their_team_and_their_message_id_after_the_payload() {
    let db = migrated("rows").await;
    let target = repository(&db, "notified").await;
    let team = fixtures::team(&db, "owners", now()).await.unwrap();
    fixtures::grant(&db, None, Some(team), "repository", target.id())
        .await
        .unwrap();
    fixtures::team_webhook(&db, team, "https://hooks.example.invalid/team")
        .await
        .unwrap();
    set(
        &db,
        setting::WEBHOOK_URL.key,
        "https://hooks.example.com/global",
    )
    .await;
    let (scan_id, fold) = folded(&db, target, critical()).await;

    for addressed in notify::messages(&db, MailRelay::Absent, scan_id, target, &fold)
        .await
        .unwrap()
    {
        fixtures::enqueue(&db, &addressed.message, addressed.team_id, now())
            .await
            .unwrap();
    }
    let due = outbox::due(&db, HANDLED, now(), 10).await.unwrap();
    assert_eq!(due.len(), 2);
    let mut teams: Vec<Option<i64>> = due.iter().map(|m| m.team_id).collect();
    teams.sort_unstable();
    assert_eq!(teams, [None, Some(team)]);
    for message in &due {
        assert_eq!(message.message_type, "scan_delta");
        let payload: Payload = serde_json::from_str(&message.payload).unwrap();
        assert_eq!(payload.message_id.as_deref(), Some(message.id.as_str()));
        assert_eq!(payload.target, "notified");
        assert_eq!(payload.scan_id, scan_id);
        assert!(
            message
                .payload
                .starts_with(r#"{"text":"Vectispire — notified: 1 new issue(s)""#)
        );
        assert!(
            message
                .payload
                .ends_with(&format!(r#""truncated":0,"message_id":"{}"}}"#, message.id))
        );
    }
}

// ---- delivery ----

/// A webhook row queued for `team` (or the global destination) from a real fold; its payload as stored.
async fn queued(db: &Database, team: Option<i64>, kind: ChannelKind) -> String {
    let target = repository(db, &format!("queued-{}", kind.wire_name())).await;
    let (scan_id, fold) = folded(db, target, critical()).await;
    let listeners = vectispire_storage::notifications::listeners(db, target)
        .await
        .unwrap();
    // Routed whatever is configured: delivery reads its own destination, not the queue's.
    let mut everyone = listeners;
    everyone.settings.webhook_url = "https://x".into();
    everyone.switched_on = ChannelKind::ALL.iter().copied().collect();
    let delta = vectispire_storage::notifications::delta(scan_id, &fold);
    let message = everyone.route(&delta).unwrap().remove(0).message;
    let message = vectispire_domain::outbox::Outgoing::new(
        kind.outbox_type(),
        &serde_json::from_str::<serde_json::Value>(&message.stamped("ignored")).unwrap(),
    )
    .unwrap();
    fixtures::enqueue(db, &message, team, now()).await.unwrap();
    outbox::due(db, &[kind.outbox_type()], now(), 10)
        .await
        .unwrap()
        .into_iter()
        .find(|m| m.team_id == team)
        .map(|m| m.payload)
        .expect("queued")
}

fn channels<'a>(db: &'a Database, keys: &'a Kms, http: &'a Recorder) -> Channels<'a> {
    Channels {
        db,
        keys,
        http,
        public_url: Some("https://vectispire.example.com/"),
        mail: None,
    }
}

#[tokio::test]
async fn the_global_webhook_is_signed_with_the_stored_secret_over_the_bytes_it_sends() {
    let db = migrated("signed").await;
    let keys = Kms::from(vec![key(3)]);
    let http = Recorder::default();
    set(
        &db,
        setting::WEBHOOK_URL.key,
        " https://hooks.example.com/global ",
    )
    .await;
    let sealed =
        vectispire_crypto::Keyring::from(keys.local().current().expect("a current key").clone())
            .seal("a-shared-secret", &Context::notification_webhook_secret())
            .unwrap();
    set(&db, setting::WEBHOOK_SIGNING_SECRET.key, &sealed).await;
    let stored = queued(&db, None, ChannelKind::Webhook).await;

    notify::deliver(
        &channels(&db, &keys, &http),
        "scan_delta",
        &stored,
        None,
        now(),
    )
    .await
    .expect("delivered");

    let posted = http.last();
    assert_eq!(posted.url, "https://hooks.example.com/global");
    assert_eq!(posted.label, "webhook URL");
    assert_eq!(posted.policy, Policy::PublicOnly);
    // The record as queued, message id included, written as Jackson writes it — here the stored bytes.
    assert_eq!(posted.body, stored);
    let timestamp = signature::epoch_second(now()).to_string();
    assert_eq!(
        posted.headers,
        [
            (signature::TIMESTAMP_HEADER.to_owned(), timestamp.clone()),
            (
                signature::SIGNATURE_HEADER.to_owned(),
                format!(
                    "sha256={}",
                    signature::hex("a-shared-secret", &timestamp, &posted.body)
                )
            ),
        ]
    );
}

#[tokio::test]
async fn unsigned_is_a_valid_configuration_and_a_private_address_needs_the_operators_word() {
    let db = migrated("unsigned").await;
    let keys = Kms::from(vec![key(3)]);
    let http = Recorder::default();
    set(
        &db,
        setting::WEBHOOK_URL.key,
        "https://hooks.example.com/global",
    )
    .await;
    let stored = queued(&db, None, ChannelKind::Webhook).await;

    notify::deliver(
        &channels(&db, &keys, &http),
        "scan_delta",
        &stored,
        None,
        now(),
    )
    .await
    .unwrap();
    assert!(
        http.last().headers.is_empty(),
        "no secret, no header anybody could compute"
    );
    assert_eq!(http.last().policy, Policy::PublicOnly);

    set(&db, setting::ALLOW_PRIVATE_URL.key, "true").await;
    notify::deliver(
        &channels(&db, &keys, &http),
        "scan_delta",
        &stored,
        None,
        now(),
    )
    .await
    .unwrap();
    assert_eq!(http.last().policy, Policy::InternalAllowed);

    // Read at delivery: an operator fixing a typo flushes what is pending without a re-scan.
    set(
        &db,
        setting::WEBHOOK_URL.key,
        "https://corrected.example.com/z",
    )
    .await;
    notify::deliver(
        &channels(&db, &keys, &http),
        "scan_delta",
        &stored,
        None,
        now(),
    )
    .await
    .unwrap();
    assert_eq!(http.last().url, "https://corrected.example.com/z");
}

#[tokio::test]
async fn a_secret_no_key_opens_refuses_to_send_rather_than_sending_unsigned() {
    let db = migrated("downgrade").await;
    let http = Recorder::default();
    set(
        &db,
        setting::WEBHOOK_URL.key,
        "https://hooks.example.com/global",
    )
    .await;
    // Sealed under a key this installation no longer has: a rotation gone wrong.
    let sealed = vectispire_crypto::Keyring::from(key(9))
        .seal("a-shared-secret", &Context::notification_webhook_secret())
        .unwrap();
    set(&db, setting::WEBHOOK_SIGNING_SECRET.key, &sealed).await;
    let stored = queued(&db, None, ChannelKind::Webhook).await;

    let refused = notify::deliver(
        &channels(&db, &Kms::from(vec![key(3)]), &http),
        "scan_delta",
        &stored,
        None,
        now(),
    )
    .await
    .unwrap_err();
    let Undelivered::Failed { kind, message } = &refused else {
        panic!("a counted failure: {refused:?}");
    };
    assert_eq!(*kind, "IllegalStateException");
    assert!(message.contains("Refusing to send unsigned"));
    assert!(
        refused
            .recorded_error()
            .starts_with("IllegalStateException: A webhook signing secret")
    );
    assert!(http.posted().is_empty());
}

#[tokio::test]
async fn a_channel_switched_off_holds_its_message_and_sends_nothing() {
    let db = migrated("held").await;
    let keys = Kms::from(vec![key(3)]);
    let http = Recorder::default();
    set(
        &db,
        setting::WEBHOOK_URL.key,
        "https://hooks.example.com/global",
    )
    .await;
    set(
        &db,
        setting::SLACK_WEBHOOK_URL.key,
        "https://hooks.slack.example/T/B/x",
    )
    .await;
    let webhook = queued(&db, None, ChannelKind::Webhook).await;
    let slack = queued(&db, None, ChannelKind::Slack).await;
    switch(&db, ChannelKind::Webhook, false).await;
    switch(&db, ChannelKind::Slack, false).await;

    for (message_type, payload, team, kind) in [
        ("scan_delta", &webhook, None, ChannelKind::Webhook),
        // A team's copy too: a team's own webhook is the webhook channel — and the team need not even exist.
        ("scan_delta", &webhook, Some(404), ChannelKind::Webhook),
        ("scan_delta_slack", &slack, None, ChannelKind::Slack),
    ] {
        let held = notify::deliver(
            &channels(&db, &keys, &http),
            message_type,
            payload,
            team,
            now(),
        )
        .await
        .unwrap_err();
        assert_eq!(held, Undelivered::Held(kind.held_reason()));
        let recorded = held.recorded_error();
        assert!(
            recorded.contains(kind.integration_key())
                && recorded.contains("disabled")
                && recorded.contains("waits")
        );
    }
    assert!(
        http.posted().is_empty(),
        "nothing reached a disabled channel"
    );

    switch(&db, ChannelKind::Webhook, true).await;
    notify::deliver(
        &channels(&db, &keys, &http),
        "scan_delta",
        &webhook,
        None,
        now(),
    )
    .await
    .unwrap();
    assert_eq!(http.posted().len(), 1);
}

#[tokio::test]
async fn a_teams_copy_goes_to_its_channel_read_now_and_a_destination_gone_is_permanent() {
    let db = migrated("team_delivery").await;
    let keys = Kms::from(vec![key(3)]);
    let http = Recorder::default();
    set(
        &db,
        setting::WEBHOOK_URL.key,
        "https://hooks.example.com/global",
    )
    .await;
    let team = fixtures::team(&db, "backend", now()).await.unwrap();
    fixtures::team_webhook(&db, team, "https://typo.example.com/x")
        .await
        .unwrap();
    let stored = queued(&db, Some(team), ChannelKind::Webhook).await;
    let channels = channels(&db, &keys, &http);

    notify::deliver(&channels, "scan_delta", &stored, Some(team), now())
        .await
        .unwrap();
    assert_eq!(http.last().url, "https://typo.example.com/x");
    assert_eq!(http.last().label, "team webhook URL");

    fixtures::execute(&db, &format!("update t_team_webhook set url = 'https://hooks.example.com/backend' where team_id = {team}"))
        .await
        .unwrap();
    notify::deliver(&channels, "scan_delta", &stored, Some(team), now())
        .await
        .unwrap();
    assert_eq!(http.last().url, "https://hooks.example.com/backend");

    // Cleared: the same situation as deleted — nobody listens there any more.
    fixtures::execute(
        &db,
        &format!("update t_team_webhook set url = '   ' where team_id = {team}"),
    )
    .await
    .unwrap();
    let gone = format!("team {team} no longer has a webhook — deleted, or its channel was cleared");
    assert_eq!(
        notify::deliver(&channels, "scan_delta", &stored, Some(team), now()).await,
        Err(Undelivered::Gone(gone.clone()))
    );
    fixtures::execute(&db, &format!("delete from t_team where id = {team}"))
        .await
        .unwrap();
    let deleted = notify::deliver(&channels, "scan_delta", &stored, Some(team), now())
        .await
        .unwrap_err();
    assert_eq!(deleted, Undelivered::Gone(gone.clone()));
    assert_eq!(deleted.recorded_error(), gone);

    set(&db, setting::WEBHOOK_URL.key, "").await;
    assert_eq!(
        notify::deliver(&channels, "scan_delta", &stored, None, now()).await,
        Err(Undelivered::Gone(
            "the global webhook URL has been cleared".into()
        ))
    );
    assert_eq!(http.posted().len(), 2);
}

#[tokio::test]
async fn slack_teams_and_discord_are_sent_their_own_bodies_to_their_own_urls() {
    let db = migrated("chats").await;
    let keys = Kms::from(vec![key(3)]);
    let http = Recorder::default();
    set(
        &db,
        setting::TEAMS_WEBHOOK_URL.key,
        "https://teams.example.com/flow",
    )
    .await;
    set(
        &db,
        setting::SLACK_WEBHOOK_URL.key,
        "https://hooks.slack.example/T/B/x",
    )
    .await;
    set(
        &db,
        setting::DISCORD_WEBHOOK_URL.key,
        "https://discord.example/api/webhooks/1/x",
    )
    .await;
    // Signed only on the webhook: a chat accepts whatever arrives, and the secret is the webhook's.
    let sealed =
        vectispire_crypto::Keyring::from(keys.local().current().expect("a current key").clone())
            .seal("a-shared-secret", &Context::notification_webhook_secret())
            .unwrap();
    set(&db, setting::WEBHOOK_SIGNING_SECRET.key, &sealed).await;
    let channels = channels(&db, &keys, &http);

    for kind in [ChannelKind::Teams, ChannelKind::Slack, ChannelKind::Discord] {
        let stored = queued(&db, None, kind).await;
        notify::deliver(&channels, kind.outbox_type(), &stored, None, now())
            .await
            .unwrap();
        let payload: Payload = serde_json::from_str(&stored).unwrap();
        let public = Some("https://vectispire.example.com/");
        let (url, body) = match kind {
            ChannelKind::Teams => (
                "https://teams.example.com/flow",
                teams_card(&payload, public),
            ),
            ChannelKind::Slack => (
                "https://hooks.slack.example/T/B/x",
                slack_blocks(&payload, public),
            ),
            _ => (
                "https://discord.example/api/webhooks/1/x",
                discord_embed(&payload, public, now()),
            ),
        };
        let posted = http.last();
        assert_eq!(posted.url, url);
        assert_eq!(posted.label, kind.label(false));
        assert_eq!(posted.body, jackson_json(&body));
        assert!(posted.headers.is_empty());
        assert!(
            posted
                .body
                .contains("https://vectispire.example.com/issues")
        );
    }
    assert!(
        http.posted()[2]
            .body
            .contains(r#""timestamp":"2026-08-22T10:00:00Z""#)
    );
}

#[tokio::test]
async fn a_send_that_fails_is_a_counted_failure_named_as_java_names_it() {
    let db = migrated("failures").await;
    let keys = Kms::from(vec![key(3)]);
    let http = Recorder::default();
    set(
        &db,
        setting::SLACK_WEBHOOK_URL.key,
        "https://hooks.slack.example/T/B/x",
    )
    .await;
    let stored = queued(&db, None, ChannelKind::Slack).await;
    let channels = channels(&db, &keys, &http);

    for (answer, kind) in [
        (
            SendError::Refused("Slack webhook URL: private address.".into()),
            "UnsafeUrlException",
        ),
        (
            SendError::Status {
                label: "Slack webhook URL".into(),
                status: 500,
                rate_limited: false,
            },
            "OutboundStatusException",
        ),
        (
            SendError::Transport {
                label: "Slack webhook URL".into(),
                reason: "timed out".into(),
            },
            "OutboundFailureException",
        ),
    ] {
        *http.answer.lock().unwrap() = Some(answer.clone());
        let failed = notify::deliver(&channels, "scan_delta_slack", &stored, None, now())
            .await
            .unwrap_err();
        assert_eq!(
            failed,
            Undelivered::Failed {
                kind,
                message: answer.to_string()
            }
        );
        assert_eq!(failed.recorded_error(), format!("{kind}: {answer}"));
    }

    // Not checked here when cleared: the guard's refusal names the empty value, and the row is retried.
    *http.answer.lock().unwrap() = None;
    set(&db, setting::SLACK_WEBHOOK_URL.key, "").await;
    notify::deliver(&channels, "scan_delta_slack", &stored, None, now())
        .await
        .unwrap();
    assert_eq!(http.last().url, "");
}

#[tokio::test]
async fn an_unknown_type_or_an_unreadable_payload_fails_and_mail_without_a_relay_fails() {
    let db = migrated("unknown").await;
    let keys = Kms::from(vec![key(3)]);
    let http = Recorder::default();
    let channels = channels(&db, &keys, &http);

    for message_type in ["agent_result_audit", "scan_delta_sms"] {
        assert_eq!(
            notify::deliver(&channels, message_type, "{}", None, now()).await,
            Err(Undelivered::Failed {
                kind: "IllegalStateException",
                message: format!("No channel handles outbox type {message_type}"),
            })
        );
    }
    let unreadable = notify::deliver(&channels, "scan_delta", "not json", None, now())
        .await
        .unwrap_err();
    assert!(matches!(
        unreadable,
        Undelivered::Failed {
            kind: "JsonProcessingException",
            ..
        }
    ));
    assert!(http.posted().is_empty());

    // Every channel's type, mail included, and the token's alert: nothing is left for another relay.
    assert_eq!(
        HANDLED,
        [
            "scan_delta",
            "scan_delta_teams",
            "scan_delta_slack",
            "scan_delta_discord",
            "scan_delta_mail",
            "token_alert"
        ]
    );
    // A mail row on a deployment that has no relay — queued by one that had — fails with Java's sentence,
    // retried then abandoned: nothing about this process sends it.
    switch(&db, ChannelKind::Mail, true).await;
    let payload =
        serde_json::json!({"text": "t", "target": "api", "min_severity": "high"}).to_string();
    assert_eq!(
        notify::deliver(&channels, "scan_delta_mail", &payload, None, now()).await,
        Err(Undelivered::Failed {
            kind: "IllegalStateException",
            message: "No mail relay is configured on this deployment.".to_owned(),
        })
    );
}
