//! What the audit dossier of a period reads (`vectispire_domain::audit_dossier`): the triage history of the
//! period, the scanners its scans ran, and each target's last scans. The whole estate, as the audit trail is
//! read — the dossier's readers are the trail's.

use crate::{Database, Result, on};
use vectispire_domain::audit_dossier::{
    Decision, FindingTool, Period, ScanMark, ScannerRuns, ScannerVersions, TargetCoverage,
};
use vectispire_domain::scan::ScanStatus;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::target_names::TargetNames;
use vectispire_kernel::instant::Instant;

type DecisionRow = (
    i64,
    Option<String>,
    Option<String>,
    Option<i64>,
    Option<i64>,
    Option<String>,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<time::OffsetDateTime>,
    time::OffsetDateTime,
    Option<i64>,
);

/// Every entry of every issue's triage history written in the period, oldest first.
pub async fn decisions(
    db: &Database,
    period: &Period,
    names: &TargetNames,
) -> Result<Vec<Decision>> {
    let rows: Vec<DecisionRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select e.issue_id, i.identifier, i.severity, i.repo_id, i.container_id, e.from_status, e.to_status,
                    e.origin, e.actor, e.justification, e.comment, e.requested_status, e.expires_at, e.occurred_at,
                    e.rule_id
               from t_issue_triage_event e join t_issue i on i.id = e.issue_id
              where e.occurred_at >= ? and e.occurred_at < ?
              order by e.occurred_at asc, e.id asc",
        ))
        .bind(period.start().offset_date_time())
        .bind(period.until().offset_date_time())
        .fetch_all(pool)
        .await?
    });
    Ok(rows
        .into_iter()
        .map(
            |(
                issue_id,
                identifier,
                severity,
                repo_id,
                container_id,
                from_status,
                to_status,
                origin,
                actor,
                justification,
                comment,
                requested_status,
                expires_at,
                occurred_at,
                rule_id,
            )| {
                let target = ScanTarget::of_columns(repo_id, container_id);
                Decision {
                    issue_id,
                    identifier,
                    severity,
                    target_kind: target.map(|t| t.kind().wire_name().to_owned()),
                    target_id: repo_id.or(container_id),
                    target_name: target.map(|_| names.of(repo_id, container_id)),
                    from_status,
                    to_status,
                    origin,
                    actor,
                    justification,
                    comment,
                    requested_status,
                    expires_at: expires_at.map(Instant::from),
                    occurred_at: Instant::from(occurred_at),
                    rule_id,
                }
            },
        )
        .collect())
}

/// The scanners the period's scans ran, as their evidence records say, and the tools the findings seen in the
/// period name.
pub async fn scanner_versions(db: &Database, period: &Period) -> Result<ScannerVersions> {
    let (start, until) = (
        period.start().offset_date_time(),
        period.until().offset_date_time(),
    );
    type RunRow = (
        String,
        Option<String>,
        Option<String>,
        i64,
        time::OffsetDateTime,
        time::OffsetDateTime,
    );
    let runs: Vec<RunRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "select e.tool, e.tool_version, e.image_digest, {}, min(e.started_at), max(e.started_at)
               from t_scan_evidence e
              where e.started_at >= ? and e.started_at < ?
              group by e.tool, e.tool_version, e.image_digest
              order by e.tool, e.tool_version, e.image_digest",
            engine.as_bigint("count(*)")
        )))
        .bind(start)
        .bind(until)
        .fetch_all(pool)
        .await?
    });
    let tools: Vec<(Option<String>, Option<String>, i64)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "select t.tool, t.tool_version, {}
               from (select coalesce(nullif(trim(i.tool_name), ''), nullif(trim(i.tool), ''), nullif(trim(i.source), ''))
                            as tool, i.tool_version
                       from t_issue i
                      where i.last_seen_at >= ? and i.first_seen_at < ?) t
              group by t.tool, t.tool_version
              order by t.tool, t.tool_version",
            engine.as_bigint("count(*)")
        )))
        .bind(start)
        .bind(until)
        .fetch_all(pool)
        .await?
    });
    let without: i64 = on!(db, |pool, engine| {
        sqlx::query_scalar(&engine.sql(&format!(
            "select {} from t_scan s
              where s.created_at >= ? and s.created_at < ? and s.status = ?
                and not exists (select 1 from t_scan_evidence e where e.scan_id = s.id)",
            engine.as_bigint("count(*)")
        )))
        .bind(start)
        .bind(until)
        .bind(ScanStatus::Completed.wire_name())
        .fetch_one(pool)
        .await?
    });
    Ok(ScannerVersions {
        scanners: runs
            .into_iter()
            .map(
                |(tool, tool_version, image_digest, runs, first, last)| ScannerRuns {
                    tool,
                    tool_version,
                    image_digest,
                    runs,
                    first_run_at: first.into(),
                    last_run_at: last.into(),
                },
            )
            .collect(),
        finding_tools: tools
            .into_iter()
            .map(|(tool, tool_version, issues)| FindingTool {
                tool,
                tool_version,
                issues,
            })
            .collect(),
        scans_without_evidence: without,
    })
}

type MarkRow = (i64, Option<i64>, Option<i64>, String, time::OffsetDateTime);

/// Every target of the estate with its last scan, its last completed scan and its scans of the period —
/// repositories first, then images, each by id.
pub async fn coverage(
    db: &Database,
    period: &Period,
    names: &TargetNames,
) -> Result<Vec<TargetCoverage>> {
    let completed = ScanStatus::Completed.wire_name();
    let last: Vec<MarkRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select s.id, s.repo_id, s.container_id, s.status, s.created_at from t_scan s
              where s.id in (select max(x.id) from t_scan x group by x.repo_id, x.container_id)",
        ))
        .fetch_all(pool)
        .await?
    });
    let last_completed: Vec<MarkRow> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(
            "select s.id, s.repo_id, s.container_id, s.status, s.created_at from t_scan s
              where s.id in (select max(x.id) from t_scan x where x.status = ? group by x.repo_id, x.container_id)",
        ))
        .bind(completed)
        .fetch_all(pool)
        .await?
    });
    let counts: Vec<(Option<i64>, Option<i64>, i64, i64)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql(&format!(
            "select s.repo_id, s.container_id, {}, {} from t_scan s
              where s.created_at >= ? and s.created_at < ?
              group by s.repo_id, s.container_id",
            engine.as_bigint("count(*)"),
            engine.as_bigint("coalesce(sum(case when s.status = ? then 1 else 0 end), 0)")
        )))
        .bind(completed)
        .bind(period.start().offset_date_time())
        .bind(period.until().offset_date_time())
        .fetch_all(pool)
        .await?
    });
    let target_of =
        |repo: Option<i64>, container: Option<i64>| ScanTarget::of_columns(repo, container);
    let marks = |rows: Vec<MarkRow>| -> std::collections::HashMap<ScanTarget, ScanMark> {
        rows.into_iter()
            .filter_map(|(id, repo, container, status, at)| {
                target_of(repo, container).map(|t| {
                    (
                        t,
                        ScanMark {
                            id,
                            status,
                            created_at: at.into(),
                        },
                    )
                })
            })
            .collect()
    };
    let (mut last, mut last_completed) = (marks(last), marks(last_completed));
    let mut counted: std::collections::HashMap<ScanTarget, (i64, i64)> = counts
        .into_iter()
        .filter_map(|(repo, container, all, done)| {
            target_of(repo, container).map(|t| (t, (all, done)))
        })
        .collect();
    let mut repositories: Vec<i64> = names.repositories.keys().copied().collect();
    let mut containers: Vec<i64> = names.containers.keys().copied().collect();
    repositories.sort_unstable();
    containers.sort_unstable();
    let targets = repositories
        .into_iter()
        .map(|id| (ScanTarget::of_columns(Some(id), None), Some(id), None))
        .chain(
            containers
                .into_iter()
                .map(|id| (ScanTarget::of_columns(None, Some(id)), None, Some(id))),
        );
    let mut out = Vec::new();
    for (target, repo, container) in targets {
        let Some(target) = target else { continue };
        let (scans_in_period, completed_in_period) = counted.remove(&target).unwrap_or((0, 0));
        out.push(TargetCoverage {
            target_kind: target.kind().wire_name().to_owned(),
            target_id: repo.or(container).unwrap_or_default(),
            target_name: names.of(repo, container),
            last_scan: last.remove(&target),
            last_completed_scan: last_completed.remove(&target),
            scans_in_period,
            completed_in_period,
        });
    }
    Ok(out)
}
