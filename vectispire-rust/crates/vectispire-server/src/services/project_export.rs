//! A project's export — Java's `ProjectExportService`: the `vectispire-project-export` document
//! (`vectispire_domain::project_export`) built for a caller who sees the whole project, images included.
//!
//! **Each part from its owner**, as the routes that serve it read it: the project and its targets, each
//! target's newest completed scan and last gate verdict, every open issue with its triage and its remediation
//! deadline, the counts, the consolidated inventory (`ConsolidatedInventory::of`), the compliance summary over
//! the project's targets, the checklists' statements ([`crate::checklist_document::statements_for_export`]).
//! **Bounded, never cut short**: the issues counted before one is read, the components once merged, the
//! JSON once written — over a bound, 409 `project-export-too-large` with the part, what it held and the
//! bound.
//!
//! **Not one snapshot.** Java builds it in one read-only transaction; here each part is its own statement,
//! as every other Rust read route is. A scan landing between two of them shows in one part and not yet in
//! the next — which the count asked again after the issues are read keeps from slipping a list past its
//! bound (ARCHITECTURE.md, "Differences with Java").

use crate::checklist_document::{self, PRODUCT_VERSION};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::http::StatusCode;
use std::collections::BTreeSet;
use vectispire_domain::compliance::summary::SummaryScope;
use vectispire_domain::exports::cyclonedx::{ConsolidatedInventory, VisibleScope};
use vectispire_domain::issue::{Severity, TriageStatus};
use vectispire_domain::problem::ProblemCode;
use vectispire_domain::project_export::{
    self as doc, About, Bounds, CARRIES_TITLE, Checklist, Compliance, Component, Container,
    Control, Exceeded, Framework, Installation, IssueCount, Person, ProjectExport, Remediation,
    Repository, Scan, Solution, Target, TargetScan, TargetVerdict, Triage, Verdict,
};
use vectispire_domain::scan_view::{PluginOutcome, examined_types};
use vectispire_domain::sla::RemediationSlaExt;
use vectispire_domain::solution_tree::Reader;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::instant::Instant;
use vectispire_storage::project_export as store;
use vectispire_storage::users::Account;

/// The name an export states for this installation — `vectispire.branding.name`'s default: the Rust
/// control plane has no branding setting yet.
const INSTALLATION_NAME: &str = "Vectispire";

impl From<Exceeded> for ApiError {
    fn from(exceeded: Exceeded) -> Self {
        let mut error = ApiError::new(
            StatusCode::CONFLICT,
            ProblemCode::Conflict,
            exceeded.sentence(),
        );
        error.code = "project-export-too-large".to_owned();
        error
            .members
            .insert("part".to_owned(), exceeded.part.into());
        error
            .members
            .insert("found".to_owned(), exceeded.found.into());
        error
            .members
            .insert("limit".to_owned(), exceeded.limit.into());
        error
    }
}

/// Who asks: the account, its allowance, and whether the credential narrows it.
#[derive(Debug, Clone, Copy)]
pub struct Requester<'a> {
    pub account: &'a Account,
    pub visibility: &'a Visibility,
    pub granted_projects: &'a BTreeSet<i64>,
    pub narrowed_by_credential: bool,
}

/// The export's bytes and what the audit entry says of them.
#[derive(Debug)]
pub struct Built {
    pub project_name: String,
    pub json: Vec<u8>,
    pub issue_count: usize,
    pub component_count: usize,
    pub about: About,
    /// Every target the export was built over, and every repository a signed statement carries.
    pub targets: Vec<ScanTarget>,
}

fn not_found() -> ApiError {
    ApiError::not_found("Project not found.")
}

/// Builds the export of `project_id` for `requester`. The project first, then the role: a governor asking
/// for a project that does not exist is told so in the words anybody else is.
pub async fn build(
    state: &AppState,
    project_id: i64,
    requester: Requester<'_>,
    locale: Option<String>,
    bounds: Bounds,
) -> ApiResult<Built> {
    let members = vectispire_storage::solutions::project(&state.db, project_id)
        .await?
        .ok_or_else(not_found)?;
    let filed: Vec<ScanTarget> = members.filed.iter().map(|t| t.target).collect();
    let repository_ids: Vec<i64> = filed
        .iter()
        .filter_map(|t| match t {
            ScanTarget::Repository(r) => Some(r.0),
            ScanTarget::Container(_) => None,
        })
        .collect();
    // The whole project, images included: an export is a statement about a project under the platform's key.
    let reader = Reader {
        visibility: requester.visibility,
        granted_projects: requester.granted_projects,
        narrowed_by_credential: requester.narrowed_by_credential,
    };
    if !reader.sees_whole_project(project_id, &repository_ids) {
        return Err(not_found());
    }
    let scope = VisibleScope::require(
        project_id,
        Some(members.row.name.clone()),
        &members.targets(),
        requester.visibility,
        requester.granted_projects.contains(&project_id),
    )
    .map_err(|_| not_found())?;
    if scope.partial {
        return Err(not_found());
    }
    if !doc::may_export(requester.account.role) {
        return Err(ApiError::forbidden(doc::GOVERNOR_REFUSED));
    }

    let open = store::open_count(&state.db, &filed).await?;
    bounds.issues(u64::try_from(open).unwrap_or(u64::MAX))?;
    let newest = vectispire_storage::exports::newest_completed(&state.db, &scope.targets).await?;
    let listed_scans: Vec<i64> = newest.values().map(|s| s.scan_id).collect();
    let listed = vectispire_storage::exports::components_of(&state.db, &listed_scans).await?;
    let merged = ConsolidatedInventory::of(&scope, &newest, &listed);
    bounds.components(merged.components.len() as u64)?;

    let unresolved = store::open_issues(&state.db, &filed).await?;
    // Counted again from what was read: a scan landing between the two statements must not slip a list
    // past the bound.
    bounds.issues(unresolved.len() as u64)?;
    let project = checklist_document::Project {
        id: project_id,
        name: &members.row.name,
        repositories: &repository_ids,
    };
    let exported = checklist_document::statements_for_export(
        state,
        project,
        requester.visibility,
        requester.narrowed_by_credential,
    )
    .await?;

    // Every name a part records, resolved once: display names, never the user names the rows keep.
    let mut recorded: Vec<String> = unresolved
        .iter()
        .filter_map(|i| i.triaged_by.clone())
        .collect();
    for statement in &exported {
        recorded.extend(statement.statement.recorded_names());
    }
    recorded.sort();
    recorded.dedup();
    let people = store::by_usernames(&state.db, &recorded).await?;
    let display = |stored: &str| {
        people
            .get(stored)
            .and_then(|n| doc::printable_name(n.display_name.as_deref(), n.email.as_deref()))
    };
    let person = |stored: &str| match people.get(stored) {
        None => Person {
            account_id: None,
            display_name: None,
        },
        Some(named) => Person {
            account_id: Some(named.id),
            display_name: doc::printable_name(
                named.display_name.as_deref(),
                named.email.as_deref(),
            ),
        },
    };

    let now = state.clock.now();
    let requester_person = match store::by_id(&state.db, requester.account.id).await? {
        Some(named) => Person {
            account_id: Some(named.id),
            display_name: doc::printable_name(
                named.display_name.as_deref(),
                named.email.as_deref(),
            ),
        },
        None => Person {
            account_id: Some(requester.account.id),
            display_name: None,
        },
    };
    // At the precision a run's columns keep: a report's provenance states this instant as the export's.
    let about = About {
        id: uuid::Uuid::new_v4().to_string(),
        generated_at: now.truncated_to_micros(),
        product_version: Some(PRODUCT_VERSION.to_owned()),
        requester: requester_person,
        locale,
        installation: Installation {
            name: INSTALLATION_NAME.to_owned(),
            public_url: state.work.scanning.public_url.clone(),
        },
    };

    let (repositories, containers) = store::targets(&state.db, &filed).await?;
    let project_part = doc::Project {
        id: project_id,
        name: members.row.name.clone(),
        description: members.row.description.clone(),
        created_at: members.row.created_at,
        solution: members.solution_name.clone().map(|name| Solution {
            id: members.row.solution_id,
            name,
        }),
        repositories: repositories
            .iter()
            .map(|r| Repository {
                id: r.id,
                name: r.name.clone(),
                // The URL as every screen shows it: a token it carries is masked, never exported.
                url: vectispire_domain::target::redact_url(&r.url).into_owned(),
                branch: r.branch.clone(),
                sub_path: r.sub_path.clone(),
            })
            .collect(),
        containers: containers
            .iter()
            .map(|c| Container {
                id: c.id,
                registry: c.registry.clone(),
                image: c.image_name.clone(),
                tag: c.tag.clone(),
            })
            .collect(),
    };

    let newest_filed =
        vectispire_storage::exports::newest_completed(&state.db, &filed.iter().copied().collect())
            .await?;
    let mut scans = Vec::with_capacity(filed.len());
    let mut gate = Vec::with_capacity(filed.len());
    for target in &filed {
        let outline = match newest_filed.get(target) {
            Some(newest) => {
                vectispire_storage::scans::find(
                    &state.db,
                    vectispire_kernel::ids::ScanId(newest.scan_id),
                )
                .await?
            }
            None => None,
        };
        scans.push(TargetScan {
            target: Target::from(*target),
            scan: outline.map(|s| Scan {
                id: s.id,
                queued_at: s.created_at,
                duration_ms: s.duration_ms,
                examined_types: examined_types(s.examined_types.as_deref()),
                failures: Scan::failures(s.error.as_deref()),
                plugins: PluginOutcome::read(s.plugin_steps.as_deref())
                    .iter()
                    .map(Into::into)
                    .collect(),
            }),
        });
        gate.push(TargetVerdict {
            target: Target::from(*target),
            verdict: store::last_verdict(&state.db, *target)
                .await?
                .map(|v| Verdict {
                    passed: v.passed != 0,
                    decided_at: v.decided_at,
                    fail_on_severity: v.fail_on_severity,
                    policy_source: v.policy_source,
                    policy_version: v.policy_version,
                    relaxations_ignored: v.relaxations_ignored != 0,
                    evaluated: v.evaluated,
                    violations: v.violations,
                    critical: v.critical_count,
                    high: v.high_count,
                    medium: v.medium_count,
                    low: v.low_count,
                }),
        });
    }

    let sla = vectispire_storage::issues::remediation_sla(&state.db).await?;
    let issues: Vec<doc::Issue> = unresolved
        .iter()
        .map(|issue| {
            let titled = CARRIES_TITLE.contains(&issue.kind.as_str());
            let component =
                (issue.package_name.is_some() || issue.purl.is_some()).then(|| Component {
                    name: issue.package_name.clone(),
                    version: issue.package_version.clone(),
                    purl: issue.purl.clone(),
                });
            let status = issue
                .triage_status
                .as_deref()
                .and_then(TriageStatus::from_wire);
            // A decision is one somebody recorded: a new issue starts under review with nobody named.
            let decided = issue.triaged_at.is_some() || issue.triaged_by.is_some();
            let triage = decided.then(|| Triage {
                status: issue.triage_status.clone(),
                justification: issue.triage_justification.clone(),
                comment: issue.triage_comment.clone(),
                decided_by: issue.triaged_by.as_deref().map(person),
                decided_at: issue.triaged_at.map(Instant::from),
                review_at: issue.triage_expires_at.map(Instant::from),
            });
            let deadline = Severity::from_wire(&issue.severity).and_then(|severity| {
                sla.assess(
                    severity,
                    issue.first_seen_at,
                    issue.is_open(),
                    status.is_some_and(TriageStatus::is_settled),
                    now,
                )
            });
            doc::Issue {
                id: issue.id,
                target: issue.repo_id.map_or(
                    Target {
                        kind: "container",
                        id: issue.container_id.unwrap_or_default(),
                    },
                    |id| Target {
                        kind: "repository",
                        id,
                    },
                ),
                kind: issue.kind.clone(),
                severity: issue.severity.clone(),
                identifier: issue.identifier.clone(),
                title: if titled {
                    issue.description.clone()
                } else {
                    None
                },
                tool: issue.tool.clone().or_else(|| issue.source.clone()),
                component,
                path: issue.file_path.clone(),
                line: issue.line,
                first_seen_at: issue.first_seen_at,
                last_seen_at: issue.last_seen_at,
                state: issue.state.clone(),
                kev: issue.kev(),
                epss: issue.epss_score,
                cvss: issue.cvss_score,
                fix_versions: issue.fix_versions.clone(),
                triage,
                remediation: deadline.map(|a| Remediation {
                    due_at: a.due_at,
                    state: a.state.wire_name(),
                }),
            }
        })
        .collect();

    let mut counts = store::counts(&state.db, &filed).await?;
    counts.sort_by(|a, b| {
        (&a.kind, &a.severity, &a.state, &a.triage_status).cmp(&(
            &b.kind,
            &b.severity,
            &b.state,
            &b.triage_status,
        ))
    });

    let summary = crate::compliance_service::estate(state, &scope.visibility())
        .await?
        .summary(SummaryScope::Estate);
    let compliance = Compliance {
        monitored_targets: summary.total_monitored_targets,
        observed_targets: summary.observed_targets,
        fresh_targets: summary.fresh_targets,
        frameworks: summary
            .evaluations
            .iter()
            .map(|e| Framework {
                id: e.framework.wire_name().to_owned(),
                title: e.framework.title().to_owned(),
                status: e.overall_status.wire_name().to_owned(),
                score: e.score_percentage,
                controls: e
                    .controls
                    .iter()
                    .map(|c| Control {
                        id: c.control.id.to_string(),
                        name: c.control.name.to_string(),
                        category: c.control.category.wire_name().to_owned(),
                        status: c.status.wire_name().to_owned(),
                        score: c.score_percentage,
                        details: c.details.clone(),
                    })
                    .collect(),
            })
            .collect(),
    };

    let checklists: Vec<Checklist> = exported
        .iter()
        .map(|e| Checklist {
            draft: e.draft,
            document_sha256: e.document_sha256.clone(),
            statement: e.statement.with_names(display),
        })
        .collect();

    let issue_count = issues.len();
    let component_count = merged.components.len();
    let document = ProjectExport {
        schema: doc::NAME,
        schema_version: doc::VERSION,
        export: about.clone(),
        project: project_part,
        scans,
        gate,
        issues,
        issue_counts: counts
            .into_iter()
            .map(|c| IssueCount {
                kind: c.kind,
                severity: c.severity,
                state: c.state,
                triage_status: c.triage_status,
                count: c.count,
            })
            .collect(),
        inventory: (&merged).into(),
        compliance,
        checklists,
    };
    let json = vectispire_kernel::jackson_json::to_jackson_pretty_vec(&document)
        .map_err(|e| ApiError::internal(&e))?;
    bounds.json(json.len() as u64)?;
    // The project's every target, and every repository a signed statement carries (decision 0042).
    let mut carried: Vec<ScanTarget> = filed.clone();
    for statement in &exported {
        for id in &statement.repository_ids {
            let target = ScanTarget::Repository(vectispire_kernel::ids::RepositoryId(*id));
            if !carried.contains(&target) {
                carried.push(target);
            }
        }
    }
    Ok(Built {
        project_name: members.row.name.clone(),
        json,
        issue_count,
        component_count,
        about,
        targets: carried,
    })
}
