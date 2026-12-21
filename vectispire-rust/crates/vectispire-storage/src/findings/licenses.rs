//! What the licence inventory is read from — each target's current inventory scan (its SBOM and
//! component rows) and any un-superseded licence findings (`LicenseGovernanceService.inventoryOf`) —
//! the targets' names, and the policy's row (`t_license_policy`).
//!
//! **Narrowed and bounded in the statement**: a reader's inventory is read from the scans attributed to
//! the targets they see — the repository when the scan names one, else the image — written as integer
//! literals (`narrowing::targets_in`), and only each target's newest inventory-bearing scan (plus any
//! newer licence-finding scan) has its SBOM, components and findings loaded. Superseded historical
//! scans keep their payloads on disk instead of coming into memory on every dashboard or inventory read.

use crate::SqlText;
use crate::narrowing::targets_in;
use crate::text;
use crate::{Database, Engine, Result, on};
use std::collections::{BTreeSet, HashMap};
use vectispire_domain::license_inventory::TargetNames;
use vectispire_domain::license_policy::{ComponentRow, LicenceFinding, ScanSbom};
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::instant::Instant;

/// Scans per `in (…)`: far under every engine's bind-parameter ceiling.
const SCAN_BATCH: usize = 1_000;

/// Which scans an inventory is read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scans {
    /// Every scan naming the repository.
    Repository(i64),
    /// Every scan naming the image — **its SBOM only when the scan names no repository**: such a scan is
    /// the repository's, though its components and findings stay in the image's read, as in Java.
    Container(i64),
    /// The scans attributed to the targets the reader sees; every scan, those of no target included, for
    /// a reader of the whole estate.
    Visible(Visibility),
}

/// What an inventory is read from: the scans with their SBOMs, their component rows in scan and row
/// order, and their licence findings.
#[derive(Debug, Default)]
pub struct LicenceRows {
    pub scans: Vec<ScanSbom>,
    pub components: Vec<ComponentRow>,
    pub findings: Vec<LicenceFinding>,
}

#[derive(sqlx::FromRow)]
struct ScanRow {
    id: i64,
    repo_id: Option<i64>,
    container_id: Option<i64>,
    sbom: Option<String>,
}

#[derive(sqlx::FromRow)]
struct ComponentNameRow {
    scan_id: Option<i64>,
    name: Option<String>,
    version: Option<String>,
    purl: Option<String>,
    origin: Option<String>,
    scanned_version: Option<String>,
    declared_license: Option<String>,
}

#[derive(sqlx::FromRow)]
struct FindingRow {
    id: i64,
    scan_id: Option<i64>,
    identifier: Option<String>,
    package_name: Option<String>,
    package_version: Option<String>,
    purl: Option<String>,
}

/// The scans' predicate: a bound id, or the reader's targets as literals.
fn condition(scans: &Scans) -> (SqlText, Option<i64>) {
    match scans {
        Scans::Repository(id) => (SqlText::from("repo_id = ?"), Some(*id)),
        Scans::Container(id) => (SqlText::from("container_id = ?"), Some(*id)),
        Scans::Visible(Visibility::Everything) => (SqlText::from("1 = 1"), None),
        Scans::Visible(Visibility::Only(targets)) => {
            (targets_in("repo_id", "container_id", targets), None)
        }
    }
}

#[derive(sqlx::FromRow)]
struct OwnerHead {
    repo_id: Option<i64>,
    owner_container_id: Option<i64>,
    max_id: i64,
}

/// The rows of the active (non-superseded) scans `scans` names.
///
/// Each target's component inventory is a full snapshot replaced whenever the cataloguer runs
/// ([`crate::inventory::components_in`]), while an in-flight or failed scan that produced neither an
/// SBOM, component rows nor licence findings observed nothing and leaves the previous observation
/// standing (decision 0007). We therefore resolve the newest inventory-bearing scan id per owner first —
/// reading the inline `has_sbom` flag rather than `sbom` (`LONGTEXT`) — plus any newer scan carrying
/// licence findings, and load payloads, components and findings for those scan ids alone.
pub async fn rows(db: &Database, scans: Scans) -> Result<LicenceRows> {
    if matches!(&scans, Scans::Visible(visible) if visible.is_empty()) {
        return Ok(LicenceRows::default());
    }
    let (predicate, bound) = condition(&scans);
    let (inventory_heads, finding_heads): (Vec<OwnerHead>, Vec<OwnerHead>) = on!(
        db,
        |pool, engine| {
            let max_id = engine.as_bigint("max(o.id)");
            let has_sbom = engine.flag("s.has_sbom");
            let inventory_text = text!(
                "select o.repo_id, o.owner_container_id, {max_id} as max_id
                   from (
                       select s.id,
                              s.repo_id,
                              case when s.repo_id is null then s.container_id end as owner_container_id
                         from t_scan s
                        where ({predicate})
                          and ({has_sbom} = 1 or exists (select 1 from t_component c where c.scan_id = s.id))
                   ) o
                  group by o.repo_id, o.owner_container_id"
            , max_id, predicate, has_sbom);
            let inventory_sql = engine.sql(&inventory_text);
            let mut inventory_query = sqlx::query_as::<_, OwnerHead>(&inventory_sql);
            if let Some(id) = bound {
                inventory_query = inventory_query.bind(id);
            }
            let inventory_heads = inventory_query.fetch_all(pool).await?;

            let finding_text = text!(
                "select o.repo_id, o.owner_container_id, {max_id} as max_id
                   from (
                       select s.id,
                              s.repo_id,
                              case when s.repo_id is null then s.container_id end as owner_container_id
                         from t_scan s
                        where ({predicate})
                          and exists (
                              select 1 from t_finding f
                               where f.scan_id = s.id
                                 and (lower(f.type) = 'license' or lower(f.source) like '%license%')
                          )
                   ) o
                  group by o.repo_id, o.owner_container_id"
            , max_id, predicate);
            let finding_sql = engine.sql(&finding_text);
            let mut finding_query = sqlx::query_as::<_, OwnerHead>(&finding_sql);
            if let Some(id) = bound {
                finding_query = finding_query.bind(id);
            }
            let finding_heads = finding_query.fetch_all(pool).await?;
            (inventory_heads, finding_heads)
        }
    );

    let mut inventory_by_owner: HashMap<(Option<i64>, Option<i64>), i64> =
        HashMap::with_capacity(inventory_heads.len());
    let mut selected = BTreeSet::new();
    for head in inventory_heads {
        inventory_by_owner.insert((head.repo_id, head.owner_container_id), head.max_id);
        selected.insert(head.max_id);
    }
    for head in finding_heads {
        let superseded = inventory_by_owner
            .get(&(head.repo_id, head.owner_container_id))
            .is_some_and(|&inv_id| head.max_id < inv_id);
        if !superseded {
            selected.insert(head.max_id);
        }
    }
    if selected.is_empty() {
        return Ok(LicenceRows::default());
    }

    let reads_repository_sboms = !matches!(scans, Scans::Container(_));
    // An image's read never uses the SBOM of a scan that also names a repository: projecting `null` in
    // SQL avoids transferring a multi-megabyte repository SBOM over the wire only to drop it here.
    let sbom_column = if reads_repository_sboms {
        "sbom"
    } else {
        "case when repo_id is null then sbom end as sbom"
    };
    let ids: Vec<i64> = selected.into_iter().collect();
    let mut rows = LicenceRows::default();
    // `selected` is a `BTreeSet`, so batches go in id order and rows come back in scan and row order.
    for batch in ids.chunks(SCAN_BATCH) {
        // `chunks` yields no empty batch: no `in ()` reaches an engine.
        let marks = crate::marks(batch.len());
        let read: Vec<ScanRow> = on!(db, |pool, engine| {
            let text = text!(
                "select id, repo_id, container_id, {sbom_column} from t_scan
                  where id in ({marks}) order by id",
                sbom_column,
                marks
            );
            let sql = engine.sql(&text);
            let mut query = sqlx::query_as::<_, ScanRow>(&sql);
            for id in batch {
                query = query.bind(*id);
            }
            query.fetch_all(pool).await?
        });
        rows.scans.extend(read.into_iter().map(|scan| ScanSbom {
            id: scan.id,
            sbom: scan.sbom,
            repo_id: scan.repo_id,
            container_id: scan.container_id,
        }));
        let components: Vec<ComponentNameRow> = on!(db, |pool, engine| {
            let text = text!(
                "select scan_id, name, version, purl, origin, scanned_version, declared_license from t_component
                  where scan_id in ({marks}) order by scan_id, id"
            , marks);
            let sql = engine.sql(&text);
            let mut query = sqlx::query_as::<_, ComponentNameRow>(&sql);
            for id in batch {
                query = query.bind(*id);
            }
            query.fetch_all(pool).await?
        });
        rows.components
            .extend(components.into_iter().map(|c| ComponentRow {
                scan_id: c.scan_id,
                name: c.name,
                version: c.version,
                purl: c.purl,
                origin: c.origin,
                scanned_version: c.scanned_version,
                declared_license: c.declared_license,
            }));
        let findings: Vec<FindingRow> = on!(db, |pool, engine| {
            let text = text!(
                "select id, scan_id, identifier, package_name, package_version, purl from t_finding
                  where scan_id in ({marks}) and (lower(type) = 'license' or lower(source) like '%license%')
                  order by scan_id, id"
            , marks);
            let sql = engine.sql(&text);
            let mut query = sqlx::query_as::<_, FindingRow>(&sql);
            for id in batch {
                query = query.bind(*id);
            }
            query.fetch_all(pool).await?
        });
        rows.findings
            .extend(findings.into_iter().map(|f| LicenceFinding {
                id: f.id,
                scan_id: f.scan_id,
                identifier: f.identifier,
                package_name: f.package_name,
                package_version: f.package_version,
                purl: f.purl,
            }));
    }
    Ok(rows)
}

/// Every target's name of the moment: a repository's, an image's `name:tag`.
pub async fn target_names(db: &Database) -> Result<TargetNames> {
    let repositories: Vec<(i64, String)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql("select id, name from t_repository"))
            .fetch_all(pool)
            .await?
    });
    let containers: Vec<(i64, String, String)> = on!(db, |pool, engine| {
        sqlx::query_as(&engine.sql("select id, image_name, tag from t_container"))
            .fetch_all(pool)
            .await?
    });
    Ok(TargetNames {
        repositories: repositories.into_iter().collect(),
        containers: containers
            .into_iter()
            .map(|(id, image, tag)| (id, format!("{image}:{tag}")))
            .collect(),
    })
}

/// Stores the policy's row (the one row, id 1): its three columns as written.
pub async fn save_policy(
    db: &Database,
    categories: &str,
    allowed: &str,
    disallowed: &str,
    now: Instant,
) -> Result<()> {
    on!(db, |pool, engine| {
        let upsert = match engine {
            Engine::MySql => {
                "insert into t_license_policy (id, disallowed_categories, allowed_licenses, disallowed_licenses, updated_at)
                 values (1, ?, ?, ?, ?)
                 on duplicate key update disallowed_categories = values(disallowed_categories),
                    allowed_licenses = values(allowed_licenses), disallowed_licenses = values(disallowed_licenses),
                    updated_at = values(updated_at)"
            }
            Engine::Postgres => {
                "insert into t_license_policy (id, disallowed_categories, allowed_licenses, disallowed_licenses, updated_at)
                 values (1, $1, $2, $3, $4)
                 on conflict (id) do update set disallowed_categories = excluded.disallowed_categories,
                    allowed_licenses = excluded.allowed_licenses, disallowed_licenses = excluded.disallowed_licenses,
                    updated_at = excluded.updated_at"
            }
        };
        sqlx::query(upsert)
            .bind(categories)
            .bind(allowed)
            .bind(disallowed)
            .bind(now.offset_date_time())
            .execute(pool)
            .await?;
        Ok(())
    })
}
