//! What a scan's result writes to the inventory — `t_component`, `t_api_endpoint`, `t_api_contract` —
//! **in the result's own transaction**, as Java's `ScanIngestor.ingest` calls `ScanInventory` inside
//! the scan's: the scan and its inventory commit together, and nothing reads one without the other.
//!
//! The rules are `vectispire_domain::inventory`'s; this writes their rows, on both engines, from one
//! source. Large lists are written a batch of rows per statement — what Java's `saveAll` writes one row
//! at a time (an identity key defeats Hibernate's batching), with the same rows in the same order.

use crate::SqlText;
use crate::text;
use crate::{InTransaction, Result, StorageError, within};
use vectispire_domain::dependency_graph::DependencyGraph;
use vectispire_domain::inventory::apis::{ApiSurface, ContractRow, EndpointRow, Half, Kept};
use vectispire_domain::inventory::completion::{
    self, Build, BuildSbomId, Origin, Row, Stated, Stored,
};
use vectispire_domain::inventory::components;
use vectispire_domain::scan_artifacts::{ApiContract, ApiEndpoint, Sbom};
use vectispire_kernel::ids::RepositoryId;
use vectispire_kernel::instant::Instant;

/// Rows per insert: 14 columns each stays far below PostgreSQL's 65,535 bind parameters, and a batch
/// of the widest rows well within MySQL's default packet.
const ROWS_PER_INSERT: usize = 500;

/// Identifiers per `in (…)`.
const IDS_PER_STATEMENT: usize = 1_000;

/// Writes the scan's components from its SBOM — `ComponentInventory.record`, then
/// `BuildSbomInventory.complete` — in the caller's transaction, which it neither commits nor rolls
/// back. **`None` writes nothing and reads nothing**: the cataloguer did not run, and the previous
/// inventory is left alone rather than replaced by nothing, exactly as an absent finding list leaves the
/// backlog alone (decision 0007). Hand it `artifacts.sbom.as_ref()` as it is.
///
/// `graph` is the one built from the same document (`DependencyGraph::of_sbom`), which the findings'
/// directness was asked of too.
///
/// - **A catalogue** (an `artifacts` array, empty included): the scan's rows are **replaced, never
///   merged** — what this scan saw, completed by the newest build SBOM of its repository that states
///   the scan's branch or none. Older scans keep their rows: a scan's inventory is history, and every
///   reader takes the newest scan of a target.
/// - **Anything else**: nothing of the scanner's is written and nothing is deleted; the rows the scan
///   already holds — none, for a scan being completed — are completed again, as Java does.
///
/// Answers how many rows the scanner listed: `None` when no SBOM came, 0 for a document that is no
/// catalogue.
pub async fn components_in<'t, 'c: 't>(
    transaction: impl Into<InTransaction<'t, 'c>>,
    scan_id: i64,
    sbom: Option<&Sbom>,
    graph: &DependencyGraph,
) -> Result<Option<usize>> {
    let Some(sbom) = sbom else {
        return Ok(None);
    };
    let mut tx = transaction.into();
    let scan = scan_facts(&mut tx, scan_id).await?;
    let build = match scan.repo_id {
        Some(repository) => newest_build(&mut tx, repository, &scan.branch).await?,
        None => None,
    };
    match components::listed(sbom, graph) {
        Some(listed) => {
            let count = listed.len();
            within!(&mut tx, |conn, engine| {
                sqlx::query(&engine.sql("delete from t_component where scan_id = ?"))
                    .bind(scan_id)
                    .execute(&mut *conn)
                    .await?;
            });
            insert_components(&mut tx, &scan, &completion::fresh(listed, build.as_ref())).await?;
            Ok(Some(count))
        }
        None => {
            // `complete` returns at once for a scan of no repository: no build speaks for an image.
            if scan.repo_id.is_some() {
                let stored = lock_rows(&mut tx, scan_id).await?;
                if let Some(rewrite) = completion::recomplete(stored, build.as_ref()) {
                    remove_rows(&mut tx, &rewrite.remove).await?;
                    for (id, row) in &rewrite.update {
                        update_row(&mut tx, *id, row).await?;
                    }
                    insert_components(&mut tx, &scan, &rewrite.add).await?;
                }
            }
            Ok(Some(0))
        }
    }
}

/// Completes the repository's newest completed scan with the newest build SBOM that may speak for it
/// — `BuildSbomInventory.completeNewest` — in the caller's transaction, and answers that scan; `None`
/// when the repository has no completed scan, or when that scan kept no inventory (neither its SBOM
/// nor a component row): **the build's word completes a scanner's inventory, it does not stand in for
/// a scan that did not look** (decision 0007). Newest is the highest id. Asked when nothing moved, it
/// writes nothing — the rewrite is [`completion::recomplete`]'s, the same a scan's result applies.
pub async fn complete_newest_in<'t, 'c: 't>(
    transaction: impl Into<InTransaction<'t, 'c>>,
    repository: RepositoryId,
) -> Result<Option<i64>> {
    #[derive(sqlx::FromRow)]
    struct Newest {
        id: i64,
        sbom_stored: i64,
        components: i64,
    }
    let mut tx = transaction.into();
    let newest: Option<Newest> = within!(&mut tx, |conn, engine| {
        let text = text!(
            "select s.id, {} as sbom_stored,
                    (select {} from t_component c where c.scan_id = s.id) as components
               from t_scan s where s.repo_id = ? and s.status = 'completed'
              order by s.id desc limit 1",
            engine.as_bigint("case when s.sbom is null then 0 else 1 end"),
            engine.as_bigint("count(*)")
        );
        sqlx::query_as::<_, Newest>(&engine.sql(&text))
            .bind(repository.0)
            .fetch_optional(&mut *conn)
            .await?
    });
    // The SBOM stored, or the rows it left: the retention purges the payload and keeps the inventory,
    // which the component rules go on reading — a scan purged after indexing is completed as well.
    let Some(newest) = newest.filter(|n| n.sbom_stored != 0 || n.components != 0) else {
        return Ok(None);
    };
    let scan = scan_facts(&mut tx, newest.id).await?;
    let build = newest_build(&mut tx, repository.0, &scan.branch).await?;
    let stored = lock_rows(&mut tx, newest.id).await?;
    if let Some(rewrite) = completion::recomplete(stored, build.as_ref()) {
        remove_rows(&mut tx, &rewrite.remove).await?;
        for (id, row) in &rewrite.update {
            update_row(&mut tx, *id, row).await?;
        }
        insert_components(&mut tx, &scan, &rewrite.add).await?;
    }
    Ok(Some(newest.id))
}

/// Records what the scan discovered of its repository's API surface — `ApiInventoryService.record` —
/// in the caller's transaction. **Each half is replaced only when its analyzer ran**: `None` leaves
/// that half's rows alone, `Some(&[])` clears them. The two arrive as the result carried them, never
/// flattened: `orElse(List.of())` here once erased every contract a repository had when the
/// cataloguer fell over.
///
/// A half replaced deletes the repository's rows and the scan's own — by scan only for a scan of no
/// repository — and writes the new ones. A half that cannot be believed ([`Kept`]) is left as it was
/// and logged; the rest of the result is recorded.
pub async fn apis_in<'t, 'c: 't>(
    transaction: impl Into<InTransaction<'t, 'c>>,
    scan_id: i64,
    repository: Option<RepositoryId>,
    endpoints: Option<&[ApiEndpoint]>,
    contracts: Option<&[ApiContract]>,
    now: Instant,
) -> Result<()> {
    let mut tx = transaction.into();
    let surface = ApiSurface::of(repository, endpoints, contracts);
    for (half, kept) in [
        ("endpoints", kept(&surface.endpoints)),
        ("contracts", kept(&surface.contracts)),
    ] {
        if let Some(reason) = kept.filter(|k| *k != Kept::NotReported) {
            tracing::warn!(
                scan_id,
                repository = repository.map(|r| r.0),
                half,
                %reason,
                "the API inventory's half is not believed; the previous one is kept"
            );
        }
    }
    let repository = repository.map(|r| r.0);
    if let Some(rows) = surface.endpoints.replaced() {
        clear(&mut tx, "t_api_endpoint", repository, scan_id).await?;
        insert_endpoints(&mut tx, scan_id, repository, rows, now).await?;
    }
    if let Some(rows) = surface.contracts.replaced() {
        clear(&mut tx, "t_api_contract", repository, scan_id).await?;
        // `ApiSurface` keeps contracts only for a scan of a repository: the column is a key to one.
        if let Some(repository) = repository {
            insert_contracts(&mut tx, scan_id, repository, rows, now).await?;
        }
    }
    Ok(())
}

const fn kept<T>(half: &Half<T>) -> Option<Kept> {
    match half {
        Half::Kept(kept) => Some(*kept),
        Half::Replaced(_) => None,
    }
}

// ------------------------------------------------------------------------------------- components

/// The scan's facts every component row carries (V61) — its target and creation instant, which never
/// move — and the branch that picks the build SBOM.
struct ScanFacts {
    id: i64,
    repo_id: Option<i64>,
    container_id: Option<i64>,
    created_at: time::OffsetDateTime,
    branch: String,
}

async fn scan_facts(tx: &mut InTransaction<'_, '_>, scan_id: i64) -> Result<ScanFacts> {
    #[derive(sqlx::FromRow)]
    struct Facts {
        repo_id: Option<i64>,
        container_id: Option<i64>,
        created_at: time::OffsetDateTime,
        branch: String,
    }
    let facts: Option<Facts> = within!(tx, |conn, engine| {
        sqlx::query_as::<_, Facts>(
            &engine
                .sql("select repo_id, container_id, created_at, branch from t_scan where id = ?"),
        )
        .bind(scan_id)
        .fetch_optional(&mut *conn)
        .await?
    });
    let facts =
        facts.ok_or_else(|| StorageError::Corrupt(format!("no scan {scan_id} to inventory")))?;
    Ok(ScanFacts {
        id: scan_id,
        repo_id: facts.repo_id,
        container_id: facts.container_id,
        created_at: facts.created_at,
        branch: facts.branch,
    })
}

/// The newest import of the repository stating `branch` or no branch, with its components in their
/// stored order — `BuildSbomRepository.newestFor` and `findByImportIdOrderByIdAsc`.
async fn newest_build(
    tx: &mut InTransaction<'_, '_>,
    repository: i64,
    branch: &str,
) -> Result<Option<Build>> {
    #[derive(sqlx::FromRow)]
    struct Component {
        name: String,
        version: Option<String>,
        purl: Option<String>,
        kind: Option<String>,
        license: Option<String>,
    }
    let id: Option<i64> = within!(tx, |conn, engine| {
        sqlx::query_scalar(&engine.sql(
            "select id from t_build_sbom where repo_id = ? and (branch_name is null or branch_name = ?)
              order by id desc limit 1",
        ))
        .bind(repository)
        .bind(branch)
        .fetch_optional(&mut *conn)
        .await?
    });
    let Some(id) = id else {
        return Ok(None);
    };
    let components: Vec<Component> = within!(tx, |conn, engine| {
        sqlx::query_as::<_, Component>(&engine.sql(
            "select name, version, purl, type as kind, license from t_build_sbom_component
              where import_id = ? order by id asc",
        ))
        .bind(id)
        .fetch_all(&mut *conn)
        .await?
    });
    Ok(Some(Build {
        id: BuildSbomId(id),
        components: components
            .into_iter()
            .map(|c| Stated {
                name: c.name,
                version: c.version,
                purl: c.purl,
                kind: c.kind,
                license: c.license,
            })
            .collect(),
    }))
}

const COMPONENT_COLUMNS: &str = "scan_id, repo_id, container_id, scan_created_at, name, version, purl, type, is_direct, \
     origin, build_sbom_id, scanned_version, scanned_purl, declared_license";
const COMPONENT_WIDTH: usize = 14;

async fn insert_components(
    tx: &mut InTransaction<'_, '_>,
    scan: &ScanFacts,
    rows: &[Row],
) -> Result<()> {
    for batch in rows.chunks(ROWS_PER_INSERT) {
        let text = text!(
            "insert into t_component ({COMPONENT_COLUMNS}) values {}",
            tuples(COMPONENT_WIDTH, batch.len()),
            COMPONENT_COLUMNS
        );
        within!(&mut *tx, |conn, engine| {
            let sql = engine.sql(&text);
            let mut query = sqlx::query(&sql);
            for row in batch {
                query = query
                    .bind(scan.id)
                    .bind(scan.repo_id)
                    .bind(scan.container_id)
                    .bind(scan.created_at)
                    .bind(&row.name)
                    .bind(&row.version)
                    .bind(&row.purl)
                    .bind(&row.kind)
                    .bind(row.is_direct)
                    .bind(row.origin.stored())
                    .bind(row.build_sbom_id.map(|id| id.0))
                    .bind(&row.scanned_version)
                    .bind(&row.scanned_purl)
                    .bind(&row.declared_license);
            }
            query.execute(&mut *conn).await?;
        });
    }
    Ok(())
}

/// A scan's rows as stored, locked for the completion — `ComponentRepository.lockScan`.
async fn lock_rows(tx: &mut InTransaction<'_, '_>, scan_id: i64) -> Result<Vec<Stored>> {
    #[derive(sqlx::FromRow)]
    struct StoredRow {
        id: i64,
        name: String,
        version: Option<String>,
        purl: Option<String>,
        kind: Option<String>,
        is_direct: Option<i64>,
        origin: Option<String>,
        build_sbom_id: Option<i64>,
        scanned_version: Option<String>,
        scanned_purl: Option<String>,
        declared_license: Option<String>,
    }
    let rows: Vec<StoredRow> = within!(tx, |conn, engine| {
        let text = text!(
            "select id, name, version, purl, type as kind, {} as is_direct, origin, build_sbom_id, scanned_version,
                    scanned_purl, declared_license
               from t_component where scan_id = ? order by id for update", engine.flag("is_direct"));
        sqlx::query_as::<_, StoredRow>(&engine.sql(&text))
            .bind(scan_id)
            .fetch_all(&mut *conn)
            .await?
    });
    Ok(rows
        .into_iter()
        .map(|r| Stored {
            id: r.id,
            row: Row {
                name: r.name,
                version: r.version,
                purl: r.purl,
                kind: r.kind,
                is_direct: r.is_direct.map(crate::flag),
                origin: Origin::of_stored(r.origin.as_deref()),
                build_sbom_id: r.build_sbom_id.map(BuildSbomId),
                scanned_version: r.scanned_version,
                scanned_purl: r.scanned_purl,
                declared_license: r.declared_license,
            },
        })
        .collect())
}

async fn remove_rows(tx: &mut InTransaction<'_, '_>, ids: &[i64]) -> Result<()> {
    // Never an empty `in ()`: on some engines it matches every row.
    if ids.is_empty() {
        return Ok(());
    }
    for batch in ids.chunks(IDS_PER_STATEMENT) {
        let text = text!(
            "delete from t_component where id in ({})",
            crate::marks(batch.len())
        );
        within!(&mut *tx, |conn, engine| {
            let sql = engine.sql(&text);
            let mut query = sqlx::query(&sql);
            for id in batch {
                query = query.bind(*id);
            }
            query.execute(&mut *conn).await?;
        });
    }
    Ok(())
}

/// What a completion changes of a row: never its scan, name, type or directness.
async fn update_row(tx: &mut InTransaction<'_, '_>, id: i64, row: &Row) -> Result<()> {
    within!(tx, |conn, engine| {
        sqlx::query(&engine.sql(
            "update t_component set version = ?, purl = ?, origin = ?, build_sbom_id = ?, scanned_version = ?,
                                    scanned_purl = ?, declared_license = ?
              where id = ?",
        ))
        .bind(&row.version)
        .bind(&row.purl)
        .bind(row.origin.stored())
        .bind(row.build_sbom_id.map(|b| b.0))
        .bind(&row.scanned_version)
        .bind(&row.scanned_purl)
        .bind(&row.declared_license)
        .bind(id)
        .execute(&mut *conn)
        .await?;
    });
    Ok(())
}

// ------------------------------------------------------------------------------------------- APIs

/// `deleteByRepositoryIdOrScanId`: the repository's rows and the scan's own. Java's
/// `(:repositoryId is not null and …)` is decided here instead — PostgreSQL refuses an untyped
/// `? is null`.
async fn clear(
    tx: &mut InTransaction<'_, '_>,
    table: &'static str,
    repository: Option<i64>,
    scan_id: i64,
) -> Result<()> {
    within!(tx, |conn, engine| {
        match repository {
            Some(repository) => {
                sqlx::query(&engine.sql(&text!(
                    "delete from {table} where repository_id = ? or scan_id = ?",
                    table
                )))
                .bind(repository)
                .bind(scan_id)
                .execute(&mut *conn)
                .await?
            }
            None => {
                sqlx::query(&engine.sql(&text!("delete from {table} where scan_id = ?", table)))
                    .bind(scan_id)
                    .execute(&mut *conn)
                    .await?
            }
        };
    });
    Ok(())
}

const ENDPOINT_COLUMNS: &str = "scan_id, repository_id, http_method, path, auth_required, auth_type, visibility, \
     file_path, line_number, framework, operation_id, summary, tags, created_at";
const ENDPOINT_WIDTH: usize = 14;

async fn insert_endpoints(
    tx: &mut InTransaction<'_, '_>,
    scan_id: i64,
    repository: Option<i64>,
    rows: &[EndpointRow],
    now: Instant,
) -> Result<()> {
    for batch in rows.chunks(ROWS_PER_INSERT) {
        let text = text!(
            "insert into t_api_endpoint ({ENDPOINT_COLUMNS}) values {}",
            tuples(ENDPOINT_WIDTH, batch.len()),
            ENDPOINT_COLUMNS
        );
        within!(&mut *tx, |conn, engine| {
            let sql = engine.sql(&text);
            let mut query = sqlx::query(&sql);
            for row in batch {
                query = query
                    .bind(scan_id)
                    .bind(repository)
                    .bind(&row.http_method)
                    .bind(&row.path)
                    .bind(row.auth_required)
                    .bind(&row.auth_type)
                    .bind(row.visibility.wire_name())
                    .bind(&row.file_path)
                    .bind(row.line_number)
                    .bind(&row.framework)
                    .bind(&row.operation_id)
                    .bind(&row.summary)
                    .bind(&row.tags)
                    .bind(now.offset_date_time());
            }
            query.execute(&mut *conn).await?;
        });
    }
    Ok(())
}

const CONTRACT_COLUMNS: &str =
    "scan_id, repository_id, contract_path, format, title, version, endpoints_count, created_at";
const CONTRACT_WIDTH: usize = 8;

async fn insert_contracts(
    tx: &mut InTransaction<'_, '_>,
    scan_id: i64,
    repository: i64,
    rows: &[ContractRow],
    now: Instant,
) -> Result<()> {
    for batch in rows.chunks(ROWS_PER_INSERT) {
        let text = text!(
            "insert into t_api_contract ({CONTRACT_COLUMNS}) values {}",
            tuples(CONTRACT_WIDTH, batch.len()),
            CONTRACT_COLUMNS
        );
        within!(&mut *tx, |conn, engine| {
            let sql = engine.sql(&text);
            let mut query = sqlx::query(&sql);
            for row in batch {
                query = query
                    .bind(scan_id)
                    .bind(repository)
                    .bind(&row.contract_path)
                    .bind(&row.format)
                    .bind(&row.title)
                    .bind(&row.version)
                    .bind(row.endpoints_count)
                    .bind(now.offset_date_time());
            }
            query.execute(&mut *conn).await?;
        });
    }
    Ok(())
}

/// `(?, …), (?, …)`: `rows` tuples of `width` placeholders — never called with zero rows, since
/// `chunks` yields no empty batch.
fn tuples(width: usize, rows: usize) -> SqlText {
    let tuple = text!("({})", crate::marks(width));
    SqlText::joined(std::iter::repeat_n(&tuple, rows), ", ")
}
