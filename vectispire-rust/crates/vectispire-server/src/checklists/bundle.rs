//! A revision's bundle — decision 0051 §7: what a revision rested on, in one download.
//!
//! `document/` the revision's package as 0032 §10 has it (a signed-off one's stored bytes, signed at sign-off;
//! an open one's rendered unsigned), `evidence/` each file by its SHA-256 with `links.json` and the withdrawn
//! items in `withdrawn.json`, `measurements.json` the measurements stored with it, `exchanges/` the model
//! exchanges behind the answers accepted from a suggestion **only when asked** — source code — and
//! `manifest.json` with its detached signature by the platform's key.
//!
//! **Built on request, never stored twice, never assembled in memory**: the entries are planned first, the
//! length stated, then the evidence files are read one at a time while the stream is written
//! ([`vectispire_domain::checklists::bundle`]).

use super::service::{Context, Failure, Outcome, Project};
use crate::auth::Actor;
use crate::state::AppState;
use std::collections::{BTreeMap, BTreeSet};
use tokio::io::AsyncWriteExt;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::checklists::bundle::{self, Planned, Written};
use vectispire_domain::checklists::document;
use vectispire_domain::checklists::document_zip;
use vectispire_domain::checklists::revision;
use vectispire_domain::checklists::views::{
    ChecklistRow, MeasurementRow, MeasurementView, current_answers,
};
use vectispire_kernel::digest::sha256_hex;
use vectispire_storage::checklists as store;
use vectispire_storage::visibility::Allowance;

/// An entry's bytes: in memory, or an evidence file read when its turn comes.
enum Content {
    Bytes(Vec<u8>),
    File { id: i64, sha256: String },
}

struct Entry {
    name: String,
    size: u64,
    content: Content,
}

/// A bundle ready to stream.
pub(crate) struct Bundle {
    pub file_name: String,
    pub length: u64,
    pub body: axum::body::Body,
}

impl std::fmt::Debug for Bundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bundle")
            .field("file_name", &self.file_name)
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

fn json(value: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec_pretty(value).unwrap_or_default()
}

fn measurements_json(rows: &[MeasurementRow]) -> serde_json::Value {
    serde_json::Value::Array(
        rows.iter()
            .map(|r| serde_json::to_value(MeasurementView::from(r)).unwrap_or_default())
            .collect(),
    )
}

/// The revision's bundle, planned, signed and audited; its body streams.
///
/// # Errors
/// 404 for an absent revision, a reader who does not see every repository a closed revision's measurements
/// carry, or exchanges asked by a credential narrowed to some repositories; 409 for a bundle too large.
pub(crate) async fn build(
    state: &AppState,
    actor: &Actor,
    allowance: &Allowance,
    project: &Project,
    number: &str,
    with_exchanges: bool,
) -> Outcome<Bundle> {
    let ctx = Context::from(state);
    if with_exchanges && actor.narrowed_by_credential() {
        return Err(Failure::not_found(revision::PROJECT_NOT_FOUND));
    }
    let n = vectispire_domain::checklists::decisions::revision_number(number)?;
    let absent = || Failure::not_found(document::absent(&project.name, n));
    let checklist = store::revision(&state.db, project.id, n)
        .await?
        .ok_or_else(absent)?;
    let status = checklist.status().map_err(Failure::defect)?;
    let (submission, sign_off) = crate::checklist_document::closed_rows(&ctx, checklist.id).await?;
    if !status.is_open() {
        let carried =
            document::carried(document::closed_measurements(&submission, &sign_off).into_values());
        if !document::seen_by(
            carried.as_ref(),
            &allowance.visibility,
            actor.narrowed_by_credential(),
        ) {
            return Err(absent());
        }
    }
    let mut entries = document_entries(&ctx, project, &checklist).await?;
    entries.extend(evidence_entries(&ctx, &checklist).await?);
    entries.push(memory(
        "measurements.json",
        json(&serde_json::json!({
            "submission": measurements_json(&submission),
            "signOff": measurements_json(&sign_off),
        })),
    ));
    if with_exchanges {
        entries.extend(exchange_entries(state, &checklist).await?);
    }
    let version = store::version_by_id(&state.db, checklist.template_version_id)
        .await?
        .ok_or_else(|| Failure::defect("The revision's version is gone."))?;
    let template = store::template_by_id(&state.db, version.template_id)
        .await?
        .ok_or_else(|| Failure::defect("The revision's template is gone."))?;
    let key_id = ctx.signing.key_id(ctx.signing_store()).await?;
    let manifest = json(&serde_json::json!({
        "schema": vectispire_domain::checklists::document::BUNDLE_SCHEMA,
        "signingKeyId": key_id,
        "project": project.id,
        "revision": checklist.revision,
        "status": checklist.status.as_str(),
        "template": template.slug,
        "version": version.ordinal,
        "productVersion": crate::checklist_document::PRODUCT_VERSION,
        "exchangesIncluded": with_exchanges,
        "files": entries.iter().map(|e| serde_json::json!({
            "path": e.name,
            "size": e.size,
            "sha256": match &e.content {
                Content::Bytes(b) => sha256_hex(b),
                Content::File { sha256, .. } => sha256.clone(),
            },
        })).collect::<Vec<_>>(),
    }));
    let (signature, _) = ctx.signing.sign(ctx.signing_store(), &manifest).await?;
    let manifest_sha256 = sha256_hex(&manifest);
    entries.push(memory("manifest.json", manifest));
    entries.push(memory("manifest.json.sig", signature.into_bytes()));
    let planned: Vec<Planned> = entries
        .iter()
        .map(|e| Planned {
            name: e.name.clone(),
            size: e.size,
        })
        .collect();
    let length = bundle::length(&planned).map_err(|too_large| {
        Failure::Refused(vectispire_domain::checklists::Refusal::Conflict(
            vectispire_domain::checklists::Conflict::new(
                vectispire_domain::checklists::Cause::BundleTooLarge,
                too_large.0,
            ),
        ))
    })?;
    ctx.record(actor.record(
        AuditOperation::ChecklistBundleExported,
        format!("{}/{}", project.id, checklist.revision),
        format!(
            "Checklist of project \"{}\", revision {} ({}): its bundle downloaded — {} files, {length} bytes, manifest SHA-256 {manifest_sha256}, {}.",
            project.name,
            checklist.revision,
            checklist.status,
            entries.len(),
            if with_exchanges {
                "the model exchanges included (source code)"
            } else {
                "without the model exchanges"
            }
        ),
    ))
    .await;
    Ok(Bundle {
        file_name: format!("checklist-{}-{}-bundle.zip", project.id, checklist.revision),
        length,
        body: stream(state.db.clone(), entries),
    })
}

fn memory(name: &str, bytes: Vec<u8>) -> Entry {
    Entry {
        name: name.to_owned(),
        size: bytes.len() as u64,
        content: Content::Bytes(bytes),
    }
}

/// `document/`: the package's own entries — a signed-off revision's stored bytes, an open one rendered now.
async fn document_entries(
    ctx: &Context<'_>,
    project: &Project,
    checklist: &ChecklistRow,
) -> Outcome<Vec<Entry>> {
    let package = match store::document(ctx.db, checklist.id).await? {
        Some(stored) => stored.content,
        None => {
            let p = crate::checklist_document::Project {
                id: project.id,
                name: &project.name,
                repositories: &project.repositories,
            };
            let now = ctx.now();
            let items = store::items(ctx.db, checklist.template_version_id).await?;
            let measured =
                crate::checklist_document::measured_for(ctx, p, checklist, &items, now).await?;
            let rendered =
                crate::checklist_document::render(ctx, p, checklist, false, now, &measured).await?;
            crate::checklist_document::package(&rendered, None)
        }
    };
    let read = document_zip::entries(&package)
        .ok_or_else(|| Failure::defect("The revision's document does not read as a zip."))?;
    Ok(read
        .into_iter()
        .filter(|(name, _)| !name.ends_with('/'))
        .map(|(name, bytes)| memory(&format!("document/{name}"), bytes))
        .collect())
}

/// `evidence/`: each file once, by its SHA-256, in the lines' order; `links.json`; `withdrawn.json`.
async fn evidence_entries(ctx: &Context<'_>, checklist: &ChecklistRow) -> Outcome<Vec<Entry>> {
    let items = store::items(ctx.db, checklist.template_version_id).await?;
    let keys: BTreeMap<i64, (i64, String)> = items
        .iter()
        .map(|i| (i.id, (i.position, i.item_key.clone())))
        .collect();
    let mut rows = store::evidence(ctx.db, checklist.id).await?;
    rows.sort_by_key(|e| (keys.get(&e.item_id).map_or(i64::MAX, |k| k.0), e.id));
    let key = |item: i64| keys.get(&item).map(|k| k.1.clone()).unwrap_or_default();
    let mut files = Vec::new();
    let mut seen = BTreeSet::new();
    let mut links = Vec::new();
    let mut withdrawn = Vec::new();
    for e in &rows {
        if e.withdrawn_at.is_some() {
            withdrawn.push(serde_json::json!({
                "itemKey": key(e.item_id), "kind": e.kind, "fileName": e.file_name, "sha256": e.file_sha256,
                "link": e.link, "withdrawnBy": e.withdrawn_by, "withdrawnAt": e.withdrawn_at,
            }));
            continue;
        }
        match (e.file_id, &e.file_sha256, e.file_size) {
            (Some(id), Some(sha256), Some(size)) => {
                if seen.insert(sha256.clone()) {
                    files.push(Entry {
                        name: format!("evidence/{sha256}"),
                        size: u64::try_from(size).unwrap_or(0),
                        content: Content::File {
                            id,
                            sha256: sha256.clone(),
                        },
                    });
                }
            }
            _ => links.push(serde_json::json!({
                "itemKey": key(e.item_id), "link": e.link, "performedOn": e.performed_on,
                "validUntil": e.valid_until, "addedBy": e.added_by, "addedAt": e.added_at,
            })),
        }
    }
    files.push(memory(
        "evidence/links.json",
        json(&serde_json::Value::Array(links)),
    ));
    files.push(memory(
        "evidence/withdrawn.json",
        json(&serde_json::Value::Array(withdrawn)),
    ));
    Ok(files)
}

/// `exchanges/`: the exchanges behind the current answers written from a suggestion — only their chapters.
async fn exchange_entries(state: &AppState, checklist: &ChecklistRow) -> Outcome<Vec<Entry>> {
    let answers = store::answers(&state.db, checklist.id).await?;
    let ids: Vec<i64> = current_answers(&answers)
        .values()
        .filter_map(|a| a.suggestion_id)
        .collect();
    let mut chapters: BTreeMap<
        i64,
        (
            vectispire_domain::checklists::suggestions::RequestRow,
            BTreeSet<String>,
        ),
    > = BTreeMap::new();
    for (_, (suggestion, request)) in super::suggestions::provenance(&state.db, &ids).await? {
        chapters
            .entry(request.id)
            .or_insert_with(|| (request, BTreeSet::new()))
            .1
            .insert(suggestion.chapter);
    }
    let mut entries = Vec::new();
    for (request, named) in chapters.values() {
        for (name, bytes) in
            super::suggestions::exchange_entries(state, request, Some(named)).await?
        {
            entries.push(memory(&format!("exchanges/{name}"), bytes));
        }
    }
    Ok(entries)
}

/// The archive, written behind a pipe as it is read: one evidence file in memory at a time. A file whose
/// bytes are not the size planned stops the stream short — a client then holds a truncated zip that does not
/// open, never one whose length lies.
fn stream(db: vectispire_storage::Database, entries: Vec<Entry>) -> axum::body::Body {
    let (reader, mut writer) = tokio::io::duplex(256 * 1024);
    tokio::spawn(async move {
        let mut written: Vec<Written> = Vec::new();
        let mut offset = 0_u64;
        for entry in entries {
            let bytes = match entry.content {
                Content::Bytes(bytes) => bytes,
                Content::File { id, ref sha256 } => match store::file(&db, id).await {
                    Ok(Some((stored, bytes))) if &stored == sha256 => bytes,
                    other => {
                        tracing::error!(
                            file = id,
                            found = other.is_ok(),
                            "an evidence file of a bundle could not be read; the bundle stops short"
                        );
                        return;
                    }
                },
            };
            if bytes.len() as u64 != entry.size {
                tracing::error!(name = %entry.name, "an evidence file is not the size its row states; the bundle stops short");
                return;
            }
            let crc32 = crc32fast::hash(&bytes);
            let header = bundle::local_header(&entry.name, crc32, entry.size);
            if writer.write_all(&header).await.is_err() || writer.write_all(&bytes).await.is_err() {
                return;
            }
            written.push(Written {
                name: entry.name,
                crc32,
                size: entry.size,
                offset,
            });
            offset += header.len() as u64 + entry.size;
        }
        let _ = writer.write_all(&bundle::central_directory(&written)).await;
        let _ = writer.shutdown().await;
    });
    axum::body::Body::from_stream(tokio_util::io::ReaderStream::new(reader))
}
