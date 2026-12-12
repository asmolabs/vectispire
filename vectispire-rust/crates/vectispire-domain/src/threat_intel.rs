//! The two synchronised feeds — CISA's KEV catalogue and FIRST's EPSS file — read, judged and described,
//! and the fleet's exploitation ranking (Java's `ThreatIntelFeedService`, `KevCatalog`, `EpssFile`,
//! `EpssRiskMatrix`, `EpssPrioritizationService`).
//!
//! **No fallback data.** A feed never read says so — `NEVER_SYNCED`, or `FAILED` with its reason — and a
//! lookup answers what the tables hold and nothing else: unknown is not "not exploited", and a missing score
//! is not zero.
//!
//! **Only a whole catalogue, and only a whole file, is applied.** The KEV catalogue is a replacement, not a
//! delta: a CVE it no longer lists is un-flagged — so an empty or truncated one is refused, and so is one
//! older than the one in use. The EPSS file is refused when it is not the file (its two header lines, three
//! fields a row, probabilities in [0, 1]), when it is short (100,000 rows) or lost a tenth of the population,
//! and when it is older than the one in use.
//!
//! **The screens' routes**: camelCase; the audit sentences, the states and the stored values are Java's.

use crate::json_tree::JsonNode;
use crate::target::TargetKind;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read as _;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::wire_enum;

/// `last_error` and `epss_error` are 500 wide.
pub const ERROR_MAX: usize = 500;

wire_enum! {
    /// Where a feed stands.
    pub enum FeedState {
        NeverSynced => "NEVER_SYNCED",
        Synced => "SYNCED",
        Failed => "FAILED",
    }
}

impl FeedState {
    /// `State.of`: no row is never synchronised, a value this version does not know is a failure.
    #[must_use]
    pub fn of_stored(stored: Option<&str>) -> Self {
        stored.map_or(Self::NeverSynced, |s| {
            Self::from_wire(s).unwrap_or(Self::Failed)
        })
    }
}

/// A reason as the column holds it: at most [`ERROR_MAX`] characters, the last an ellipsis.
#[must_use]
pub fn truncated(reason: &str) -> String {
    if reason.encode_utf16().count() <= ERROR_MAX {
        return reason.to_owned();
    }
    let mut units = 0;
    let kept: String = reason
        .chars()
        .take_while(|c| {
            units += c.len_utf16();
            units < ERROR_MAX
        })
        .collect();
    format!("{kept}…")
}

// ---------------------------------------------------------------------------------------- the catalogue

/// CISA's catalogue, whole: its version, its release, and each CVE with the day it was listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KevCatalog {
    pub version: Option<String>,
    pub released: Option<Instant>,
    /// Upper-case CVE → the day CISA listed it (unknown when it did not say), in the document's order.
    pub added: Vec<(String, Option<Instant>)>,
}

/// Not the whole catalogue: the reason, as the status and the audit entry say it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct UnreadableFeed(pub String);

fn is_cve(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("CVE-") else {
        return false;
    };
    let Some((year, number)) = rest.split_once('-') else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && number.len() >= 4
        && number.bytes().all(|b| b.is_ascii_digit())
}

fn day(text: &str) -> Option<Instant> {
    let mut parts = text.split('-');
    let (y, m, d) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || y.len() != 4 || m.len() != 2 || d.len() != 2 {
        return None;
    }
    Instant::utc(y.parse().ok()?, m.parse().ok()?, d.parse().ok()?, 0, 0, 0)
}

impl KevCatalog {
    /// `KevCatalog.parse`.
    ///
    /// # Errors
    /// No `vulnerabilities` list, no vulnerability, or fewer than its `count` declares.
    pub fn parse(payload: &JsonNode) -> Result<Self, UnreadableFeed> {
        let JsonNode::Array(entries) = payload.path("vulnerabilities") else {
            return Err(UnreadableFeed(
                "the document has no \"vulnerabilities\" list: it is not the KEV catalogue"
                    .to_owned(),
            ));
        };
        let mut added: Vec<(String, Option<Instant>)> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for entry in entries {
            let JsonNode::Text(id) = entry.path("cveID") else {
                continue;
            };
            let cve = vectispire_kernel::text::java_trim(id).to_uppercase();
            if is_cve(&cve) && seen.insert(cve.clone()) {
                let listed = match entry.path("dateAdded") {
                    JsonNode::Text(text) => day(vectispire_kernel::text::java_trim(text)),
                    _ => None,
                };
                added.push((cve, listed));
            }
        }
        if added.is_empty() {
            return Err(UnreadableFeed(
                "the document lists no vulnerability".to_owned(),
            ));
        }
        if let JsonNode::Number(count) = payload.path("count")
            && let Ok(declared) = count.parse::<i64>()
            && usize::try_from(declared).is_ok_and(|d| d > added.len())
        {
            return Err(UnreadableFeed(format!(
                "the document declares {declared} entries and carries {}: it is incomplete",
                added.len()
            )));
        }
        let version = match payload.path("catalogVersion") {
            JsonNode::Text(v) if !vectispire_kernel::text::java_strip(v).is_empty() => Some(
                vectispire_kernel::text::java_trim(v)
                    .chars()
                    .take(32)
                    .collect(),
            ),
            _ => None,
        };
        let released = match payload.path("dateReleased") {
            JsonNode::Text(t) => Instant::parse(vectispire_kernel::text::java_trim(t)).ok(),
            _ => None,
        };
        Ok(Self {
            version,
            released,
            added,
        })
    }

    /// Refused when older than the catalogue in use — a mirror restored from last month's copy would
    /// un-flag every CVE listed since.
    ///
    /// # Errors
    /// The reason, as stored.
    pub fn require_not_older(&self, in_use: Option<Instant>) -> Result<(), UnreadableFeed> {
        match (self.released, in_use) {
            (Some(read), Some(used)) if read < used => Err(UnreadableFeed(truncated(&format!(
                "the catalogue read (released {}) is older than the one in use (released {}); kept the newer",
                read.java_string(),
                used.java_string()
            )))),
            _ => Ok(()),
        }
    }
}

// --------------------------------------------------------------------------------------------- the file

/// FIRST's file, at its stable address.
pub const EPSS_DEFAULT_URL: &str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";
/// A whole file carries more.
pub const EPSS_MIN_ROWS: usize = 100_000;
/// A file carrying more is not the EPSS file.
pub const EPSS_MAX_ROWS: usize = 2_000_000;
/// The inflated file's ceiling.
pub const EPSS_MAX_INFLATED: u64 = 128 * 1024 * 1024;
const EPSS_MAX_LINE: usize = 256;

/// The file's first line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpssHeader {
    pub model_version: String,
    pub score_date: Instant,
}

/// One row.
#[derive(Debug, Clone, PartialEq)]
pub struct EpssScore {
    pub cve: String,
    pub score: f64,
    pub percentile: f64,
}

/// The file read whole.
#[derive(Debug, Clone, PartialEq)]
pub struct EpssFile {
    pub header: EpssHeader,
    pub scores: Vec<EpssScore>,
}

fn epss_instant(value: &str) -> Option<Instant> {
    Instant::parse(value).ok().or_else(|| day(value))
}

fn header(line: Option<&str>) -> Result<EpssHeader, UnreadableFeed> {
    let Some(line) = line.and_then(|l| l.strip_prefix('#')) else {
        return Err(UnreadableFeed(
            "the file does not begin with its \"#model_version:…,score_date:…\" line: it is not the EPSS file, \
             or is one too old to say which model scored it"
                .to_owned(),
        ));
    };
    let (mut version, mut date) = (None, None);
    for pair in line.split(',') {
        let Some((key, value)) = pair.split_once(':') else {
            continue;
        };
        let value = vectispire_kernel::text::java_trim(value);
        match vectispire_kernel::text::java_trim(key)
            .to_lowercase()
            .as_str()
        {
            "model_version" => version = (!value.is_empty()).then(|| value.to_owned()),
            "score_date" => date = epss_instant(value),
            _ => {}
        }
    }
    let version = version
        .ok_or_else(|| UnreadableFeed("the file's first line names no model_version".to_owned()))?;
    if version.encode_utf16().count() > 32 {
        return Err(UnreadableFeed(
            "the file's model_version is longer than 32 characters".to_owned(),
        ));
    }
    let date = date.ok_or_else(|| {
        UnreadableFeed("the file's first line carries no readable score_date".to_owned())
    })?;
    Ok(EpssHeader {
        model_version: version,
        score_date: date,
    })
}

fn probability(field: &str, column: &str, number: usize) -> Result<f64, UnreadableFeed> {
    let trimmed = vectispire_kernel::text::java_trim(field);
    let value: f64 = trimmed
        .parse()
        .map_err(|_| UnreadableFeed(format!("line {number}: the {column} is not a number")))?;
    if (0.0..=1.0).contains(&value) {
        Ok(value)
    } else {
        Err(UnreadableFeed(format!(
            "line {number}: the {column} {trimmed} is not within [0, 1]"
        )))
    }
}

/// The bytes inflated when they are gzip (the archive as published), as they are otherwise (a mirror
/// serving it with a content encoding already undone) — held to [`EPSS_MAX_INFLATED`].
fn inflated(bytes: &[u8]) -> Result<Vec<u8>, UnreadableFeed> {
    let too_large = || {
        UnreadableFeed(format!(
            "the file inflates past {EPSS_MAX_INFLATED} bytes: it is not the EPSS file"
        ))
    };
    if bytes.starts_with(&[0x1f, 0x8b]) {
        let mut out = Vec::new();
        let read = flate::GzipReader::new(bytes)
            .take(EPSS_MAX_INFLATED + 1)
            .read_to_end(&mut out);
        read.map_err(|broken| {
            UnreadableFeed(format!(
                "the file is not a whole gzip archive ({broken}): it was cut short or damaged"
            ))
        })?;
        if out.len() as u64 > EPSS_MAX_INFLATED {
            return Err(too_large());
        }
        Ok(out)
    } else if bytes.len() as u64 > EPSS_MAX_INFLATED {
        Err(too_large())
    } else {
        Ok(bytes.to_vec())
    }
}

impl EpssFile {
    /// `EpssFile.read`, whole.
    ///
    /// # Errors
    /// Why it is not the whole file.
    pub fn read(bytes: &[u8]) -> Result<Self, UnreadableFeed> {
        let text = inflated(bytes)?;
        let mut lines = text.split(|b| *b == b'\n').enumerate().map(|(i, line)| {
            let line: Vec<u8> = line.iter().copied().filter(|b| *b != b'\r').collect();
            (i + 1, line)
        });
        // A trailing newline leaves an empty last piece, which is not a line.
        let ascii = |number: usize, line: &[u8]| -> Result<String, UnreadableFeed> {
            if line.len() > EPSS_MAX_LINE {
                return Err(UnreadableFeed(format!(
                    "line {number} is longer than {EPSS_MAX_LINE} characters: it is not a row of the EPSS file"
                )));
            }
            Ok(line
                .iter()
                .map(|b| {
                    if b.is_ascii() {
                        char::from(*b)
                    } else {
                        '\u{fffd}'
                    }
                })
                .collect())
        };
        let first = match lines.next() {
            Some((n, l)) if !(l.is_empty() && text.is_empty()) => Some(ascii(n, &l)?),
            _ => None,
        };
        let header = header(first.as_deref())?;
        let columns = match lines.next() {
            Some((n, l)) => Some(ascii(n, &l)?),
            None => None,
        };
        if !columns.is_some_and(|c| {
            vectispire_kernel::text::java_trim(&c).to_lowercase() == "cve,epss,percentile"
        }) {
            return Err(UnreadableFeed(
                "the second line is not the header \"cve,epss,percentile\": it is not the EPSS file".to_owned(),
            ));
        }
        let mut scores = Vec::new();
        for (number, line) in lines {
            let line = ascii(number, &line)?;
            if vectispire_kernel::text::java_strip(&line).is_empty() {
                continue;
            }
            if scores.len() == EPSS_MAX_ROWS {
                return Err(UnreadableFeed(format!(
                    "the file carries more than {EPSS_MAX_ROWS} scores: it is not the EPSS file"
                )));
            }
            let fields: Vec<&str> = line.split(',').collect();
            if fields.len() != 3 {
                return Err(UnreadableFeed(format!(
                    "line {number} has {} fields where a row has three",
                    fields.len()
                )));
            }
            let cve = vectispire_kernel::text::java_trim(fields[0]).to_uppercase();
            if !is_cve(&cve) {
                return Err(UnreadableFeed(format!(
                    "line {number} does not begin with a CVE identifier"
                )));
            }
            scores.push(EpssScore {
                cve,
                score: probability(fields[1], "epss", number)?,
                percentile: probability(fields[2], "percentile", number)?,
            });
        }
        if scores.len() < EPSS_MIN_ROWS {
            return Err(UnreadableFeed(format!(
                "the file carries {} scores; a whole EPSS file carries more than {EPSS_MIN_ROWS}: it is incomplete",
                scores.len()
            )));
        }
        Ok(Self { header, scores })
    }
}

/// What the file read is against the one in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Against {
    /// Newer, or the first: written and applied.
    New,
    /// The one in use again — same model, same date: confirmed, not rewritten.
    Same,
}

/// Judges the header against the file in use: refused when older, [`Against::Same`] when it is that file.
///
/// # Errors
/// The file is older than the one in use.
pub fn against(
    header: &EpssHeader,
    in_use: Option<(&str, Instant)>,
) -> Result<Against, UnreadableFeed> {
    let Some((model, date)) = in_use else {
        return Ok(Against::New);
    };
    if header.score_date < date {
        return Err(UnreadableFeed(format!(
            "the file read (scores of {}) is older than the one in use (scores of {}); kept the newer",
            header.score_date.java_string(),
            date.java_string()
        )));
    }
    Ok(
        if header.score_date == date && header.model_version == model {
            Against::Same
        } else {
            Against::New
        },
    )
}

/// `requireComparable`: a file that lost a tenth of the population is incomplete.
///
/// # Errors
/// The reason.
pub fn require_comparable(previous_rows: i64, rows: usize) -> Result<(), UnreadableFeed> {
    #[allow(clippy::cast_precision_loss)]
    let short = previous_rows > 0 && (rows as f64) < previous_rows as f64 * 0.9;
    if short {
        Err(UnreadableFeed(format!(
            "the file carries {rows} scores where the one in use carries {previous_rows}: an export that lost a \
             tenth of the population is incomplete; kept the one in use"
        )))
    } else {
        Ok(())
    }
}

/// A gzip reader over miniz_oxide: the members' headers read, their CRC and length checked.
mod flate {
    use std::io;

    pub struct GzipReader<'a> {
        input: &'a [u8],
        out: Vec<u8>,
        at: usize,
        done: bool,
    }

    impl<'a> GzipReader<'a> {
        pub const fn new(input: &'a [u8]) -> Self {
            Self {
                input,
                out: Vec::new(),
                at: 0,
                done: false,
            }
        }

        fn broken(reason: &str) -> io::Error {
            io::Error::new(io::ErrorKind::InvalidData, reason.to_owned())
        }

        /// Inflates every member at once, bounded by the caller's `take`, which stops reading — so the
        /// whole is held, at most the ceiling and one chunk.
        fn fill(&mut self) -> io::Result<()> {
            let mut rest = self.input;
            while !rest.is_empty() {
                if rest.len() < 18 || rest[0] != 0x1f || rest[1] != 0x8b || rest[2] != 8 {
                    return Err(Self::broken("Not in GZIP format"));
                }
                let flags = rest[3];
                let mut at = 10;
                if flags & 0x04 != 0 {
                    let extra = usize::from(u16::from_le_bytes([rest[at], rest[at + 1]]));
                    at += 2 + extra;
                }
                for flag in [0x08, 0x10] {
                    if flags & flag != 0 {
                        let end = rest.get(at..).and_then(|r| r.iter().position(|b| *b == 0));
                        at += end
                            .ok_or_else(|| Self::broken("Unexpected end of ZLIB input stream"))?
                            + 1;
                    }
                }
                if flags & 0x02 != 0 {
                    at += 2;
                }
                let body = rest
                    .get(at..)
                    .ok_or_else(|| Self::broken("Unexpected end of ZLIB input stream"))?;
                let mut state =
                    miniz_oxide::inflate::stream::InflateState::new(miniz_oxide::DataFormat::Raw);
                let start = self.out.len();
                let mut consumed = 0;
                let mut buffer = vec![0_u8; 64 * 1024];
                loop {
                    let result = miniz_oxide::inflate::stream::inflate(
                        &mut state,
                        &body[consumed..],
                        &mut buffer,
                        miniz_oxide::MZFlush::None,
                    );
                    consumed += result.bytes_consumed;
                    self.out.extend_from_slice(&buffer[..result.bytes_written]);
                    if self.out.len() as u64 > super::EPSS_MAX_INFLATED {
                        return Ok(());
                    }
                    match result.status {
                        Ok(miniz_oxide::MZStatus::StreamEnd) => break,
                        Ok(_) if result.bytes_consumed > 0 || result.bytes_written > 0 => {}
                        _ => return Err(Self::broken("Unexpected end of ZLIB input stream")),
                    }
                }
                let trailer = body
                    .get(consumed..consumed + 8)
                    .ok_or_else(|| Self::broken("Unexpected end of ZLIB input stream"))?;
                let crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
                let size = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
                let member = &self.out[start..];
                if crc32fast::hash(member) != crc {
                    return Err(Self::broken("Corrupt GZIP trailer"));
                }
                #[allow(clippy::cast_possible_truncation)]
                if member.len() as u32 != size {
                    return Err(Self::broken("Corrupt GZIP trailer"));
                }
                rest = &body[consumed + 8..];
            }
            Ok(())
        }
    }

    impl io::Read for GzipReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.done {
                self.done = true;
                self.fill()?;
            }
            let available = &self.out[self.at..];
            let n = available.len().min(buf.len());
            buf[..n].copy_from_slice(&available[..n]);
            self.at += n;
            Ok(n)
        }
    }
}

// ---------------------------------------------------------------------------------------- the statuses

/// The EPSS file's state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct EpssFeedStatus {
    pub status: FeedState,
    pub last_synced_at: Option<Instant>,
    pub model_version: Option<String>,
    pub score_date: Option<Instant>,
    pub total_scored: i64,
    pub last_attempt_at: Option<Instant>,
    pub last_error: Option<String>,
    pub backlog_updated_count: i64,
    pub in_progress: bool,
}

impl EpssFeedStatus {
    #[must_use]
    pub const fn never() -> Self {
        Self {
            status: FeedState::NeverSynced,
            last_synced_at: None,
            model_version: None,
            score_date: None,
            total_scored: 0,
            last_attempt_at: None,
            last_error: None,
            backlog_updated_count: 0,
            in_progress: false,
        }
    }
}

/// The catalogue's state, with the file's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ThreatIntelStatus {
    pub last_synced_at: Option<Instant>,
    pub total_cves: i64,
    pub total_kev: i64,
    pub status: FeedState,
    pub backlog_updated_count: i64,
    pub kev_catalog_version: Option<String>,
    pub kev_released_at: Option<Instant>,
    pub last_attempt_at: Option<Instant>,
    pub last_error: Option<String>,
    pub epss: EpssFeedStatus,
}

impl ThreatIntelStatus {
    #[must_use]
    pub const fn never() -> Self {
        Self {
            last_synced_at: None,
            total_cves: 0,
            total_kev: 0,
            status: FeedState::NeverSynced,
            backlog_updated_count: 0,
            kev_catalog_version: None,
            kev_released_at: None,
            last_attempt_at: None,
            last_error: None,
            epss: EpssFeedStatus::never(),
        }
    }
}

/// The schedule's rule for one feed: how old what it holds may get before a turn reads it again, and how
/// long after an attempt a failed one is retried — Java's `REFRESH_AFTER` and `RETRY_AFTER`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Freshness {
    pub refresh_after: vectispire_kernel::instant::Duration,
    pub retry_after: vectispire_kernel::instant::Duration,
}

/// CISA publishes on working days, sometimes twice: six hours bound how late a newly listed CVE reaches
/// the SIEM. The retry is under the hourly turn, so the turn's own drift never skips one, and above zero,
/// so several instances ask once between them rather than once each.
pub const KEV_FRESHNESS: Freshness = Freshness {
    refresh_after: vectispire_kernel::instant::Duration::hours(6),
    retry_after: vectispire_kernel::instant::Duration::minutes(30),
};

/// FIRST publishes once a day; 23 hours rather than 24 because the hourly turn drifts later each time, by
/// the time it takes to run, and a full day would slip a turn every day. A failure is retried every turn
/// but one.
pub const EPSS_FRESHNESS: Freshness = Freshness {
    refresh_after: vectispire_kernel::instant::Duration::hours(23),
    retry_after: vectispire_kernel::instant::Duration::minutes(50),
};

impl Freshness {
    /// A turn at `now` reads again what was synchronised before this instant…
    #[must_use]
    pub fn stale_before(
        self,
        now: vectispire_kernel::instant::Instant,
    ) -> vectispire_kernel::instant::Instant {
        now - self.refresh_after
    }

    /// …unless an attempt was made after this one.
    #[must_use]
    pub fn retry_before(
        self,
        now: vectispire_kernel::instant::Instant,
    ) -> vectispire_kernel::instant::Instant {
        now - self.retry_after
    }
}

wire_enum! {
    /// Where a synchronisation was asked from, as its audit entry says.
    pub enum Origin {
        ThreatIntelligenceScreen => "the threat intelligence screen",
        EpssScreen => "the EPSS screen",
        Schedule => "the maintenance schedule",
    }
}

/// How an EPSS attempt ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EpssOutcome {
    Applied,
    Unchanged,
    Failed(String),
    /// Another synchronisation holds the lease.
    Busy,
}

/// The catalogue's audit sentence.
#[must_use]
pub fn describe_kev(result: &ThreatIntelStatus, origin: Origin) -> String {
    if result.status == FeedState::Synced {
        format!(
            "CISA KEV catalogue synchronized from {origin} (version {}, KEV={}, updated={})",
            result.kev_catalog_version.as_deref().unwrap_or("unstated"),
            result.total_kev,
            result.backlog_updated_count
        )
    } else {
        format!(
            "CISA KEV catalogue synchronization from {origin} failed: {} (catalogue in use kept, KEV={})",
            result.last_error.as_deref().unwrap_or("null"),
            result.total_kev
        )
    }
}

/// The file's audit sentence: what was read, from where, and what it left in use.
#[must_use]
pub fn describe_epss(outcome: &EpssOutcome, feed: &EpssFeedStatus, origin: Origin) -> String {
    let in_use = match (&feed.model_version, feed.score_date) {
        (Some(model), date) => format!(
            "model {model}, scores of {}, {} CVE",
            date.map_or_else(|| "null".to_owned(), Instant::java_string),
            feed.total_scored
        ),
        (None, _) => "none".to_owned(),
    };
    match outcome {
        EpssOutcome::Applied => format!(
            "EPSS scores synchronized from {origin} ({in_use}, updated={})",
            feed.backlog_updated_count
        ),
        EpssOutcome::Unchanged => {
            format!(
                "EPSS scores confirmed from {origin}: the file read is the one in use ({in_use})"
            )
        }
        EpssOutcome::Failed(reason) => {
            format!(
                "EPSS scores synchronization from {origin} failed: {reason} (scores in use kept: {in_use})"
            )
        }
        EpssOutcome::Busy => format!(
            "EPSS scores synchronization from {origin} not run: another one is in progress (scores in use: {in_use})"
        ),
    }
}

// -------------------------------------------------------------------------------------------- a lookup

/// What the two feeds recorded about one CVE.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ThreatIntelRecord {
    pub cve_id: String,
    pub kev: bool,
    pub epss_score: Option<f64>,
    pub epss_percentile: Option<f64>,
    pub date_added: Option<Instant>,
    pub notes: String,
}

/// A catalogue row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KevRow {
    pub cve_id: String,
    pub kev: bool,
    pub date_added: Option<Instant>,
}

/// A stored score.
#[derive(Debug, Clone, PartialEq)]
pub struct KnownScore {
    pub cve_id: String,
    pub score: f64,
    pub percentile: f64,
}

impl ThreatIntelRecord {
    /// The record, or `None` when neither feed recorded anything — which is not "not exploited" before a
    /// synchronisation, nor a probability of zero.
    #[must_use]
    pub fn of(
        kev: Option<KevRow>,
        score: Option<KnownScore>,
        catalogue_read: bool,
    ) -> Option<Self> {
        let notes = match &kev {
            Some(row) if row.kev => "Listed in the CISA KEV catalogue",
            Some(_) => "No longer listed in the CISA KEV catalogue",
            None if catalogue_read => "Not listed in the CISA KEV catalogue",
            None => "CISA KEV catalogue never synchronised",
        };
        let cve_id = kev
            .as_ref()
            .map(|k| k.cve_id.clone())
            .or_else(|| score.as_ref().map(|s| s.cve_id.clone()))?;
        Some(Self {
            cve_id,
            kev: kev.as_ref().is_some_and(|k| k.kev),
            epss_score: score.as_ref().map(|s| s.score),
            epss_percentile: score.as_ref().map(|s| s.percentile),
            date_added: kev.and_then(|k| k.date_added),
            notes: notes.to_owned(),
        })
    }
}

// ------------------------------------------------------------------------------------------ the ranking

wire_enum! {
    pub enum PriorityTier {
        CriticalArmed => "CRITICAL_ARMED",
        HighProbable => "HIGH_PROBABLE",
        MediumTheoretical => "MEDIUM_THEORETICAL",
        LowProbability => "LOW_PROBABILITY",
    }
}

wire_enum! {
    pub enum RecommendedAction {
        P0Kev24h => "P0_KEV_24H",
        P048h => "P0_48H",
        P17d => "P1_7D",
        P230d => "P2_30D",
        P3Routine => "P3_ROUTINE",
    }
}

/// `EpssRiskMatrix.calculatePriorityScore`: CVSS up to 30, EPSS up to 40 (reached at 0.50), KEV 30.
#[must_use]
#[allow(clippy::cast_possible_truncation)]
pub fn priority_score(cvss: Option<f64>, epss: Option<f64>, kev: bool) -> i32 {
    let cvss = cvss.unwrap_or(5.0);
    let epss = epss.unwrap_or(0.01);
    let base = cvss / 10.0 * 30.0 + (epss * 40.0 * 2.0).min(40.0) + if kev { 30.0 } else { 0.0 };
    (base.clamp(0.0, 100.0) + 0.5).floor() as i32
}

/// `EpssRiskMatrix.determineTier`.
#[must_use]
pub fn tier(cvss: Option<f64>, epss: Option<f64>, kev: bool) -> PriorityTier {
    let cvss = cvss.unwrap_or(5.0);
    let epss = epss.unwrap_or(0.01);
    if kev || (epss >= 0.50 && cvss >= 7.0) {
        PriorityTier::CriticalArmed
    } else if epss >= 0.20 || (epss >= 0.05 && cvss >= 7.0) {
        PriorityTier::HighProbable
    } else if cvss >= 7.0 && epss < 0.05 {
        PriorityTier::MediumTheoretical
    } else {
        PriorityTier::LowProbability
    }
}

/// `EpssRiskMatrix.determineAction`.
#[must_use]
pub const fn action(tier: PriorityTier, kev: bool) -> RecommendedAction {
    match tier {
        PriorityTier::CriticalArmed if kev => RecommendedAction::P0Kev24h,
        PriorityTier::CriticalArmed => RecommendedAction::P048h,
        PriorityTier::HighProbable => RecommendedAction::P17d,
        PriorityTier::MediumTheoretical => RecommendedAction::P230d,
        PriorityTier::LowProbability => RecommendedAction::P3Routine,
    }
}

/// An open, unsettled issue as the ranking reads it.
#[derive(Debug, Clone, PartialEq)]
pub struct RankedRow {
    pub id: i64,
    pub kind: String,
    pub identifier: Option<String>,
    pub description: Option<String>,
    pub package_name: Option<String>,
    pub severity: Option<String>,
    pub cvss: Option<f64>,
    pub epss: Option<f64>,
    pub kev: bool,
    pub repository_id: Option<i64>,
    pub container_id: Option<i64>,
    pub target_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct PrioritizedIssue {
    pub issue_id: i64,
    pub identifier: String,
    pub title: String,
    pub severity: Option<String>,
    /// `None` when no advisory gave one.
    pub cvss_score: Option<f64>,
    /// `None` when neither the scan nor the feed scores the CVE.
    pub epss_score: Option<f64>,
    pub epss_percentile: Option<f64>,
    pub kev: bool,
    pub target_name: String,
    pub target_kind: Option<TargetKind>,
    pub priority_score: i32,
    pub priority_tier: PriorityTier,
    pub recommended_action: RecommendedAction,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct FleetSummary {
    pub total_vulnerabilities: usize,
    pub active_kev_count: usize,
    pub high_epss_count: usize,
    /// Over the scores measured, to three decimals; zero when none is.
    pub average_fleet_epss: f64,
    pub top_priorities: Vec<PrioritizedIssue>,
    pub breakdown_by_tier: BTreeMap<PriorityTier, usize>,
}

/// The ranking's length.
pub const RANKED: usize = 50;

impl FleetSummary {
    /// Ranked over everything, returned as the top of the ranking: cutting before the sort would return
    /// fifty arbitrary issues and call them the worst. `intel` is keyed by the identifier lower-cased.
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn of(
        rows: Vec<RankedRow>,
        intel: &std::collections::HashMap<String, ThreatIntelRecord>,
    ) -> Self {
        let mut breakdown: BTreeMap<PriorityTier, usize> =
            PriorityTier::ALL.iter().map(|t| (*t, 0)).collect();
        let (mut kev_count, mut high, mut total, mut measured) = (0, 0, 0.0, 0_usize);
        let total_rows = rows.len();
        let mut ranked: Vec<PrioritizedIssue> = rows
            .into_iter()
            .map(|row| {
                let record = row.identifier.as_deref().and_then(|id| {
                    intel.get(&vectispire_kernel::text::java_trim(id).to_lowercase())
                });
                let kev = row.kev || record.is_some_and(|r| r.kev);
                let epss = row.epss.or_else(|| record.and_then(|r| r.epss_score));
                if kev {
                    kev_count += 1;
                }
                if let Some(score) = epss {
                    if score >= 0.20 {
                        high += 1;
                    }
                    total += score;
                    measured += 1;
                }
                let tier = tier(row.cvss, epss, kev);
                *breakdown.entry(tier).or_default() += 1;
                let (target_kind, fallback) = match (row.repository_id, row.container_id) {
                    (Some(id), _) => (Some(TargetKind::Repository), id),
                    (None, Some(id)) => (Some(TargetKind::Container), id),
                    (None, None) => (None, 0),
                };
                PrioritizedIssue {
                    issue_id: row.id,
                    identifier: row.identifier.clone().unwrap_or_else(|| row.kind.clone()),
                    title: row
                        .description
                        .clone()
                        .or_else(|| row.package_name.clone())
                        .unwrap_or_else(|| format!("Vulnerability {}", row.id)),
                    severity: row.severity,
                    cvss_score: row.cvss,
                    epss_score: epss,
                    epss_percentile: record.and_then(|r| r.epss_percentile),
                    kev,
                    target_name: row
                        .target_name
                        .unwrap_or_else(|| format!("target-{fallback}")),
                    target_kind,
                    priority_score: priority_score(row.cvss, epss, kev),
                    priority_tier: tier,
                    recommended_action: action(tier, kev),
                }
            })
            .collect();
        ranked.sort_by(|a, b| {
            b.priority_score
                .cmp(&a.priority_score)
                .then(a.issue_id.cmp(&b.issue_id))
        });
        ranked.truncate(RANKED);
        let average = if measured > 0 {
            total / measured as f64
        } else {
            0.0
        };
        Self {
            total_vulnerabilities: total_rows,
            active_kev_count: kev_count,
            high_epss_count: high,
            average_fleet_epss: (average * 1000.0 + 0.5).floor() / 1000.0,
            top_priorities: ranked,
            breakdown_by_tier: breakdown,
        }
    }
}

// ------------------------------------------------------------------------------------- the exploitation

wire_enum! {
    /// What the stored catalogue says of one identifier, unknown included.
    pub enum KevListing {
        Listed => "LISTED",
        NotListed => "NOT_LISTED",
        Unknown => "UNKNOWN",
    }
}

/// What the stored feeds say about one identifier's exploitation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Exploitation {
    pub kev: KevListing,
    pub epss: Option<f64>,
}

impl Exploitation {
    pub const UNKNOWN: Self = Self {
        kev: KevListing::Unknown,
        epss: None,
    };

    /// Whether `identifier` is a CVE the catalogue could list.
    #[must_use]
    pub fn names_a_cve(identifier: Option<&str>) -> bool {
        identifier.is_some_and(|id| is_cve(&vectispire_kernel::text::java_trim(id).to_uppercase()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_catalogue_is_whole_or_refused() {
        let read = |s: &str| KevCatalog::parse(&JsonNode::read(s).expect("json"));
        assert!(read(r#"{"x":1}"#).is_err());
        assert_eq!(
            read(r#"{"vulnerabilities":[{"cveID":"nope"}]}"#),
            Err(UnreadableFeed("the document lists no vulnerability".into()))
        );
        assert_eq!(
            read(r#"{"count":3,"vulnerabilities":[{"cveID":"CVE-2024-0001"}]}"#).map_err(|e| e.0),
            Err("the document declares 3 entries and carries 1: it is incomplete".into())
        );
        let catalog = read(
            r#"{"catalogVersion":" 2026.06.01 ","dateReleased":"2026-06-01T12:00:00.000Z","count":2,
                "vulnerabilities":[{"cveID":" cve-2021-44228 ","dateAdded":"2021-12-10"},{"cveID":"CVE-2021-44228"},
                {"cveID":"CVE-2024-12345","dateAdded":"bad"}]}"#,
        )
        .expect("catalogue");
        assert_eq!(catalog.version.as_deref(), Some("2026.06.01"));
        assert_eq!(catalog.added.len(), 2);
        assert_eq!(catalog.added[0].1, Instant::utc(2021, 12, 10, 0, 0, 0));
        assert_eq!(catalog.added[1].1, None);
        let older = Instant::utc(2026, 7, 1, 0, 0, 0);
        assert!(catalog.require_not_older(older).is_err());
        assert!(
            catalog
                .require_not_older(Instant::utc(2026, 5, 1, 0, 0, 0))
                .is_ok()
        );
    }

    fn gzip(text: &str) -> Vec<u8> {
        let deflated = miniz_oxide::deflate::compress_to_vec(text.as_bytes(), 6);
        let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
        out.extend(deflated);
        out.extend(crc32fast::hash(text.as_bytes()).to_le_bytes());
        #[allow(clippy::cast_possible_truncation)]
        out.extend((text.len() as u32).to_le_bytes());
        out
    }

    fn file(rows: usize) -> String {
        let mut text =
            "#model_version:v2025.03.14,score_date:2026-06-01T00:00:00+0000\ncve,epss,percentile\n"
                .to_owned();
        for i in 0..rows {
            text.push_str(&format!("CVE-2020-{:05},0.00043,0.1\r\n", i + 1000));
        }
        text
    }

    #[test]
    fn the_file_is_read_whole_from_gzip_or_plain() {
        let text = file(EPSS_MIN_ROWS);
        // The date with a numeric offset is not ISO-8601 as Instant.parse reads it, so it is refused here
        // as in Java: the date must be readable.
        assert_eq!(
            EpssFile::read(text.as_bytes()).map_err(|e| e.0),
            Err("the file's first line carries no readable score_date".into())
        );
        let text = text.replace("2026-06-01T00:00:00+0000", "2026-06-01");
        let read = EpssFile::read(&gzip(&text)).expect("file");
        assert_eq!(read.scores.len(), EPSS_MIN_ROWS);
        assert_eq!(read.header.model_version, "v2025.03.14");
        assert_eq!(read.scores[0].cve, "CVE-2020-01000");
        let plain = EpssFile::read(text.as_bytes()).expect("plain");
        assert_eq!(plain.scores.len(), EPSS_MIN_ROWS);
        let mut cut = gzip(&text);
        cut.truncate(cut.len() - 20);
        assert!(
            EpssFile::read(&cut)
                .expect_err("cut")
                .0
                .contains("not a whole gzip archive")
        );
    }

    #[test]
    fn a_short_or_malformed_file_is_refused() {
        let text = file(3).replace("2026-06-01T00:00:00+0000", "2026-06-01");
        assert!(
            EpssFile::read(text.as_bytes())
                .expect_err("short")
                .0
                .contains("carries 3 scores")
        );
        let bad =
            "#model_version:v1,score_date:2026-06-01\ncve,epss,percentile\nCVE-2020-1234,2,0\n";
        assert_eq!(
            EpssFile::read(bad.as_bytes()).map_err(|e| e.0),
            Err("line 3: the epss 2 is not within [0, 1]".into())
        );
        assert!(
            EpssFile::read(b"cve,epss")
                .expect_err("no header")
                .0
                .starts_with("the file does not begin")
        );
    }

    #[test]
    fn a_file_is_judged_against_the_one_in_use() {
        let header = EpssHeader {
            model_version: "v1".into(),
            score_date: Instant::utc(2026, 6, 2, 0, 0, 0).expect("date"),
        };
        assert_eq!(against(&header, None), Ok(Against::New));
        assert_eq!(
            against(&header, Some(("v1", header.score_date))),
            Ok(Against::Same)
        );
        assert_eq!(
            against(&header, Some(("v0", header.score_date))),
            Ok(Against::New)
        );
        assert!(
            against(
                &header,
                Some(("v1", Instant::utc(2026, 6, 3, 0, 0, 0).expect("date")))
            )
            .is_err()
        );
        assert!(require_comparable(1000, 899).is_err());
        assert!(require_comparable(1000, 900).is_ok());
    }

    #[test]
    fn the_matrix_is_javas() {
        assert_eq!(priority_score(None, None, false), 16);
        assert_eq!(priority_score(Some(10.0), Some(0.9), true), 100);
        assert_eq!(
            tier(Some(9.8), Some(0.04), false),
            PriorityTier::MediumTheoretical
        );
        assert_eq!(tier(None, Some(0.2), false), PriorityTier::HighProbable);
        assert_eq!(
            action(PriorityTier::CriticalArmed, true),
            RecommendedAction::P0Kev24h
        );
    }

    #[test]
    fn unknown_stays_unknown_in_the_summary() {
        let row = |id, epss: Option<f64>, kev| RankedRow {
            id,
            kind: "dependency".into(),
            identifier: Some(format!("CVE-2024-000{id}")),
            description: None,
            package_name: None,
            severity: None,
            cvss: None,
            epss,
            kev,
            repository_id: Some(1),
            container_id: None,
            target_name: None,
        };
        let mut intel = std::collections::HashMap::new();
        intel.insert(
            "cve-2024-0002".to_owned(),
            ThreatIntelRecord::of(
                None,
                Some(KnownScore {
                    cve_id: "CVE-2024-0002".into(),
                    score: 0.3,
                    percentile: 0.9,
                }),
                true,
            )
            .expect("record"),
        );
        let summary = FleetSummary::of(
            vec![
                row(1, None, false),
                row(2, None, false),
                row(3, Some(0.1), true),
            ],
            &intel,
        );
        assert_eq!(summary.total_vulnerabilities, 3);
        assert_eq!(summary.active_kev_count, 1);
        assert_eq!(summary.high_epss_count, 1);
        assert_eq!(summary.average_fleet_epss, 0.2);
        assert_eq!(summary.top_priorities[0].issue_id, 3);
        let first = summary
            .top_priorities
            .iter()
            .find(|p| p.issue_id == 1)
            .expect("1");
        assert_eq!((first.epss_score, first.epss_percentile), (None, None));
        assert_eq!(first.title, "Vulnerability 1");
        assert_eq!(first.target_name, "target-1");
    }

    #[test]
    fn the_sentences_are_javas() {
        let mut status = ThreatIntelStatus::never();
        status.status = FeedState::Failed;
        status.last_error = Some("boom".into());
        assert_eq!(
            describe_kev(&status, Origin::EpssScreen),
            "CISA KEV catalogue synchronization from the EPSS screen failed: boom (catalogue in use kept, KEV=0)"
        );
        assert_eq!(
            describe_epss(
                &EpssOutcome::Busy,
                &EpssFeedStatus::never(),
                Origin::Schedule
            ),
            "EPSS scores synchronization from the maintenance schedule not run: another one is in progress (scores in \
             use: none)"
        );
        assert_eq!(truncated(&"x".repeat(600)).chars().count(), 500);
        assert_eq!(FeedState::of_stored(Some("WHAT")), FeedState::Failed);
    }
}
