-- Each scan keeps a record of how its scanners ran, with their raw output (decision 0049).
--
-- **`t_scan_evidence`: one row per scan and scanner run** — the image the executor was told to start and the
-- digest its runtime resolved, the tool's version, the start, the end and the exit code, what else the run
-- depended on (`details`: the matcher's database, the rule set's digests, the secrets scanner's configuration),
-- and the output, gzip-compressed, with its SHA-256 and size. Exactly one of `raw` and `raw_absent_reason` is
-- set: an output over 16 MiB compressed, one the redaction could not read, the cataloguer's (which is
-- `t_scan.sbom`) and one the retention purge dropped keep their digest and say why the bytes are not here.
-- Beside `t_scan` rather than in it, so that every query loading a scan stays as heavy as it was, and the purge
-- empties one column of one table.
--
-- **`t_scan` gains what the scan examined**: `scanned_commit`, the commit the clone checked out, and
-- `scanned_image_digest`, the digest the pull resolved an image to — two columns rather than one holding either,
-- since a commit id and a registry digest are not one kind of value. `evidence_reported` says whether the
-- executor reported any evidence at all: false on every existing row and on a result from an agent older than the
-- record (decision 0043 §2), which a bundle states as "not reported" rather than as a scan whose scanners all
-- ran unrecorded.
--
-- Written twice, with the PostgreSQL file beside this one, since a foreign key is the engines' own (decision 0027): named
-- and separate, as MySQL 8 ignores a column-level REFERENCES (see V19, V65). The key cascades: a scan deleted takes
-- its evidence with it, whatever path deleted it.

create table t_scan_evidence (
    id ${id},
    scan_id bigint not null,
    tool varchar(32) not null,
    image_ref varchar(512) not null,
    image_digest varchar(128),
    tool_version varchar(128),
    started_at ${ts} not null,
    ended_at ${ts} not null,
    exit_code integer,
    details ${text},
    raw ${bytes},
    raw_sha256 varchar(64),
    raw_bytes bigint,
    raw_absent_reason varchar(512)
);
-- Declared before the key, so that MySQL adopts it rather than creating one of its own: the bundle, the
-- provenance route and the retention purge all ask by scan.
create index idx_scan_evidence_scan on t_scan_evidence (scan_id);
alter table t_scan_evidence add constraint fk_scan_evidence_scan
    foreign key (scan_id) references t_scan(id) on delete cascade;

alter table t_scan add scanned_commit varchar(64);
alter table t_scan add scanned_image_digest varchar(128);
alter table t_scan add evidence_reported ${bool} not null default ${false};
