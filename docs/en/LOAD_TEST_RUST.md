# Load test of Vectispire 2: a 100,000-issue backlog and 50 waiting agents

What the Rust control plane promises under load — **response-time targets per route** — what it was
measured to do on MySQL 9.4 on 12/12/2026, and what the measurement found: a missing index, a write done
row by row, an unbounded page, and a load shedding that came too late (fixed 13/12/2026, §3.4). The harness that replays it is
[`vectispire-rust/load/`](../../vectispire-rust/load/README.md).

> **The figures come from a shared machine.** An Apple M4 (10 cores) running OrbStack, with other work —
> other sessions' builds and database containers — beside the test. They show orders of magnitude and the
> effect of a change measured minutes apart on the same machine; they are not a sizing. Run the harness on
> the hardware you size before quoting a number.

## 1. What was measured

**The estate** (`load/seed.py`, by SQL in five seconds): 300 targets — 240 repositories, 60 images —,
3 scans each, **100,000 issues** (80,259 open), one finding per issue, 34,038 triage events, 160 MB. One
repository, `monorepo`, holds 52,000 issues, past `MAX_EXPORTED` (50,000): every per-target export is
measured at its ceiling. 50 agents declared, a `USER` reader whose team is granted a tenth of the targets.

**The load** (`load/scenario.js`, k6 1.3.0), for three minutes, all at once:

| Scenario | Who | What |
|---|---|---|
| `agents` | 50 agents | `GET /api/v1/agent/jobs?wait=30` in a loop — the queue is empty, so each poll is held 30 s and asks the queue once a second |
| `people` | 8 administrators, 1 s between two clicks | the backlog's first page; filtered by severity, open critical, type and triage, KEV, a target, a search, an OWASP category, overdue; a deep page (offset 1,000 to 90,000); an issue; the dashboard and its trends |
| `readers` | 4 restricted readers | the backlog and a filtered backlog through their team's `Visibility`; the dashboard |
| `exports` | 2 users | the monorepo as CSV, complete CSV and SARIF — 50,000 issues each, one after the other |

The server is the release build, with its initial 2.0.0 baseline defaults: a pool of 16 connections, at most
1,024 requests in flight (lowered to `4 × pool` = 64 by default since §3.4).

## 2. Targets and figures

Milliseconds, measured by the client. **Before**: the code of 2.0.0 (`eaed91ded`). **After**: with the
three fixes of §3. A target is met when both its p50 and its p95 are.

| Route | Target p50 / p95 | Before p50 / p95 | After p50 / p95 | |
|---|---|---|---|---|
| `GET /issues` — first page | 50 / 300 | 319 / 682 | **36 / 252** | met |
| `GET /issues` — one filter (severity, type and triage, KEV, OWASP, overdue, search) | 150 / 500 | 352–446 / 637–872 | **122–195 / 318–590** | p50 met; p95 not for severity (590) — §4.1 |
| `GET /issues?repository_id=` | 50 / 300 | 41 / 257 | **15 / 194** | met |
| `GET /issues` — deep page (offset ≤ 90,000) | 200 / 500 | 339 / 488 | **135 / 364** | met |
| `GET /issues` — restricted reader | 100 / 400 | 101 / 419 | **48 / 256** | met |
| `GET /issues/{id}` | 50 / 300 | 17 / 191 | **11 / 187** | met |
| `GET /dashboard` | 150 / 500 | 274 / 992 (2.6 MB) | **213 / 892** (490 KB) | not met — §4.2 |
| `GET /dashboard/trends` | 150 / 400 | 153 / 348 | **130 / 264** | met |
| `issues.csv` at 50,000 | 500 / 1,000 | 255 / 491 | **226 / 468** | met |
| `issues.sarif` at 50,000 | 500 / 1,000 | 260 / 489 | **222 / 390** | met |
| `issues-complete.csv` at 50,000 | 1,000 / 2,000 | 821 / 1,195 | **647 / 935** | met |
| `GET /agent/jobs?wait=30`, 50 at once | answered by 31.5 s, no error | 30,833 / 31,371 | **30,534 / 31,065**, 0 error | met |
| any route at nominal load | no 503 | none | none | met |
| saturation (300 users, no think time) | past the bound, 503 at once; the agents and the sign-in still served | no 503, lists 10–17 s | **503 for 95 %, lists served at 2–3 s, 0 agent poll refused** (§3.4) | met |

The targets are written for this estate and this load — a large installation's backlog, a team at work —
on hardware given to the instance. The exports carry a long deadline (`VECTISPIRE_LONG_REQUEST_TIMEOUT`,
600 s); their targets are about what a person waits for, not about that bound.

## 3. What was found and fixed

### 3.1 Every backlog page sorted the whole backlog — an index was missing (V7)

The list is read most severe first, then most recently seen, then by id. Severity is text, so the order was
`order by (case i.severity when 'critical' then 0 … end)`: an expression no index can hold. The plan of the
first page:

```
-> Limit: 50 row(s)  (actual time=101..101 rows=50)
    -> Sort: (case i.severity when 'critical' then 0 … end), i.last_seen_at DESC, i.id DESC, limit input to 50 row(s) per chunk
        -> Index lookup on i using idx_issue_state_repo (state = 'open')  (actual time=0.0184..82.3 rows=80259)
```

80,259 whole rows read and sorted to keep 50, on every click, filtered or not (a severity filter read the
same 80,259 rows to find 3,217). **Fix**: migration `V7__issue_severity_rank` stores the rank as a generated
column, `t_issue.severity_rank`, and indexes `(state, severity_rank, last_seen_at desc, id desc)`; the list
and the complete exports order by it. The same page afterwards:

```
-> Limit: 50 row(s)  (actual time=0.0167..0.0864 rows=50)
    -> Index lookup on i using idx_issue_state_rank_seen (state = 'open')  (actual time=0.0164..0.0848 rows=50)
```

From 101 ms to 0.09 ms alone; a filter now walks the index in order and stops at its fiftieth match. The
column is generated, so no write path sets it — the ingest, a triage, a converted Java database. V7 applied
to the 100,000 seeded issues in 2.7 s. Held by `issues::tests::v7_ranks_severities_in_their_order`: the
migration's expression must be the one built from `Severity::ALL`, so a severity added in the domain cannot
sort in the wrong place.

### 3.2 The EPSS file re-scored the backlog one row, one commit at a time

At its first start the server read the day's EPSS file and re-scored the open backlog: **20,030 statements
`update t_issue set epss_score = ? where id = ?`**, each its own commit — some fifty seconds of writes
against the rows people were reading, every day the file changes. **Fix**: one statement per page of 500
(`update … set epss_score = case id when … end where id in (…)`, `threat_feeds::rescore_page`). The same
20,000 rows in 40 statements: 0.8 s. Held by `tests/backlog.rs`,
`the_epss_file_rescores_the_open_backlog_a_page_at_a_time` (1,203 issues over three pages: a known score
replaces, an unchanged one is neither written nor counted, an unknown CVE keeps its figure, a resolved
issue is not touched).

### 3.3 The dashboard carried every violation of every failing target

`GET /api/v1/dashboard` — every account's first screen — listed each failing target with all the
violations the gate names: 18,000 for the monorepo, **2.6 MB** per call, and the screen drew a list item per
violation. **Fix**: the first ten, in the gate's order (`DASHBOARD_VIOLATIONS`), and `violationCount`, the
total; the screen says "… and N more, on the security screen". The answer falls from 2.6 MB to 490 KB —
what is left is 299 failing targets of ten violations each (§4.2). The contract gains
`violationCount` (an added member, not a break for a client). Held by `posture::dashboard::tests` and
`tests/render_posture.rs`.

### 3.4 The load shedding came too late — and counted an idle agent as load

**What was measured on 2.0.0.** The bound was 1,024 requests in flight; the pool has 16 connections. Under
saturation (300 users with no think time, 50 agents, 6 exporters, 60 s): **356 requests in flight, no idle
connection, every list 10 to 17 s, complete CSV 55 s, and not one 503**. The bound was never reached; the
requests waited for a connection instead of being refused at once, which is what the shedding is for. Lowered to
64 by hand, the saturation was shed — **but 49 % of the agents' polls were refused too**: a long poll held its
permit for the 30 seconds it waited, so 50 idle agents occupied 50 permits of 64 and were shed with the people.

**Fix** (`pipeline::admission_of`, `pipeline::Hold`):

- the general bound follows the pool: unset, `VECTISPIRE_MAX_CONCURRENT_REQUESTS` is **four requests per pool
  connection** (64 for the default pool of 16);
- the sign-in has a bound of its own (an eighth of the general one, at least 4), so a saturated instance still lets
  people sign in, and a flood of sign-ins cannot take it;
- the agent's long poll holds **no permit while it waits**, and one of the agents' own bound (an eighth, at least 4)
  only while it looks at the queue. A look waits its turn for a permit for up to its one-second interval and is
  then skipped, never answered 503; a poll is refused on arrival only past 16 waiting polls per general permit
  (1,024). Two intermediate versions were measured and corrected on the way: holding the general bound for the
  looks still refused **83 %** of the polls arriving during the saturation (their looks queued behind the people's
  in the pool); and trying a look once against the agents' bound skipped **4,384** looks in three minutes at a
  *nominal* load, the fifty agents looking at the same instant every second;
- every refusal counts in `vectispire_http_requests_shed_total{class="general"|"sign_in"|"agent_poll"}`;
  `vectispire_agent_polls_waiting` and `vectispire_agent_poll_checks_skipped_total` say what the agents do.

**After**, 14/12/2026, same estate, same machine. The harness now separates the requests **served** (2xx) from
the ones **refused** (503) — under saturation the per-route figures mix the two.

| Saturation, 60 s | 2.0.0 (bound 1,024) | After, default bound 64 | Bound set to 32 |
|---|---|---|---|
| Lists served, p50 / p95 | 10–17 s (none refused) | **2.0–2.9 s / 2.7–4.8 s** | 1.2–1.8 s / 1.8–2.6 s |
| Issue detail served, p50 / p95 | — | 1.6 / 2.0 s | 0.8 / 1.4 s |
| Complete CSV served | 55 s | 13–15 s (9 served) | 8.6–9.4 s (8 served) |
| Answered 503 | 0 | 35,271 (95 % of the people's requests) | 66,912 (98 %) |
| A 503, measured by the client | — | p50 398 ms, p95 748 ms | p50 216 ms, p95 499 ms |
| Agents' polls refused | 49 % (at a bound of 64) | **0** of 100 | 0 of 100 |
| Agents' looks skipped | — | 517 | 2,089 (before the wait for a turn) |
| Sign-ins refused | — | 0 | 0 |

At the **nominal** load of §1 (three minutes), the fix changes nothing a person sees: **no 503, no look skipped**,
every route as in §2 — the first page 34 / 291 ms, a filter 121–237 / 337–459 ms, the dashboard 210 / 858 ms
(§4.2), the complete CSV 626 / 958 ms.

What the figures say, and what they do not. The served requests still take seconds under saturation: the pool's
sixteen connections are all busy, and a request admitted waits for one behind at most three others — the bound
shortens the queue, it cannot make the database faster. The 503s take 200 to 750 ms **at the client**: the server
answers them without touching the database, but k6's 300 users and OrbStack's port forwarding share the machine
(the health probe took 130–290 ms from the host during the same run). Two per connection (32) serves faster and
refuses more; four was kept as the default so that a burst of a few people opening screens of several requests each
is not refused at a nominal load — an operator who prefers latency to admission sets the variable.

## 4. What remains — listed, not fixed

### 4.1 The count of a filtered list reads the whole open backlog

The list answers a page and the number of issues its filters match. The page is now an index read; the
count is not: `select count(i.id) from t_issue i where i.state = ? and i.severity = ?` examines 80,259 rows
(98 ms on average under load), and so does every filter on a column outside `(state, …)` — type, triage
status, KEV, OWASP, search. It is most of what a filtered page still costs. Ways out, each a decision: an
index per frequent filter (`(state, severity)` covers the severity filter and the dashboard's backlog by
severity, 114 ms), a count bounded at 10,000 and said "10,000 or more" (a contract change), or the total
asked only when the screen shows it.

### 4.2 The dashboard evaluates the gate on the whole open backlog at every call

`select … from t_issue where state = 'open' order by id` reads every open issue (151 ms on average,
160,518 rows examined) to judge each target's policy, then the backlog by severity (114 ms) and the overdue
count (45 ms) read it again. 213 ms at the median, 892 ms at p95, for a page whose figures change only when a
scan or a triage does. A verdict kept per target and recomputed when its backlog moves would make the page a
handful of indexed reads. The failing targets are not bounded either: 299 here, 490 KB with ten violations
each — the home page could carry the worst few and count the rest, as it now does for the violations.

### 4.3 Smaller things

- **A rare filter walks a long stretch of the index.** KEV (1.5 % of vulnerabilities) reads 43,749 index
  entries to find 50 (38 ms alone); a deep page at offset 45,000 reads 45,050 (36 ms). Acceptable here;
  keyset paging would remove the second.
- **`backlogUpdatedCount` of the EPSS status reads 0** after a scheduled synchronisation that re-scored
  20,030 issues: the count is carried in the answer of a synchronisation asked by hand, not stored.
- **A filtered list of the restricted reader** names its targets in an `in (…)` list of the team's grants;
  with a team granted a few hundred targets the statement grows with it. Not measured beyond 30 targets.

## 5. Replaying it

[`vectispire-rust/load/README.md`](../../vectispire-rust/load/README.md): `env.sh up`, `app`, `seed`,
`run.sh`, `down`. About a quarter of an hour with the release build; the seed takes seconds. **It is not a CI
job**: its figures need a machine to itself, and its verdict is a reading against the targets above, not a
pass or a fail. What it found is held by ordinary tests, which CI runs. Run it before a release, and after any
change to what the backlog, the dashboard or an export reads.
