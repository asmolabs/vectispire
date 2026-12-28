// The 2.0 load scenario: a 100,000-issue backlog read by people while 50 agents wait on the queue.
//
// Run by `run.sh`, which hands it `.state/prepared.json` (`prepare.py`). Three scenarios at once, for DURATION:
//
// - `agents`: AGENTS (50) virtual users, each one agent's key, each looping `GET /api/v1/agent/jobs?wait=30` —
//   the long poll the real agent makes. The queue is empty, so each poll is held thirty seconds and asks the
//   queue once a second: what fifty idle agents cost the server, and whether the people's requests feel it.
// - `people`: VUS administrators (8) with THINK seconds (1) between two clicks — the backlog's first page,
//   filtered (severity, state, type, triage, KEV, a target, a search, OWASP, overdue), a deep page, an
//   issue's detail, the dashboard and its trends.
// - `readers`: READERS (4) restricted readers — the same list through their team's `Visibility`.
// - `exports`: EXPORT_VUS (2) users exporting the monorepo — 52,000 issues, cut at MAX_EXPORTED (50,000) —
//   as CSV, the complete CSV and SARIF, one after the other.
//
// Each request is tagged with its route; the summary prints p50, p95, p99, the count and the failure rate per
// route, and the 503s the shedding answered. Under saturation those figures mix the requests served with the ones
// refused, so it prints besides the latency of the served alone (`served_ms`, 2xx) per route, and of the refusals
// (`shed_ms`, 503): what the shedding is judged on is that the first stay fast and the second come at once.
import http from 'k6/http';
import { check, sleep } from 'k6';
import { Counter, Trend } from 'k6/metrics';

const P = JSON.parse(open(__ENV.PREPARED || '/load/.state/prepared.json'));
const BASE = __ENV.BASE || 'http://host.docker.internal:3291';
const DURATION = __ENV.DURATION || '3m';
const VUS = parseInt(__ENV.VUS || '8', 10);
const READERS = parseInt(__ENV.READERS || '4', 10);
const EXPORT_VUS = parseInt(__ENV.EXPORT_VUS || '2', 10);
const AGENTS = Math.min(parseInt(__ENV.AGENTS || '50', 10), P.agents.length);
const THINK = parseFloat(__ENV.THINK || '1');

const shed = new Counter('shed_503');
const failures = new Counter('route_errors');
const served = new Trend('served_ms', true);
const refused = new Trend('shed_ms', true);

function timed(r, route) {
  if (r.status >= 200 && r.status < 300) served.add(r.timings.duration, { route });
  if (r.status === 503) {
    shed.add(1, { route });
    refused.add(r.timings.duration);
  }
}

export const ROUTES = [
  'issues_first_page', 'issues_severity', 'issues_open_critical', 'issues_type_triage', 'issues_kev',
  'issues_target', 'issues_search', 'issues_owasp', 'issues_overdue', 'issues_deep_page', 'issue_detail',
  'issues_reader', 'issues_reader_filtered', 'dashboard', 'dashboard_trends', 'export_csv',
  'export_complete_csv', 'export_sarif', 'agent_poll',
];

const scenarios = {};
if (AGENTS > 0) {
  scenarios.agents = { executor: 'constant-vus', vus: AGENTS, duration: DURATION, exec: 'agent', gracefulStop: '35s' };
}
if (VUS > 0) {
  scenarios.people = { executor: 'constant-vus', vus: VUS, duration: DURATION, exec: 'person', startTime: '5s' };
}
if (READERS > 0) {
  scenarios.readers = { executor: 'constant-vus', vus: READERS, duration: DURATION, exec: 'reader', startTime: '5s' };
}
if (EXPORT_VUS > 0) {
  scenarios.exports = {
    executor: 'constant-vus', vus: EXPORT_VUS, duration: DURATION, exec: 'exporter', startTime: '5s', gracefulStop: '120s',
  };
}

const thresholds = {};
for (const route of ROUTES) {
  // A threshold per tag is what makes k6 print the tag's own line; the bound itself is generous on purpose —
  // the targets are judged in the report, against the figures, not by a run that fails.
  thresholds[`http_req_duration{route:${route}}`] = ['max>=0'];
  thresholds[`http_req_failed{route:${route}}`] = ['rate>=0'];
  thresholds[`served_ms{route:${route}}`] = ['max>=0'];
}
thresholds.shed_ms = ['max>=0'];
export const options = {
  scenarios,
  thresholds,
  summaryTrendStats: ['p(50)', 'p(95)', 'p(99)', 'max', 'count'],
  discardResponseBodies: true,
  setupTimeout: '120s',
};

// The sessions prepare.py opened: an administrator signs in with a second factor, which k6 has no business
// computing, and a sign-in is throttled and audited — neither is what this test measures.
export function setup() {
  return { admin: P.admin_token, reader: P.reader_token };
}

function get(token, path, route, extra) {
  const params = Object.assign({ headers: { Authorization: `Bearer ${token}` }, tags: { route }, timeout: '120s' }, extra || {});
  const r = http.get(`${BASE}${path}`, params);
  timed(r, route);
  if (!check(r, { [`${route} 2xx`]: (x) => x.status >= 200 && x.status < 300 })) failures.add(1, { route });
  return r;
}

const pick = (list) => list[Math.floor(Math.random() * list.length)];
const think = () => sleep(THINK * (0.5 + Math.random()));
const SEARCHES = ['CVE-2024', 'npm-lib-01', 'injection', 'config/env', 'maven-lib-2'];
const SEVERITIES = ['critical', 'high', 'medium', 'low'];

export function agent() {
  const key = P.agents[(__VU - 1) % P.agents.length];
  const r = http.get(`${BASE}/api/v1/agent/jobs?wait=30`, {
    headers: { Authorization: `Bearer ${key}` }, tags: { route: 'agent_poll' }, timeout: '60s',
  });
  timed(r, 'agent_poll');
  if (!check(r, { 'agent_poll 204/200': (x) => x.status === 204 || x.status === 200 })) {
    failures.add(1, { route: 'agent_poll' });
    sleep(5); // as the agent backs off
  }
}

export function person(data) {
  const t = data.admin;
  const repo = pick(P.repositories);
  const steps = [
    () => get(t, '/api/v1/issues?limit=50', 'issues_first_page'),
    () => get(t, `/api/v1/issues?limit=50&severity=${pick(SEVERITIES)}`, 'issues_severity'),
    () => get(t, '/api/v1/issues?limit=50&state=open&severity=critical', 'issues_open_critical'),
    () => get(t, '/api/v1/issues?limit=50&type=vulnerability&triage_status=under_review', 'issues_type_triage'),
    () => get(t, '/api/v1/issues?limit=50&is_kev=true', 'issues_kev'),
    () => get(t, `/api/v1/issues?limit=50&repository_id=${Math.random() < 0.3 ? P.monorepo : repo}`, 'issues_target'),
    () => get(t, `/api/v1/issues?limit=50&search=${encodeURIComponent(pick(SEARCHES))}`, 'issues_search'),
    () => get(t, '/api/v1/issues?limit=50&owasp_category=A03', 'issues_owasp'),
    () => get(t, '/api/v1/issues?limit=50&overdue=true', 'issues_overdue'),
    () => get(t, `/api/v1/issues?limit=50&offset=${1000 * (1 + Math.floor(Math.random() * 90))}`, 'issues_deep_page'),
    () => get(t, `/api/v1/issues/${1 + Math.floor(Math.random() * 100000)}`, 'issue_detail'),
    () => get(t, '/api/v1/dashboard', 'dashboard'),
    () => get(t, '/api/v1/dashboard/trends', 'dashboard_trends'),
  ];
  for (const step of steps) {
    step();
    think();
  }
}

export function reader(data) {
  const t = data.reader;
  get(t, '/api/v1/issues?limit=50', 'issues_reader');
  think();
  get(t, `/api/v1/issues?limit=50&state=open&severity=${pick(SEVERITIES)}`, 'issues_reader_filtered');
  think();
  get(t, '/api/v1/dashboard', 'dashboard');
  think();
}

export function exporter(data) {
  const t = data.admin;
  const m = P.monorepo;
  get(t, `/api/v1/targets/repository/${m}/issues.csv?state=all`, 'export_csv', { timeout: '600s' });
  think();
  get(t, `/api/v1/targets/repository/${m}/issues-complete.csv`, 'export_complete_csv', { timeout: '600s' });
  think();
  get(t, `/api/v1/targets/repository/${m}/issues.sarif`, 'export_sarif', { timeout: '600s' });
  think();
}

export function handleSummary(data) {
  const rows = [];
  const pad = (s, n) => (s + ' '.repeat(n)).slice(0, n);
  const num = (v) => (v === undefined ? '-' : v.toFixed(0));
  rows.push(`${pad('route', 28)} ${pad('p50 ms', 9)} ${pad('p95 ms', 9)} ${pad('p99 ms', 9)} ${pad('max ms', 9)} ${pad('count', 7)} ${pad('failed', 8)} | served: ${pad('p50', 7)} ${pad('p95', 7)} count`);
  for (const route of ROUTES) {
    const d = data.metrics[`http_req_duration{route:${route}}`];
    const f = data.metrics[`http_req_failed{route:${route}}`];
    const v = data.metrics[`served_ms{route:${route}}`];
    if (!d || !d.values.count) continue;
    const ok = v && v.values.count ? `${pad(num(v.values['p(50)']), 7)} ${pad(num(v.values['p(95)']), 7)} ${v.values.count}` : '-';
    rows.push(`${pad(route, 28)} ${pad(num(d.values['p(50)']), 9)} ${pad(num(d.values['p(95)']), 9)} ${pad(num(d.values['p(99)']), 9)} ${pad(num(d.values.max), 9)} ${pad(String(d.values.count), 7)} ${pad(f ? (100 * f.values.rate).toFixed(1) + ' %' : '-', 8)} | served: ${ok}`);
  }
  const s = data.metrics.shed_503;
  const t = data.metrics.shed_ms;
  rows.push(`503 shed: ${s ? s.values.count : 0}` + (t && t.values.count ? `, answered in p50 ${num(t.values['p(50)'])} ms, p95 ${num(t.values['p(95)'])} ms` : ''));
  const text = rows.join('\n') + '\n';
  const out = { stdout: text };
  if (__ENV.SUMMARY_FILE) out[__ENV.SUMMARY_FILE] = JSON.stringify(data, null, 1);
  return out;
}
