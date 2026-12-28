#!/usr/bin/env python3
"""Drives OWASP ZAP through its API for vectispire-rust/scripts/zap-scan.sh: passive over the interface and every
operation of the contract, then active over the API, signed in. Run inside the ZAP image.

    scan.py <target> <work dir>

Reads `<work dir>/openapi.json` (the contract, every method) and the operator's session from `<work dir>/sessions.json`,
which provision.py wrote 0600 as the image's user — read here, in the same image, never by the runner; writes
`alerts.json`, `seen.json`, `report.html`, `report.json` there. The verdict is gate.py's, not this file's: a run
that dies half-way still leaves what it saw for the gate to refuse.

**Why ZAP's API and not zap-full-scan.py.** The packaged scans run the active scan with the default policy over
everything the spider found — the interface's bundles included — with no cap the gate could read, and give a hook
no way to say which rules finished. Here the policy is this file's (`RULES`), the scan is held to a budget, and each
rule's outcome is written down: a rule cut short by its time limit is a part of the API that was not attacked, and
the gate says so rather than letting a short scan read as a clean one.
"""

import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

from zapv2 import ZAPv2

PORT = 8090

# **Never sent, by any phase.** Each would end or weaken the session the scan runs on, and everything sent after it
# would be answered 401 — a scan of the sign-in wall that reads like a clean API. Each is covered by the Rust suite
# instead (tests/sessions.rs, tests/access.rs); `DELETE /me/sessions` revokes the others, and the GET beside it shares
# its URL. **Taken out of the contract before the import**, not only excluded in ZAP: the import sends its requests
# without asking the proxy's exclusions — the first full run (14/12/2026) sent `DELETE /auth/session` there, and
# every request after it was answered 401, then 429.
NEVER_SENT = [
    r'.*/api/v1/auth/session$',
    r'.*/api/v1/auth/change-password$',
    r'.*/api/v1/auth/mfa/(setup|enable|disable|replace)$',
    r'.*/api/v1/me/sessions(/.*)?$',
    r'.*/api/v1/users/[^/]+/second-factor$',
]

# **The active policy**: the injection families an HTTP API that talks to a database, a file system, a template
# engine, a shell and outbound URLs can be hurt by, and the checks of access that ZAP can make without a model of the
# roles. Absent from it on purpose: DOM XSS (40026) drives a browser per parameter and the interface renders no
# server HTML; Log4Shell and the blind out-of-band rules need a callback server the scan's network cannot reach; the
# ASP.NET, Struts, Spring4Shell, ELMAH and `.htaccess` rules look for stacks Vectispire does not run. Bypassing 403
# (40038) and Expression Language Injection (90025) are beta and alpha rules the pinned image does not carry: the
# 403 bypass is held by the cross-account check and the Rust suite's `every_route_refuses_the_anonymous_unless_listed`.
RULES = {
    6: 'Path Traversal',
    7: 'Remote File Inclusion',
    20019: 'External Redirect',
    30001: 'Buffer Overflow',
    30002: 'Format String Error',
    40003: 'CRLF Injection',
    40008: 'Parameter Tampering',
    40009: 'Server Side Include',
    40012: 'Cross Site Scripting (Reflected)',
    40014: 'Cross Site Scripting (Persistent)',
    40016: 'Cross Site Scripting (Persistent) - Prime',
    40017: 'Cross Site Scripting (Persistent) - Spider',
    40018: 'SQL Injection',
    40019: 'SQL Injection - MySQL (Time Based)',
    40022: 'SQL Injection - PostgreSQL (Time Based)',
    40034: '.env Information Leak',
    40035: 'Hidden File Finder',
    40042: 'Spring Actuator Information Leak',
    90019: 'Server Side Code Injection',
    90020: 'Remote OS Command Injection',
    90021: 'XPath Injection',
    90023: 'XML External Entity Attack',
    90034: 'Cloud Metadata Potentially Exposed',
    90035: 'Server Side Template Injection',
    90037: 'Remote OS Command Injection (Time Based)',
}
POLICY = 'vectispire-api'
# **Path traversal at a HIGH alert threshold**, the other rules at MEDIUM. The threshold gates one check of that rule
# and no other (zap-extensions' PathTraversalScanRule, read on 14/12/2026): check 5, which puts the URL's own last
# segment in the parameter (`/projects/2/…` → `2`) and reports, at Low confidence and with no evidence, any 200
# whose body does not say "error". Every route of this API that accepts an id it already holds answers so: two runs
# raised it on four routes, moving with the fixture's ids — accepted path by path, it would have been accepted
# everywhere. Checks 1 to 4, which read a file's content in the answer (`root:.:0:0`, `[drivers]`, a directory
# listing, Tomcat's `</web-app>`) and raise at Medium confidence, run at every threshold.
THRESHOLDS = {6: 'HIGH'}

# **The budget.** A whole active scan is capped at ACTIVE_MINUTES — past it ZAP stops and the gate fails the run,
# since what is left was never attacked —, and one rule at RULE_MINUTES, past which ZAP moves on and the gate warns
# with the rule's name. Measured on 14/12/2026 on a laptop: 480,821 attacks in 14.5 minutes, every rule complete;
# the budget leaves a slower runner eight times that.
ACTIVE_MINUTES = int(os.environ.get('ZAP_ACTIVE_MINUTES', '120'))
RULE_MINUTES = int(os.environ.get('ZAP_RULE_MINUTES', '20'))
SPIDER_MINUTES = 2
THREADS = 4
# Where an injection lands: the query (1), the body — JSON included — (2) and the path's segments (16), since the
# ids of this API are in its paths. Not the headers (8): rewriting `Authorization` is a refused credential, and the
# bearer ceiling answers 429 to every request of the client past its budget — the scan would lock itself out.
INJECTABLE = 1 | 2 | 16

# **Where the session is not sent**: the routes that read another credential — the agent protocol's key, the SCIM
# token, the metrics token. A session there is a refused credential, and the bearer ceiling answers every request of
# the client 429 once its budget is spent (`Too many refused credentials from this address`), which the first run
# also reached. They are still sent, and attacked, as a stranger would: without one.
OTHER_CREDENTIALS = r'.*/(api/v1/agent/|scim/|actuator/prometheus).*'
SESSION_URLS = r'^(?!' + OTHER_CREDENTIALS + r'$).*$'


def say(text):
    print(text, flush=True)


def start_zap():
    zap_home = os.path.join(os.environ.get('HOME', '/home/zap'), '.ZAP')
    command = ['zap.sh', '-daemon', '-host', '127.0.0.1', '-port', str(PORT), '-dir', zap_home,
               '-config', 'api.disablekey=true', '-config', 'start.checkForUpdates=false',
               '-config', 'start.addonDirs=', '-silent']
    log = open('/tmp/zap-daemon.log', 'w')
    process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
    zap = ZAPv2(proxies={'http': f'http://127.0.0.1:{PORT}', 'https': f'http://127.0.0.1:{PORT}'})
    for _ in range(180):
        try:
            say(f'ZAP {zap.core.version} started')
            return zap, process
        except Exception:  # noqa: BLE001 — not listening yet
            if process.poll() is not None:
                sys.exit('ZAP exited while starting:\n' + open('/tmp/zap-daemon.log').read()[-3000:])
            time.sleep(1)
    sys.exit('ZAP did not start in three minutes')


def wait(label, done, minutes):
    deadline = time.time() + minutes * 60
    while not done():
        if time.time() > deadline:
            say(f'{label}: past {minutes} min')
            return False
        time.sleep(5)
    return True


def path_value(path, name, fixture):
    """The fixture's id for a path parameter, or None. Only targets, issues, projects and solutions: never an
    account's or a team's id, which a generated PATCH could demote — the scan's own account among them."""
    estate = fixture['estates']['bob']
    if name in ('repository_id', 'container_id'):
        return estate[name.split('_')[0]]
    if name == 'cve':
        return 'CVE-2024-3094'
    if name == 'kind' and path.startswith('/api/v1/targets/'):
        return 'repository'
    if name != 'id':
        return None
    for family, value in (('/api/v1/targets/', estate['repository']), ('/api/v1/projects/', fixture['project']),
                          ('/api/v1/solutions/', fixture.get('solution')), ('/api/v1/issues/', estate['issue'])):
        if path.startswith(family):
            return value
    if 'containers' in path.split('{')[0]:
        return estate['container']
    if 'repositories' in path.split('{')[0]:
        return estate['repository']
    return None


def real_ids(spec, work):
    """**The fixture's ids in the paths**, where ZAP would generate the parameter's name (`/repositories/id`): the
    first run's import was answered 400 two hundred times, every attack on such a route stopping at the parser. Put
    on every operation but DELETE, which keeps a generated value — the import sends each operation once, and a
    deleted fixture is a fixture the active half no longer reaches."""
    with open(os.path.join(work, 'sessions.json')) as f:
        fixture = json.load(f)
    filled = 0
    for path, operations in spec['paths'].items():
        shared = operations.get('parameters', [])
        for method, operation in operations.items():
            if method in ('parameters', 'delete') or not isinstance(operation, dict):
                continue
            for parameter in shared + operation.get('parameters', []):
                if parameter.get('in') != 'path':
                    continue
                value = path_value(path, parameter['name'], fixture)
                if value is None:
                    continue
                copy = json.loads(json.dumps(parameter))
                copy['example'] = str(value)
                copy.setdefault('schema', {})['example'] = str(value)
                copy['schema']['default'] = str(value)
                operation['parameters'] = [p for p in operation.get('parameters', []) if p.get('name') != copy['name']
                                           or p.get('in') != 'path'] + [copy]
                filled += 1
    say(f'{filled} path parameter(s) given a real id from the fixture')
    return filled


def api_statuses(zap, target):
    statuses, trace = {}, []
    total = int(zap.core.number_of_messages(baseurl=target + '/api/v1'))
    for start in range(0, total, 500):
        for message in zap.core.messages(baseurl=target + '/api/v1', start=start, count=500):
            line = message.get('responseHeader', '').split('\r\n', 1)[0].split(' ')
            code = line[1] if len(line) > 1 else '???'
            if code == '0':
                continue
            statuses[code] = statuses.get(code, 0) + 1
            trace.append([message.get('id'), code, 'authorization:' in message.get('requestHeader', '').lower(),
                          message.get('requestHeader', '').split('\r\n', 1)[0]])
    return statuses, trace


def main(target, work):
    target = target.rstrip('/')
    # The runner cannot read this file on Linux: it is the image's user's, 0600. It was read on the host once, the
    # read failed, and the scan ran with an empty session — 335 answers 401 and no alerts file — on CI only, since
    # macOS's file sharing hides ownership. Read where it was written, and refuse a session that is not there.
    with open(os.path.join(work, 'sessions.json')) as f:
        session = json.load(f)['sessions'].get('operator')
    if not session:
        sys.exit('scan.py: sessions.json holds no operator session: provisioning did not sign it in')
    zap, process = start_zap()
    seen = {'target': target}
    try:
        for regex in NEVER_SENT:
            zap.core.exclude_from_proxy(regex)
            zap.spider.exclude_from_scan(regex)
            zap.ascan.exclude_from_scan(regex)
        # The session on every request ZAP sends — the import's, the spiders', the active scan's. ZAP talks to
        # nothing else: its network is the scan's own, without a way out.
        added = zap.replacer.add_rule(description='vectispire-session', enabled='true', matchtype='REQ_HEADER',
                                      matchregex='false', matchstring='Authorization',
                                      replacement='Bearer ' + session, url=SESSION_URLS)
        if added != 'OK':
            sys.exit(f'the session rule was refused: {added}')

        # --- passive: the contract, every method, then the interface ---------------------------------------------
        with open(os.path.join(work, 'openapi.json')) as f:
            spec = json.load(f)
        never = [re.compile(r) for r in NEVER_SENT]
        spec['paths'] = {p: ops for p, ops in spec['paths'].items() if not any(n.match(target + p) for n in never)}
        seen['pathValues'] = real_ids(spec, work)
        with open(os.path.join(work, 'openapi-scan.json'), 'w') as f:
            json.dump(spec, f)
        seen['operations'] = sum(1 for ops in spec['paths'].values() for m in ops if m != 'parameters')
        say(f'{seen["operations"]} operation(s) handed to ZAP, those of {len(NEVER_SENT)} path pattern(s) left out')
        errors = zap.openapi.import_file(os.path.join(work, 'openapi-scan.json'), target)
        seen['importErrors'] = errors if isinstance(errors, list) else []
        say(f'openapi import: {len(seen["importErrors"])} operation(s) not sent')
        scan_id = zap.spider.scan(target + '/', subtreeonly=None)
        wait('spider', lambda: int(zap.spider.status(scan_id)) >= 100, SPIDER_MINUTES + 3)
        # The interface is a WebAssembly application: its screens exist only once a browser runs it.
        zap.ajaxSpider.set_option_browser_id('firefox-headless')
        zap.ajaxSpider.set_option_max_duration(SPIDER_MINUTES)
        zap.ajaxSpider.scan(target + '/')
        wait('ajax spider', lambda: zap.ajaxSpider.status == 'stopped', SPIDER_MINUTES + 3)
        wait('passive scan', lambda: int(zap.pscan.records_to_scan) == 0, 15)
        seen['urls'] = zap.core.urls(baseurl=target)
        seen['apiStatuses'], seen['trace'] = api_statuses(zap, target)
        say(f'passive: {len(seen["urls"])} URL(s), API answers {dict(sorted(seen["apiStatuses"].items()))}')

        # A session that died during the passive half would make the active half an hour of attacks on the sign-in
        # wall: asked here, directly, and the run stops with what it saw.
        request = urllib.request.Request(target + '/api/v1/auth/me', headers={'Authorization': 'Bearer ' + session})
        try:
            urllib.request.urlopen(request, timeout=30).close()
        except urllib.error.HTTPError as refused:
            sys.exit(f'the session no longer reads /auth/me after the passive half (HTTP {refused.code}): '
                     'something the import or the spiders sent ended it — leave it out (NEVER_SENT)')

        # --- active: the API, signed in -------------------------------------------------------------------------
        zap.ascan.add_scan_policy(POLICY, alertthreshold='MEDIUM', attackstrength='MEDIUM')
        zap.ascan.disable_all_scanners(scanpolicyname=POLICY)
        installed = {int(s['id']): s['name'] for s in zap.ascan.scanners(scanpolicyname=POLICY)}
        missing = {i: n for i, n in RULES.items() if i not in installed}
        zap.ascan.enable_scanners(','.join(str(i) for i in RULES if i in installed), scanpolicyname=POLICY)
        for rule, threshold in THRESHOLDS.items():
            answer = zap.ascan.set_scanner_alert_threshold(rule, threshold, scanpolicyname=POLICY)
            if answer != 'OK':
                sys.exit(f'rule {rule}: the threshold {threshold} was refused: {answer}')
        seen['thresholds'] = {str(k): v for k, v in THRESHOLDS.items()}
        seen['rulesMissing'] = missing
        for rule, name in missing.items():
            say(f'::warning::active rule {rule} ({name}) is not in this ZAP image: not run')
        zap.ascan.set_option_max_scan_duration_in_mins(ACTIVE_MINUTES)
        zap.ascan.set_option_max_rule_duration_in_mins(RULE_MINUTES)
        zap.ascan.set_option_thread_per_host(THREADS)
        zap.ascan.set_option_target_params_injectable(INJECTABLE)
        zap.ascan.set_option_inject_plugin_id_in_header('true')
        started = time.time()
        scan_id = zap.ascan.scan(target + '/api/v1', recurse='true', scanpolicyname=POLICY)
        if not str(scan_id).isdigit():
            sys.exit(f'the active scan did not start: {scan_id}')
        last = -1
        while int(zap.ascan.status(scan_id)) < 100:
            progress = int(zap.ascan.status(scan_id))
            if progress // 10 != last // 10:
                say(f'active: {progress}% after {int(time.time() - started) // 60} min')
            last = progress
            time.sleep(15)
        seen['activeMinutes'] = round((time.time() - started) / 60, 1)
        rules = []
        for host in zap.ascan.scan_progress(scan_id):
            if isinstance(host, dict):
                for process_ in host.get('HostProcess', []):
                    name, rule_id, _quality, status, millis, requests, alerts = process_['Plugin'][:7]
                    rules.append({'id': int(rule_id), 'name': name, 'status': status,
                                  'seconds': int(millis) // 1000, 'requests': int(requests), 'alerts': int(alerts)})
        seen['activeRules'] = rules
        seen['activeRequests'] = sum(r['requests'] for r in rules)
        seen['activeBudgetMinutes'] = ACTIVE_MINUTES
        for r in rules:
            say(f'  {r["id"]:>6} {r["name"][:45]:45} {r["status"]:>20} {r["seconds"]:>6}s {r["requests"]:>7} req {r["alerts"]:>4} alert(s)')
        say(f'active: {seen["activeRequests"]} request(s) in {seen["activeMinutes"]} min')

        alerts = []
        total = int(zap.alert.number_of_alerts(baseurl=target))
        for start in range(0, total, 500):
            alerts.extend(zap.alert.alerts(baseurl=target, start=start, count=500))
        with open(os.path.join(work, 'alerts.json'), 'w') as out:
            json.dump(alerts, out, indent=1)
        for template, name in (('traditional-html', 'report.html'), ('traditional-json', 'report.json')):
            zap.reports.generate(title='Vectispire 2 — OWASP ZAP', template=template, reportdir=work,
                                 reportfilename=name, display='false')
    finally:
        with open(os.path.join(work, 'seen.json'), 'w') as out:
            json.dump(seen, out, indent=1)
        try:
            zap.core.shutdown()
        except Exception:  # noqa: BLE001 — it is going away either way
            pass
        process.wait(timeout=120)


if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(*sys.argv[1:])
