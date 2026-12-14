#!/usr/bin/env python3
"""The verdict on a ZAP run of Vectispire 2 (vectispire-rust/scripts/zap-scan.sh): refuses a medium or high alert
that accepted-alerts.txt does not cover, and a run that saw too little to have an opinion.

    gate.py <alerts.json> <seen.json> <accepted-alerts.txt>

The shape is Java's (ci/zap/gate.py), carried with the same two reasons: an acceptance names a rule **and** the
paths its reason covers — so the same alert anywhere else is new —, and an alert list alone cannot tell a clean run
from a blind one, so what the scan saw is read too. Added here, for the active half: the number of attacks sent,
and each rule's outcome — a rule ZAP cut short is part of the API that was not attacked.
"""

import json
import re
import sys
from urllib.parse import urlsplit

# The floors, well under a working run's counts (printed on every run) and far above a broken one's. The first run
# whose session was revoked by the import (14/12/2026) saw the same URLs and 22 answers 2xx: the third floor is the
# one that tells them apart; the fourth, that the active scan attacked rather than starting and stopping. A working
# run, the same day: 15 interface URLs, 395 API URLs, 261 answers 2xx, 480,821 attacks.
MIN_INTERFACE_URLS = 10     # the page, its stylesheet, its loader and module, the screens' assets
MIN_API_URLS = 300          # the contract's operations, as sent
MIN_API_ANSWERED = 180      # answered 2xx, which only an accepted session gets on guarded routes
MIN_ACTIVE_REQUESTS = 250000

RISK = {'Informational': 0, 'Low': 1, 'Medium': 2, 'High': 3}


def read_accepted(path):
    accepted = []
    with open(path, encoding='utf-8') as lines:
        for number, line in enumerate(lines, 1):
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            fields = [f.strip() for f in line.split(' | ')]
            if len(fields) != 4 or not all(fields):
                sys.exit(f'{path}:{number}: expected "<plugin id> | <path regex> | <alert> | <why>", got: {line}')
            plugin, paths, alert, why = fields
            accepted.append({'line': number, 'plugin': plugin, 'paths': re.compile(paths),
                             'alert': alert, 'why': why, 'used': 0})
    return accepted


def coverage_problems(seen):
    problems, warnings = [], []
    paths = [urlsplit(u).path for u in seen.get('urls', [])]
    api = [p for p in paths if p.startswith('/api/')]
    interface = [p for p in paths if not p.startswith(('/api/', '/actuator', '/scim', '/oauth2', '/login/'))]
    statuses = seen.get('apiStatuses', {})
    answered = sum(n for code, n in statuses.items() if code.startswith('2'))
    print(f'seen: {len(interface)} interface URL(s), {len(api)} API URL(s); '
          f'API answers by status: {dict(sorted(statuses.items()))}')
    if len(interface) < MIN_INTERFACE_URLS:
        problems.append(f'the spiders saw {len(interface)} interface URL(s), fewer than {MIN_INTERFACE_URLS}')
    if len(api) < MIN_API_URLS:
        problems.append(f'the import sent {len(api)} API URL(s), fewer than {MIN_API_URLS}')
    if answered < MIN_API_ANSWERED:
        problems.append(f'{answered} API answer(s) were 2xx, fewer than {MIN_API_ANSWERED}: was the session refused?')

    rules = seen.get('activeRules')
    if rules is None:
        problems.append('the active scan left no record: it never ran, or ZAP died during it')
        return problems, warnings
    requests = seen.get('activeRequests', 0)
    print(f'active: {requests} request(s), {len(rules)} rule(s), {seen.get("activeMinutes")} min '
          f'of a {seen.get("activeBudgetMinutes")} min budget')
    if requests < MIN_ACTIVE_REQUESTS:
        problems.append(f'the active scan sent {requests} request(s), fewer than {MIN_ACTIVE_REQUESTS}')
    if seen.get('activeMinutes', 0) >= seen.get('activeBudgetMinutes', float('inf')):
        problems.append(f'the active scan reached its {seen["activeBudgetMinutes"]} min budget: the rules still '
                        'queued were never run — raise the budget or narrow the policy, in the open')
    for rule in rules:
        if rule['status'].lower() != 'complete':
            warnings.append(f'active rule {rule["id"]} ({rule["name"]}) ended "{rule["status"]}" after '
                            f'{rule["seconds"]}s and {rule["requests"]} request(s): the rest of it was not run')
    for rule, name in (seen.get('rulesMissing') or {}).items():
        warnings.append(f'active rule {rule} ({name}) is not in the pinned ZAP image: not run')
    return problems, warnings


def main(alerts_path, seen_path, accepted_path):
    with open(alerts_path, encoding='utf-8') as f:
        alerts = json.load(f)
    with open(seen_path, encoding='utf-8') as f:
        seen = json.load(f)
    accepted = read_accepted(accepted_path)
    problems, warnings = coverage_problems(seen)

    grouped = {}
    for alert in alerts:
        key = (str(alert['pluginId']), alert['alert'], RISK.get(alert['risk'], 0))
        grouped.setdefault(key, []).append(alert)
    new = []
    for (plugin, name, risk), instances in sorted(grouped.items(), key=lambda kv: (-kv[0][2], kv[0][0])):
        uncovered = []
        for instance in instances:
            path = urlsplit(instance['url']).path
            match = next((a for a in accepted if a['plugin'] == plugin and a['paths'].fullmatch(path)), None)
            if match:
                match['used'] += 1
            else:
                uncovered.append(f"{instance.get('method', '?')} {path}"
                                 + (f" [{instance['param']}]" if instance.get('param') else ''))
        label = f'[{plugin}] {name} ({["informational", "low", "medium", "high"][risk]})'
        if not uncovered:
            print(f'accepted   {label}: {len(instances)} instance(s)')
        elif risk >= 2:
            new.append((label, uncovered))
        else:
            print(f'not gated  {label}: {len(uncovered)} instance(s), e.g. {uncovered[0]}')
    for label, uncovered in new:
        problems.append(f'new alert {label} on {len(set(uncovered))} request(s):\n      '
                        + '\n      '.join(sorted(set(uncovered))[:20]))

    for a in accepted:
        if not a['used']:
            # A warning, not a failure, as in Java: what the spiders reach varies a little from run to run.
            warnings.append(f"{accepted_path}:{a['line']}: accepted [{a['plugin']}] {a['alert']} matched nothing "
                            'this run — if the alert is fixed, remove the line')
    for w in warnings:
        print(f'::warning::{w}')
    if problems:
        for p in problems:
            print(f'::error::{p}')
        print(f'\nAn alert is fixed, or accepted in {accepted_path} with its reason — never by widening a regex '
              'past the paths the reason covers.')
        return 1
    print('ZAP: no new medium or high alert, and the run saw enough to say so')
    return 0


if __name__ == '__main__':
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    sys.exit(main(*sys.argv[1:]))
