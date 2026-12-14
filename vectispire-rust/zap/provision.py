#!/usr/bin/env python3
"""The accounts, the data and the cross-account check of the ZAP run (vectispire-rust/scripts/zap-scan.sh).

    provision.py provision <base url> <work dir>      accounts of several roles, two estates, sessions.json
    provision.py cross-account <base url> <work dir>  one account's session against another's targets
    provision.py alive <base url> <work dir>          the scanning session still reads /auth/me

Run **inside the ZAP image**, on the scan's network: its Python is the only interpreter the run needs, and the
standard library is all this uses. Passwords and sessions go to `<work dir>/sessions.json`, never to an argument
or the log.

**Why the cross-account check is here and not in ZAP.** ZAP's access-control add-on wants a context, users and an
authentication script per role, and decides "allowed" from rules written by hand for every URL — a second copy of
the authorization model that would drift from the server's. What a stranger exploits is narrower and checkable
without a model: a target granted to one account must be **indistinguishable from an absent one** to another
(AGENTS.md, the first trap: 404, never 403, never a body). So every GET route of the contract that names a
repository or an image is asked three ways: by the owner (must answer 2xx — the route is real), by the other
account on the owner's target, and by the other account on an id that exists nowhere. The last two must answer the
same status, and neither 2xx.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import struct
import sys
import time
import urllib.error
import urllib.request

# Not secrets, and they must not look like ones: the database is created and destroyed by the run.
BOOTSTRAP = ('admin', 'Zap-bootstrap-not-a-secret-1')
ROLES = {
    # username: (role, first password, chosen password)
    'operator': ('ADMIN', 'Zap-operator-first-1', 'Zap-operator-chosen-1'),
    'ciso': ('CISO', 'Zap-ciso-first-1', 'Zap-ciso-chosen-1'),
    'champion': ('SECURITY_CHAMPION', 'Zap-champion-first-1', 'Zap-champion-chosen-1'),
    'alice': ('USER', 'Zap-alice-first-1', 'Zap-alice-chosen-1'),
    'bob': ('USER', 'Zap-bob-first-1', 'Zap-bob-chosen-1'),
    'auditor': ('AUDITOR', 'Zap-auditor-first-1', 'Zap-auditor-chosen-1'),
    'audit-reader': ('AUDIT_READER', 'Zap-reader-first-1', 'Zap-reader-chosen-1'),
}
BOOTSTRAP_CHOSEN = 'Zap-bootstrap-chosen-1'
# An id no target has: the run creates a handful.
ABSENT = 987654321

# A working run's floors (printed on every run). Under them, the check saw too little to have an opinion.
MIN_ROUTES_CHECKED = 20


class Api:
    def __init__(self, base):
        self.base = base.rstrip('/')

    def call(self, method, path, token=None, body=None, content_type='application/json'):
        data = None
        headers = {'Accept': 'application/json'}
        if body is not None:
            data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
            headers['Content-Type'] = content_type
        if token:
            headers['Authorization'] = 'Bearer ' + token
        request = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=60) as answer:
                return answer.status, answer.read()
        except urllib.error.HTTPError as refused:
            return refused.code, refused.read()

    def ok(self, method, path, token=None, body=None, content_type='application/json'):
        status, raw = self.call(method, path, token, body, content_type)
        if not 200 <= status < 300:
            sys.exit(f'{method} {path}: HTTP {status} {raw[:300]!r}')
        return json.loads(raw) if raw.strip() else None


def totp(secret, uri, last):
    """RFC 6238. **A code is never presented twice** — the server refuses a replayed one — so a second code for
    the same account waits for the next step."""
    query = dict(p.split('=', 1) for p in uri.split('?', 1)[1].split('&') if '=' in p)
    period, digits = int(query.get('period', 30)), int(query.get('digits', 6))
    algorithm = {'SHA1': hashlib.sha1, 'SHA256': hashlib.sha256, 'SHA512': hashlib.sha512}[
        query.get('algorithm', 'SHA1').upper()]
    step = int(time.time()) // period
    while step <= last.get('step', -1):
        time.sleep(1)
        step = int(time.time()) // period
    last['step'] = step
    key = base64.b32decode(secret.upper() + '=' * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack('>Q', step), algorithm).digest()
    offset = mac[-1] & 0x0F
    return str((struct.unpack('>I', mac[offset:offset + 4])[0] & 0x7FFFFFFF) % 10 ** digits).zfill(digits)


def sign_in(api, username, password, factor):
    answer = api.ok('POST', '/api/v1/auth/login', body={'username': username, 'password': password})
    if answer.get('mfa_required'):
        code = totp(factor['secret'], factor['uri'], factor)
        answer = api.ok('POST', '/api/v1/auth/mfa/verify', body={'mfa_token': answer['mfa_token'], 'code': code})
    if not answer.get('token'):
        sys.exit(f'{username}: the sign-in answered no session')
    return answer['token'], answer.get('user') or {}


def first_sign_in(api, username, given, chosen):
    """As a person does it: the given password changed when the server asks, a second factor enrolled when the
    role needs one (ASVS V6.3.3), then signed in again. Returns the session and the factor."""
    factor = {}
    token, user = sign_in(api, username, given, factor)
    password = given
    if user.get('mustChangePassword'):
        api.ok('POST', '/api/v1/auth/change-password', token,
               {'currentPassword': given, 'newPassword': chosen})
        password = chosen
        # A change of password revokes the account's sessions.
        token, user = sign_in(api, username, password, factor)
    if user.get('secondFactorRequired'):
        setup = api.ok('POST', '/api/v1/auth/mfa/setup', token, {})
        factor.update(secret=setup['secret'], uri=setup['qrCodeUri'])
        api.ok('POST', '/api/v1/auth/mfa/enable', token,
               {'password': password, 'secret': factor['secret'], 'code': totp(factor['secret'], factor['uri'], factor)})
        token, user = sign_in(api, username, password, factor)
        if user.get('secondFactorRequired'):
            sys.exit(f'{username}: still asked for a second factor after enrolling one')
    return token, password, factor


def sarif(rule, path):
    return json.dumps({'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': 'Semgrep OSS', 'semanticVersion': '1.89.0'}},
                       'results': [{'ruleId': rule, 'level': 'error', 'message': {'text': 'zap-scan fixture'},
                                    'locations': [{'physicalLocation': {'artifactLocation': {'uri': path, 'uriBaseId': '%SRCROOT%'},
                                                                         'region': {'startLine': 7}}}]}]}]})


def provision(api, work):
    admin, _, _ = first_sign_in(api, BOOTSTRAP[0], BOOTSTRAP[1], BOOTSTRAP_CHOSEN)
    sessions = {'admin': admin}
    # **Four-eyes is set aside while the accounts are made, and put back before anything is scanned.** With a
    # second administrator, the creation of every approving role is filed for one who did not administer the
    # requester in the last 30 days (`approver-not-independent`) — nobody, in a database made a minute ago. The
    # rule is the Rust suite's to hold (tests/administration.rs); the scan runs with it on, as shipped.
    api.ok('PUT', '/api/v1/settings', admin, {'triage_four_eyes_required': 'false'})
    for username, (role, given, chosen) in ROLES.items():
        api.ok('POST', '/api/v1/users', admin, {
            'username': username, 'password': given, 'role': role,
            'displayName': f'ZAP {username}', 'email': f'{username}@example.org'})
        sessions[username], _, _ = first_sign_in(api, username, given, chosen)
        me = api.ok('GET', '/api/v1/auth/me', sessions[username])
        print(f'  {username} ({role}) signed in, /auth/me answered {me.get("role", role)}')
    api.ok('PUT', '/api/v1/settings', admin, {'triage_four_eyes_required': 'true'})
    accounts = api.ok('GET', '/api/v1/users?limit=500', admin)['accounts']
    ids = {a['username']: a['id'] for a in accounts}
    if not all(u in ids for u in ROLES):
        sys.exit(f'an account is missing from the listing: {sorted(ids)}')

    # Two estates, each a repository and an image, each granted to one account only.
    estates = {}
    for owner, n in (('alice', 1), ('bob', 2)):
        repo = api.ok('POST', '/api/v1/repositories', admin, {
            'name': f'zap-{owner}', 'url': f'https://example.org/zap/{owner}.git', 'branch': 'main',
            'scanManualOnly': True})['id']
        image = api.ok('POST', '/api/v1/containers', admin, {
            'imageName': f'zap/{owner}', 'tag': f'1.{n}', 'scanManualOnly': True})['id']
        api.ok('PUT', f'/api/v1/users/{ids[owner]}/targets', admin,
               [{'kind': 'repository', 'id': repo}, {'kind': 'container', 'id': image}])
        estates[owner] = {'repository': repo, 'container': image}

    # Issues on each repository, imported with an operator's integration key: the issue and scan routes then have
    # ids to be asked about.
    key = api.ok('POST', '/api/v1/api-keys', sessions['operator'],
                 {'name': 'zap-sarif', 'scopes': ['sarif_import'], 'expiresInDays': 2})
    solution = api.ok('POST', '/api/v1/solutions', admin, {'name': 'ZAP', 'description': 'zap-scan fixture'})['id']
    project = api.ok('POST', f'/api/v1/solutions/{solution}/projects', admin,
                     {'name': 'ZAP project', 'description': 'zap-scan fixture'})['id']
    api.ok('POST', '/api/v1/sarif-sources', admin, {
        'slug': 'zap-scan', 'name': 'ZAP scan', 'apiKeyId': key['key']['id'], 'projectId': project,
        'tools': ['semgrep oss'], 'kinds': ['sarif']})
    for owner, estate in estates.items():
        # The key reaches what its SARIF source's project holds, and nothing else.
        api.ok('PUT', f'/api/v1/projects/{project}/repositories/{estate["repository"]}', admin)
        api.ok('POST', f'/api/v1/repositories/{estate["repository"]}/sarif-imports', key['secret'],
               sarif('python.lang.security.audit.eval-detected', f'src/{owner}.py'), 'application/sarif+json')
        issues = api.ok('GET', f'/api/v1/issues?repository_id={estate["repository"]}&limit=50', admin)['items']
        if not issues:
            sys.exit(f'the SARIF import on {owner}\'s repository created no issue')
        estate['issue'] = issues[0]['id']
        scans = [i.get('scanId') or i.get('lastScanId') for i in issues if i.get('scanId') or i.get('lastScanId')]
        if scans:
            estate['scan'] = scans[0]
    # The partition once the fixture is written: the cross-account check runs under it.
    api.ok('PUT', '/api/v1/settings', admin, {'target_visibility': 'assigned'})
    with open(os.open(os.path.join(work, 'sessions.json'), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as out:
        json.dump({'sessions': sessions, 'estates': estates, 'project': project, 'solution': solution}, out)
    print(f'  estates: {estates}')


# The contract's path parameters this check can fill, by the route's prefix: `{id}` is the target's own id there.
FAMILIES = [
    (re.compile(r'^/api/v1/(repositories|attack-paths/repositories|history/repositories|scorecards/repositories)/\{id\}'), 'repository'),
    (re.compile(r'^/api/v1/(containers|scorecards/containers)/\{id\}'), 'container'),
    (re.compile(r'^/api/v1/issues/\{id\}'), 'issue'),
    (re.compile(r'^/api/v1/scans/\{id\}|^/api/v1/[a-z-]+/scans/\{scan_id\}'), 'scan'),
]


def fill(path, estate):
    """The route with the estate's ids in it, or None when a parameter is one this check cannot fill."""
    if path.startswith('/api/v1/targets/{kind}/{id}'):
        return [(path.replace('{kind}', kind).replace('{id}', str(estate[kind])), kind) for kind in ('repository', 'container')]
    for pattern, kind in FAMILIES:
        if pattern.match(path) and kind in estate:
            filled = path.replace('{id}', str(estate[kind])).replace('{scan_id}', str(estate[kind]))
            return None if '{' in filled else [(filled, kind)]
    return None


def cross_account(api, work):
    with open(os.path.join(work, 'sessions.json')) as f:
        state = json.load(f)
    with open(os.path.join(work, 'openapi.json')) as f:
        spec = json.load(f)
    sessions, estates = state['sessions'], state['estates']
    absent = {k: ABSENT for k in ('repository', 'container', 'issue', 'scan')}
    checked, problems, unfillable = [], [], 0
    for path, operations in sorted(spec['paths'].items()):
        if 'get' not in operations or '{' not in path:
            continue
        for owner, other in (('alice', 'bob'), ('bob', 'alice')):
            routes = fill(path, estates[owner])
            if routes is None:
                if owner == 'alice':
                    unfillable += 1
                continue
            for (url, kind), (absent_url, _) in zip(routes, fill(path, absent)):
                own, _ = api.call('GET', url, sessions[owner])
                if not 200 <= own < 300:
                    # The owner is refused too: the route needs a role a USER lacks, or more state than the
                    # fixture has. Nothing is learnt about the other account from it.
                    continue
                theirs, body = api.call('GET', url, sessions[other])
                nowhere, _ = api.call('GET', absent_url, sessions[other])
                checked.append(f'{url} ({kind}): owner {own}, {other} {theirs}, absent {nowhere}')
                if 200 <= theirs < 300:
                    problems.append(f'{other} read {owner}\'s {kind}: GET {url} answered {theirs} {body[:200]!r}')
                elif theirs != nowhere:
                    problems.append(f'{other} tells {owner}\'s {kind} from an absent one: GET {url} answered {theirs}, '
                                    f'an absent id {nowhere}')
    with open(os.path.join(work, 'cross-account.txt'), 'w') as out:
        out.write('\n'.join(checked) + '\n')
    print(f'  cross-account: {len(checked)} request(s) where the owner was answered 2xx, '
          f'{unfillable} GET route(s) with parameters this check cannot fill')
    if len(checked) < MIN_ROUTES_CHECKED:
        problems.append(f'only {len(checked)} route(s) answered their owner, fewer than {MIN_ROUTES_CHECKED}: '
                        'the fixture or the sessions are broken, and the check saw nothing')
    for problem in problems:
        print(f'::error::{problem}')
    return 1 if problems else 0


def alive(api, work):
    with open(os.path.join(work, 'sessions.json')) as f:
        token = json.load(f)['sessions'][sys.argv[4] if len(sys.argv) > 4 else 'operator']
    status, body = api.call('GET', '/api/v1/auth/me', token)
    if status != 200:
        print(f'::error::the scanning session no longer reads /auth/me (HTTP {status} {body[:200]!r}): what the '
              'scan sent after it died was answered 401, and its alerts describe the sign-in wall, not the API')
        return 1
    print('  the scanning session is still accepted on /api/v1/auth/me')
    return 0


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    command, base, work = sys.argv[1:4]
    api = Api(base)
    if command == 'provision':
        provision(api, work)
        return 0
    if command == 'cross-account':
        return cross_account(api, work)
    if command == 'alive':
        return alive(api, work)
    sys.exit(__doc__)


if __name__ == '__main__':
    sys.exit(main())
