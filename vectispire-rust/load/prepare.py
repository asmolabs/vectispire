#!/usr/bin/env python3
"""What only the server can make, after `seed.py`: the agents, a restricted reader, and the sessions.

- the bootstrap account made usable: its password changed (it must be, before any other action) and a TOTP
  second factor enrolled (an administrator must sign in with one) — the secret kept in `.state/`, the codes
  computed here (RFC 6238, standard library);
- `--agents` (50) agents, declared through `POST /api/v1/admin/agents` — their keys are Argon2 hashes the
  server derives, so SQL cannot write them — each saying hello once, so that its claim is served;
- a `USER` account, `load.reader`, member of a team granted one project (a tenth of the targets): the
  backlog through a `Visibility` filter, as most people read it.

Writes `.state/prepared.json` — the two sessions' bearer tokens, the agents' keys and the target ids — which
`run.sh` hands to k6. `--refresh` only signs both in again (a session expires; run.sh calls it before each
run). The scenario never signs in itself: a sign-in is throttled and audited, and the second factor's codes
are single-use per 30-second step — not what this test measures.
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import time
import urllib.error
import urllib.request


def call(base, method, path, token=None, body=None):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(base + path, data=data, method=method)
    request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            raw = response.read()
            return json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raise SystemExit(f"{method} {path}: {e.code} {e.read().decode(errors='replace')[:400]}")


def totp(secret, step):
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    return f"{(struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


class Credentials:
    """The accounts' passwords and the administrator's TOTP secret, kept in .state/ as they change."""

    def __init__(self, state):
        self.state = state
        self.path = os.path.join(state, "accounts.json")
        self.values = json.load(open(self.path)) if os.path.exists(self.path) else {}

    def __getitem__(self, key):
        return self.values.get(key)

    def __setitem__(self, key, value):
        self.values[key] = value
        with open(self.path, "w") as out:
            json.dump(self.values, out)

    def code(self, secret):
        """A code of a step not used yet: the server refuses a step it has already accepted (totp_last_step)."""
        last = self["totp_step"] or -1
        while int(time.time()) // 30 <= last:
            time.sleep(1)
        step = int(time.time()) // 30
        self["totp_step"] = step
        return totp(secret, step)


def login(base, username, password, code=None):
    answer = call(base, "POST", "/api/v1/auth/login", body={"username": username, "password": password})
    if answer.get("mfa_required") and code:
        # The password opens a challenge, the code its session.
        answer = call(base, "POST", "/api/v1/auth/mfa/verify", body={"mfa_token": answer["mfa_token"], "code": code})
    if not answer.get("token"):
        raise SystemExit(f"{username}: no session ({ {k: v for k, v in answer.items() if 'token' not in k} })")
    return answer["token"], answer.get("user") or {}


def admin_session(base, creds):
    token, user = login(base, "admin", creds["admin"], creds["totp"] and creds.code(creds["totp"]))
    if user.get("mustChangePassword"):
        changed = "Load-" + secrets.token_hex(12) + "-Aa1!"
        call(base, "POST", "/api/v1/auth/change-password", token,
             {"currentPassword": creds["admin"], "newPassword": changed})
        creds["admin"] = changed
        token, user = login(base, "admin", changed, creds["totp"] and creds.code(creds["totp"]))
    if user.get("secondFactorRequired") and not user.get("mfaEnabled"):
        setup = call(base, "POST", "/api/v1/auth/mfa/setup", token)
        call(base, "POST", "/api/v1/auth/mfa/enable", token,
             {"password": creds["admin"], "secret": setup["secret"], "code": creds.code(setup["secret"])})
        creds["totp"] = setup["secret"]
        token, _ = login(base, "admin", creds["admin"], creds.code(creds["totp"]))
    return token


def reader_session(base, creds):
    token, user = login(base, "load.reader", creds["reader"])
    if user.get("mustChangePassword"):
        changed = "Reader-" + secrets.token_hex(12) + "-Aa1!"
        call(base, "POST", "/api/v1/auth/change-password", token,
             {"currentPassword": creds["reader"], "newPassword": changed})
        creds["reader"] = changed
        token, _ = login(base, "load.reader", changed)
    return token


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", required=True)
    parser.add_argument("--state", required=True, help="the harness's .state directory")
    parser.add_argument("--agents", type=int, default=50)
    parser.add_argument("--refresh", action="store_true", help="only sign the two accounts in again")
    args = parser.parse_args()
    creds = Credentials(args.state)
    if creds["admin"] is None:
        creds["admin"] = open(os.path.join(args.state, "bootstrap_password")).read().strip()
    out_path = os.path.join(args.state, "prepared.json")

    admin = admin_session(args.base, creds)
    if args.refresh:
        prepared = json.load(open(out_path))
        prepared["admin_token"] = admin
        prepared["reader_token"] = reader_session(args.base, creds)
        json.dump(prepared, open(out_path, "w"))
        print("sessions renewed")
        return

    keys = []
    for n in range(1, args.agents + 1):
        declared = call(args.base, "POST", "/api/v1/admin/agents", admin,
                        {"name": f"load-agent-{n:02d}", "credentialsMode": "local", "maxConcurrent": 2})
        key = declared["secret"]
        call(args.base, "POST", "/api/v1/agent/hello", key, {
            "contract_version": "1", "hostname": f"load-{n:02d}", "platform": "linux/amd64",
            "version": "2.0.0-load", "scanner_engine": "docker"})
        keys.append(key)

    creds["reader"] = "Reader-" + secrets.token_hex(10) + "-Aa1!"
    created = call(args.base, "POST", "/api/v1/users", admin,
                   {"username": "load.reader", "password": creds["reader"], "role": "USER",
                    "displayName": "Load reader"})
    reader = reader_session(args.base, creds)
    team = call(args.base, "POST", "/api/v1/teams", admin, {"name": "Load team", "description": "project-03"})
    call(args.base, "PUT", f"/api/v1/teams/{team['id']}/members", admin, [created["id"]])
    call(args.base, "PUT", f"/api/v1/teams/{team['id']}/targets", admin, [{"kind": "project", "id": 3}])

    def ids(path):
        answer = call(args.base, "GET", path, admin)
        items = answer if isinstance(answer, list) else answer.get("items", answer.get("content", []))
        return [item["id"] for item in items]

    with open(out_path, "w") as out:
        json.dump({"admin_token": admin, "reader_token": reader, "agents": keys,
                   "repositories": ids("/api/v1/repositories"), "containers": ids("/api/v1/containers"),
                   "monorepo": 1}, out)
    print(f"{len(keys)} agents, the reader and the sessions written to {out_path}")


if __name__ == "__main__":
    main()
