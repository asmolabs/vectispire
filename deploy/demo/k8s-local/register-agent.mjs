// Declares the demonstration's agent and pins a signing key for it, as an administrator would on the Agents screen,
// then queues one real scan for it. Run by k8s-local.sh after vectispire-rust/e2e/screenshots/seed.mjs, in the same
// container, against the same /seed-state: the admin account seed.mjs enrolled for a second factor is read from it.
//
//   node register-agent.mjs --declare   writes /seed-state/agent.json: { id, token, signingKey }
//   node register-agent.mjs --scan URL  adds the repository (label k8s) and queues its scan
import { createHmac } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const BASE = process.env.VECTISPIRE_BASE_URL;
if (!BASE) throw new Error('VECTISPIRE_BASE_URL is not set');
const ACCOUNTS = '/seed-state/.screenshots-accounts.json';
const LABEL = 'k8s';

function totp(secret, step) {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    let bits = '';
    for (const c of secret.replace(/=+$/, '').toUpperCase()) bits += alphabet.indexOf(c).toString(2).padStart(5, '0');
    const key = Buffer.alloc(Math.floor(bits.length / 8));
    for (let i = 0; i < key.length; i++) key[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(step));
    const mac = createHmac('sha1', key).update(counter).digest();
    const o = mac[mac.length - 1] & 0x0f;
    return ((mac.readUInt32BE(o) & 0x7fffffff) % 1_000_000).toString().padStart(6, '0');
}

async function api(method, path, body, token) {
    const headers = {};
    if (token) headers.Authorization = `Bearer ${token}`;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const response = await fetch(new URL(path, BASE), {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await response.text();
    if (!response.ok) throw new Error(`${method} ${path} -> ${response.status}: ${text}`);
    return text ? JSON.parse(text) : {};
}

// A code of a step the server has not seen: it refuses a step already used, and seed.mjs used some.
async function signIn() {
    const accounts = JSON.parse(readFileSync(ACCOUNTS, 'utf8'));
    const admin = accounts.admin;
    let step = Math.floor(Date.now() / 30_000);
    if (admin.lastStep !== undefined && step <= admin.lastStep) {
        await new Promise((r) => setTimeout(r, (admin.lastStep + 1) * 30_000 - Date.now() + 500));
        step = Math.floor(Date.now() / 30_000);
    }
    const first = await api('POST', '/api/v1/auth/login', { username: admin.username, password: admin.password });
    if (!first.mfa_required) return first.token;
    const verified = await api('POST', '/api/v1/auth/mfa/verify', { mfa_token: first.mfa_token, code: totp(admin.secret, step) });
    admin.lastStep = step;
    writeFileSync(ACCOUNTS, JSON.stringify(accounts, null, 2), { mode: 0o600 });
    return verified.token;
}

const token = await signIn();

if (process.argv.includes('--declare')) {
    const declared = await api(
        'POST',
        '/api/v1/admin/agents',
        { name: 'k8s-demo', description: 'Scan pods in the local k3d cluster', labels: LABEL, maxConcurrent: 1 },
        token,
    );
    // Generated here and shown once: the agent's results are refused until it signs with it.
    const pinned = await api('PUT', `/api/v1/admin/agents/${declared.id}/signing-key`, { publicKey: 'generate' }, token);
    writeFileSync(
        '/seed-state/agent.json',
        JSON.stringify({ id: declared.id, token: declared.secret, signingKey: pinned.privateKey }),
        { mode: 0o600 },
    );
    console.log(`agent k8s-demo declared (${declared.id})`);
}

const scanIndex = process.argv.indexOf('--scan');
if (scanIndex >= 0) {
    const url = process.argv[scanIndex + 1];
    if (!url) throw new Error('--scan needs a repository URL');
    const repository = await api('POST', '/api/v1/repositories', { url, requiredAgentLabel: LABEL, scanManualOnly: true }, token);
    await api('POST', `/api/v1/repositories/${repository.id}/scan`, undefined, token);
    console.log(`scan of ${url} queued for the agents labelled ${LABEL}`);
}
