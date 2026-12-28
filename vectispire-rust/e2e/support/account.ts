import { createHmac } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * The administrator the suite signs in as, prepared once by `global-setup.ts`: the bootstrap account, its
 * password changed and its second factor enrolled, as an installation's first administrator does — the server
 * refuses an administrator's session anything else until then (ASVS V6.3.3).
 *
 * The cases sign in with **backup codes**, one each: a TOTP code is refused a second time inside its thirty
 * seconds (the replay), so two cases signing in within one window would fail on timing. Eight codes, spent in
 * order; past the eighth sign-in — the suites of several screens put together outgrew them — a TOTP code of a
 * window no sign-in has used yet, waited for when the last one is still current. The cases run one at a time
 * (`workers: 1`), so the file is the only bookkeeping needed.
 */
export interface Administrator {
    username: string;
    password: string;
    backupCodes: string[];
    /** The enrolled secret, for the sign-ins past the backup codes. */
    secret: string;
    /** The last thirty-second step a TOTP code was presented for: the server refuses it, or an earlier one, again. */
    lastStep: number;
}

const STEP_MS = 30_000;

const here = dirname(fileURLToPath(import.meta.url));
const stateFile = join(here, '..', 'test-results', '.administrator.json');

export function saveAdministrator(admin: Administrator): void {
    mkdirSync(dirname(stateFile), { recursive: true });
    writeFileSync(stateFile, JSON.stringify(admin), { mode: 0o600 });
}

/** The step a TOTP code of `at` belongs to. */
export function stepOf(at: number = Date.now()): number {
    return Math.floor(at / STEP_MS);
}

/**
 * The next unspent backup code, struck from the file so the next case gets the one after — or, once they are
 * spent, a TOTP code of a step after the last one presented.
 */
export async function administratorWithCode(): Promise<{ admin: Administrator; code: string }> {
    const admin = JSON.parse(readFileSync(stateFile, 'utf8')) as Administrator;
    let code = admin.backupCodes.shift();
    if (!code) {
        // A margin past the boundary: the server reads the step on its own clock, a second later.
        while (stepOf() <= admin.lastStep) {
            await new Promise((resolve) => setTimeout(resolve, (admin.lastStep + 1) * STEP_MS - Date.now() + 500));
        }
        admin.lastStep = stepOf();
        code = totp(admin.secret);
    }
    writeFileSync(stateFile, JSON.stringify(admin), { mode: 0o600 });
    return { admin, code };
}

/** RFC 6238 over RFC 4226: SHA-1, six digits, thirty seconds — what the server's `totp` enrols. */
export function totp(base32Secret: string, at: number = Date.now()): string {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    let bits = '';
    for (const char of base32Secret.replace(/=+$/, '').toUpperCase()) {
        const value = alphabet.indexOf(char);
        if (value < 0) throw new Error(`not base32: ${char}`);
        bits += value.toString(2).padStart(5, '0');
    }
    const key = Buffer.alloc(Math.floor(bits.length / 8));
    for (let i = 0; i < key.length; i++) key[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(Math.floor(at / 1000 / 30)));
    const mac = createHmac('sha1', key).update(counter).digest();
    const offset = mac[mac.length - 1] & 0x0f;
    const number = (mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
    return number.toString().padStart(6, '0');
}
