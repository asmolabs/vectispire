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
 * order; a suite that needs more signs in less often.
 */
export interface Administrator {
    username: string;
    password: string;
    backupCodes: string[];
}

const here = dirname(fileURLToPath(import.meta.url));
const stateFile = join(here, '..', 'test-results', '.administrator.json');

export function saveAdministrator(admin: Administrator): void {
    mkdirSync(dirname(stateFile), { recursive: true });
    writeFileSync(stateFile, JSON.stringify(admin), { mode: 0o600 });
}

/** The next unspent backup code, struck from the file so the next case gets the one after. */
export function administratorWithCode(): { admin: Administrator; code: string } {
    const admin = JSON.parse(readFileSync(stateFile, 'utf8')) as Administrator;
    const code = admin.backupCodes.shift();
    if (!code) {
        throw new Error('every backup code is spent: the suite signs in more than eight times');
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
