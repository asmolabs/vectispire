import type { FullConfig } from '@playwright/test';
import { saveAdministrator, stepOf, totp } from './account';

/**
 * The bootstrap administrator made usable, through the API: the forced password change, then the second
 * factor's enrolment — the screens for both are covered elsewhere (ARCHITECTURE, "Checked in a browser"); here
 * they are only the way to an account whose screens can be examined.
 */
export default async function globalSetup(config: FullConfig): Promise<void> {
    const base = config.projects[0].use.baseURL as string;
    const username = process.env['VECTISPIRE_E2E_USERNAME'] ?? 'admin';
    const first = required('VECTISPIRE_E2E_PASSWORD');
    // A new password of the run's own, the policy's length and classes; never written anywhere but the state file.
    const password = `${first}-${Date.now().toString(36)}-Wcag`;

    const call = async (path: string, body: unknown, token?: string): Promise<any> => {
        const response = await fetch(new URL(path, base), {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                ...(token ? { Authorization: `Bearer ${token}` } : {}),
            },
            body: JSON.stringify(body),
        });
        const text = await response.text();
        if (!response.ok) throw new Error(`${path}: ${response.status} ${text}`);
        return text ? JSON.parse(text) : {};
    };

    const signedIn = await call('/api/v1/auth/login', { username, password: first });
    if (signedIn.mfa_required) {
        throw new Error('the administrator already has a second factor: the suite needs a fresh database');
    }
    await call(
        '/api/v1/auth/change-password',
        { currentPassword: first, newPassword: password },
        signedIn.token,
    );
    const restricted = await call('/api/v1/auth/login', { username, password });
    const setup = await call('/api/v1/auth/mfa/setup', {}, restricted.token);
    const enrolledAt = Date.now();
    const enabled = await call(
        '/api/v1/auth/mfa/enable',
        { password, secret: setup.secret, code: totp(setup.secret, enrolledAt) },
        restricted.token,
    );
    if (!Array.isArray(enabled.backupCodes) || enabled.backupCodes.length === 0) {
        throw new Error('the enrolment answered no backup code');
    }
    saveAdministrator({
        username,
        password,
        backupCodes: enabled.backupCodes,
        secret: setup.secret,
        lastStep: stepOf(enrolledAt),
    });
}

function required(name: string): string {
    const value = process.env[name];
    if (!value) throw new Error(`${name} is not set: run the suite through scripts/test-browser.sh`);
    return value;
}
