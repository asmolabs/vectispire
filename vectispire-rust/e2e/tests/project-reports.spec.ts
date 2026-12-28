import { expect, test, type APIRequestContext } from '@playwright/test';
import { describe, violations } from '../support/axe';
import { administratorWithCode } from '../support/account';
import { navigate, settled } from '../support/session';

/**
 * A project's report, requested from its page and found among its runs, by an account that may ask for one:
 * not the suite's administrator — a superuser governs the platform and acts on nothing a project holds, so the
 * server refuses it the request — but a `USER` granted the project, made here through the API by that
 * administrator. `scripts/test-browser.sh` seeds the report plugin `Acme report`, approved and switched on for
 * `Checkout`, and starts the executor: whatever comes of the run afterwards, it is listed with its state.
 */
const PROJECT = process.env['VECTISPIRE_E2E_PROJECT'] ?? '';

async function call(
    request: APIRequestContext,
    method: 'POST' | 'PUT',
    path: string,
    body: unknown,
    token?: string,
): Promise<any> {
    const response = await request.fetch(path, {
        method,
        data: body,
        headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    const text = await response.text();
    if (!response.ok()) throw new Error(`${path}: ${response.status()} ${text}`);
    return text ? JSON.parse(text) : {};
}

/** The administrator's session through the API: the password, then one of its backup codes. */
async function administrator(request: APIRequestContext): Promise<string> {
    const { admin, code } = await administratorWithCode();
    const first = await call(request, 'POST', '/api/v1/auth/login', {
        username: admin.username,
        password: admin.password,
    });
    const verified = await call(request, 'POST', '/api/v1/auth/mfa/verify', { mfa_token: first.mfa_token, code });
    return verified.token;
}

test.describe("a project's reports", () => {
    test('a report requested from the project page is listed among its runs', async ({ page, request }) => {
        expect(PROJECT, 'VECTISPIRE_E2E_PROJECT names the seeded project').toMatch(/^\d+$/);
        const admin = await administrator(request);
        const username = 'reporter';
        const temporary = `Reporter-${Date.now().toString(36)}-First7`;
        const password = `Reporter-${Date.now().toString(36)}-Second8`;
        const account = await call(request, 'POST', '/api/v1/users', { username, password: temporary, role: 'USER' }, admin);
        await call(request, 'PUT', `/api/v1/users/${account.id}/targets`, [{ kind: 'project', id: Number(PROJECT) }], admin);
        // An account an administrator made changes its password first: done here, the screen is not the case.
        const signedIn = await call(request, 'POST', '/api/v1/auth/login', { username, password: temporary });
        await call(
            request,
            'POST',
            '/api/v1/auth/change-password',
            { currentPassword: temporary, newPassword: password },
            signedIn.token,
        );
        // A `USER` opens on the simplified view, whose project page is "My project in one page", without the reports:
        // the reports are the full page's, chosen here as the account would on the top bar.
        const again = await call(request, 'POST', '/api/v1/auth/login', { username, password });
        await call(request, 'PUT', '/api/v1/auth/me/view', { view: 'normal' }, again.token);

        await page.emulateMedia({ colorScheme: 'light', reducedMotion: 'reduce' });
        await page.goto('/');
        await page.getByLabel('Username').fill(username);
        await page.getByLabel('Password').fill(password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        await expect(page.locator('main#content')).toBeVisible();
        await settled(page);

        await navigate(page, `/projects/${PROJECT}`);
        const runs = page.locator('table.report-runs');
        await expect(page.getByText('No report requested yet.')).toBeVisible();
        await page.getByRole('button', { name: 'Request a report from Acme report' }).click();
        await expect(page.getByRole('status').filter({ hasText: 'Acme report' })).toBeVisible();
        // The run, as the server lists it: the plugin's name and a state, whichever the executor has reached.
        const row = runs.locator('tbody tr').first();
        await expect(row).toContainText('Acme report');
        await expect(row.locator('.tag')).toHaveText(/^(Waiting|Running|Produced|Failed|Refused)$/);
        // Nobody clicks: the page reads the runs again on its own, every five seconds while one is under way, until
        // the executor has claimed the run and ended it — refused (no signer) or failed (an image on `.invalid`),
        // with its reason under the state. A timer that never fired would leave the row as it was requested.
        await expect(row.locator('.tag')).toHaveText(/^(Failed|Refused)$/, { timeout: 90_000 });
        // The end said in the polite live region, which a screen reader hears without reading the table again.
        await expect(
            page.locator('.visually-hidden[aria-live="polite"]').filter({ hasText: /from Acme report: (Failed|Refused)\./ }),
        ).toHaveCount(1);
        await expect(row.locator('td').nth(1).locator('small').first()).not.toBeEmpty();

        const found = [
            ...(await violations(page, '/projects/{id} (reports)')),
        ];
        // Without motion, as the accessibility suite measures: a theme switching would be measured mid-transition.
        await page.emulateMedia({ colorScheme: 'dark', reducedMotion: 'reduce' });
        await settled(page);
        found.push(...(await violations(page, '[dark] /projects/{id} (reports)')));
        expect(found.map(describe), found.map(describe).join('\n')).toEqual([]);
    });
});
