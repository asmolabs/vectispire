import { expect, test, type APIRequestContext } from '@playwright/test';
import { describe, violations } from '../support/axe';
import { administratorWithCode } from '../support/account';
import { navigate, settled } from '../support/session';

/**
 * The issue detail page in a real browser: raw scanner output (viewed, downloaded, and reserved for write
 * accounts / auditors rather than the platform governor), `JsonCopy` (copied to the clipboard, repeat copy
 * re-announced, clipboard refusal/missing-API handled without crashing), keyboard navigation, EN/FR, and
 * light/dark WCAG 2.1 AA checks.
 */
const ISSUE = process.env['VECTISPIRE_E2E_ISSUE'] ?? '';
const SCAN = process.env['VECTISPIRE_E2E_SCAN'] ?? '';

async function call(
    request: APIRequestContext,
    method: 'GET' | 'POST' | 'PUT',
    path: string,
    body?: unknown,
    token?: string,
): Promise<any> {
    const response = await request.fetch(path, {
        method,
        ...(body !== undefined ? { data: body } : {}),
        headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    const text = await response.text();
    if (!response.ok()) throw new Error(`${path}: ${response.status()} ${text}`);
    return text ? JSON.parse(text) : {};
}

async function administrator(request: APIRequestContext): Promise<string> {
    const { admin, code } = await administratorWithCode();
    const first = await call(request, 'POST', '/api/v1/auth/login', {
        username: admin.username,
        password: admin.password,
    });
    const verified = await call(request, 'POST', '/api/v1/auth/mfa/verify', { mfa_token: first.mfa_token, code });
    return verified.token;
}

test.describe('issue raw output and JsonCopy', () => {
    test('views and downloads raw scanner output, copies JSON, and handles clipboard refusal', async ({
        page,
        context,
        request,
    }) => {
        expect(ISSUE, 'VECTISPIRE_E2E_ISSUE names the seeded issue').toMatch(/^\d+$/);
        expect(SCAN, 'VECTISPIRE_E2E_SCAN names the seeded scan').toMatch(/^\d+$/);

        const pageErrors: string[] = [];
        page.on('pageerror', (err) => pageErrors.push(err.message));

        const admin = await administrator(request);
        const repos = (await call(request, 'GET', '/api/v1/repositories', undefined, admin)) as Array<{
            id: number;
            name: string;
        }>;
        const checkout = repos.find((r) => r.name === 'checkout');
        expect(checkout, 'seeded checkout repository').toBeDefined();
        const username = `evidencereader-${Date.now().toString(36)}`;
        const temporary = `Issue-${Date.now().toString(36)}-First7`;
        const password = `Issue-${Date.now().toString(36)}-Second8`;
        const account = await call(
            request,
            'POST',
            '/api/v1/users',
            { username, password: temporary, role: 'USER' },
            admin,
        );
        await call(
            request,
            'PUT',
            `/api/v1/users/${account.id}/targets`,
            [{ kind: 'repository', id: checkout!.id }],
            admin,
        );
        const signedIn = await call(request, 'POST', '/api/v1/auth/login', { username, password: temporary });
        await call(
            request,
            'POST',
            '/api/v1/auth/change-password',
            { currentPassword: temporary, newPassword: password },
            signedIn.token,
        );

        await context.grantPermissions(['clipboard-read', 'clipboard-write']);
        await page.emulateMedia({ colorScheme: 'light', reducedMotion: 'reduce' });
        await page.goto('/');
        await page.getByLabel('Username').fill(username);
        await page.getByLabel('Password').fill(password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        await expect(page.locator('main#content')).toBeVisible();
        await settled(page);

        await navigate(page, `/issues/${ISSUE}`);
        await expect(page.getByRole('heading', { level: 1, name: 'CVE-2026-0001' })).toBeVisible();

        // 1. Raw scanner output card: view inline, copy its JSON, save, hide, and download.
        const rawCard = page.getByRole('region', { name: 'Raw scanner output' });
        await expect(rawCard).toBeVisible();
        await expect(rawCard).toContainText('grype');
        await rawCard.getByRole('button', { name: 'View raw output' }).click();
        await expect(rawCard.locator('pre code')).toContainText('"CVE-2026-0001"');
        await expect(rawCard.getByRole('link', { name: `Save vectispire-scan-${SCAN}-grype.json` })).toHaveAttribute(
            'href',
            /^data:application\/octet-stream;base64,/,
        );
        await rawCard.getByRole('button', { name: 'Hide raw output' }).click();
        await expect(rawCard.locator('pre code')).toHaveCount(0);
        await rawCard.getByRole('button', { name: 'Download raw output' }).click();
        await expect(rawCard.getByRole('link', { name: `Save vectispire-scan-${SCAN}-grype.json` })).toBeVisible();

        // 2. All the data (JSON) + JsonCopy via keyboard: live region present before copy, successful copy,
        //    repeat copy re-announces, and clipboard refusal/undefined does not crash.
        const details = page.locator('details.raw');
        const summary = details.locator('summary');
        await summary.focus();
        await page.keyboard.press('Enter');
        await expect(details).toHaveAttribute('open', '');

        const status = details.locator('[role="status"][aria-live="polite"]');
        await expect(status).toBeAttached();
        await expect(status).toHaveText('');

        const copyBtn = details.getByRole('button', { name: 'Copy the JSON' });
        await copyBtn.focus();
        await page.keyboard.press('Enter');
        await expect(status).toHaveText('The JSON is in the clipboard.');
        const copiedText = await page.evaluate(() => navigator.clipboard.readText());
        const parsed = JSON.parse(copiedText);
        expect(parsed.identifier).toBe('CVE-2026-0001');

        // Second click clears and re-announces.
        await copyBtn.click();
        await expect(status).toHaveText('The JSON is in the clipboard.');

        // Refused clipboard (rejecting writeText) -> warning in live region.
        await page.evaluate(() => {
            Object.defineProperty(navigator, 'clipboard', {
                configurable: true,
                value: { writeText: () => Promise.reject(new Error('denied')) },
            });
        });
        await copyBtn.click();
        await expect(status).toHaveText('The browser refused the copy: select the block and copy it.');

        // Missing clipboard (simulating insecure context where navigator.clipboard is undefined) -> no wasm panic!
        await page.evaluate(() => {
            Object.defineProperty(navigator, 'clipboard', {
                configurable: true,
                value: undefined,
            });
        });
        await copyBtn.click();
        await expect(status).toHaveText('The browser refused the copy: select the block and copy it.');
        expect(pageErrors).toEqual([]);

        // 3. Axe-core in light theme (with details.raw open), then switch to French + dark theme.
        const found = [...(await violations(page, '/issues/{id} (evidence & raw open)'))];

        await page.emulateMedia({ colorScheme: 'dark', reducedMotion: 'reduce' });
        await page.locator('.topbar button[title="Language"]').click();
        await expect(page.locator('html')).toHaveAttribute('lang', 'fr');
        await settled(page);

        await expect(page.getByRole('region', { name: 'Sortie brute du scanner' })).toBeVisible();
        await expect(details.getByRole('button', { name: 'Copier le JSON' })).toBeVisible();
        await expect(status).toHaveText('Le navigateur a refusé la copie : sélectionnez le bloc et copiez-le.');
        found.push(...(await violations(page, '[dark] /issues/{id} (fr, evidence & raw open)')));

        expect(found.map(describe), found.map(describe).join('\n')).toEqual([]);
    });
});
