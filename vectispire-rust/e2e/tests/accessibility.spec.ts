import { expect, test, type Page } from '@playwright/test';
import { describe, exceptions, violations, type Found } from '../support/axe';
import { administratorWithCode } from '../support/account';
import { navigate, settled } from '../support/session';

/**
 * WCAG 2.1 AA on the main screens, in both themes, as axe-core sees it: the sign-in, the dashboard, the backlog,
 * an issue, the targets, the administration — and a confirmation dialog open over a screen. A violation fails
 * unless `axe-exceptions.txt` lists it with its reason, and an exception that matched nothing fails as well.
 *
 * What axe cannot see — where the focus goes, what a reader hears when a screen changes — is `keyboard.spec.ts`'s,
 * and what neither sees is in docs/{en,fr}/ACCESSIBILITY*.
 */
const ISSUE = process.env['VECTISPIRE_E2E_ISSUE'] ?? '';
const PROJECT = process.env['VECTISPIRE_E2E_PROJECT'] ?? '';
const SCAN = process.env['VECTISPIRE_E2E_SCAN'] ?? '';

const SCREENS = [
    // The dashboard, the backlog and an issue; the targets; the administration and one's own account.
    '/',
    '/issues',
    `/issues/${ISSUE}`,
    '/repositories',
    '/containers',
    '/solutions',
    `/projects/${PROJECT}`,
    '/remediation',
    // The four-eyes queue of exceptions waiting for a second person (lot I §4).
    '/approvals',
    '/owasp',
    '/attack-surface',
    '/attack-paths',
    '/scans',
    '/users',
    '/teams',
    '/api-keys',
    '/agents',
    '/credentials',
    '/settings',
    '/audit-log',
    '/account',
    // The evidence screens: the compliance exports, the certified scope, the gate's register, a scan's documents.
    '/compliance',
    '/certified-scope',
    '/gate-verdicts',
    `/scans/${SCAN}`,
    // Is the perimeter complete (lot I §2): each scanner's coverage, and the forges' inventory below it.
    '/scan-coverage',
    // Governance and administration (lot 3): the gate's policies written, the SIEM export, the trackers' webhooks,
    // the licences' release switch and the export schema.
    '/gate-policies',
    '/siem',
    '/integrations',
    '/licenses',
    '/plugins',
];

async function examine(page: Page, screen: string, found: Found[]): Promise<void> {
    found.push(...(await violations(page, screen)));
}

test.describe('accessibility', () => {
    test('the main screens meet WCAG 2.1 AA in the light and the dark theme', async ({ page }) => {
        expect(ISSUE, 'VECTISPIRE_E2E_ISSUE names the seeded issue').toMatch(/^\d+$/);
        expect(PROJECT, 'VECTISPIRE_E2E_PROJECT names the seeded project').toMatch(/^\d+$/);
        const found: Found[] = [];
        for (const scheme of ['light', 'dark'] as const) {
            await page.emulateMedia({ colorScheme: scheme, reducedMotion: 'reduce' });
            if (scheme === 'light') {
                // Signed out: the sign-in, and the second step's form after the password.
                await page.goto('/');
                await settled(page);
                await examine(page, `[${scheme}] /login`, found);
                const { admin, code } = await administratorWithCode();
                await page.getByLabel('Username').fill(admin.username);
                await page.getByLabel('Password').fill(admin.password);
                await page.getByRole('button', { name: 'Sign in' }).click();
                await expect(page.getByLabel('Authentication Code')).toBeVisible();
                await examine(page, `[${scheme}] /login (second factor)`, found);
                await page.getByLabel('Authentication Code').fill(code);
                await page.getByRole('button', { name: 'Verify' }).click();
                await expect(page.locator('main#content')).toBeVisible();
                await settled(page);
                // The footer's build line is on every screen, at the muted token's contrast: waited for here, so
                // that axe measures it rather than a footer still empty — Java's dimmed line failed 1.4.3 (098d82db9).
                await expect(page.getByTestId('footer-build')).toHaveText(/^Version \S+ · commit [0-9a-f]{12}$/);
            }
            for (const path of SCREENS) {
                await navigate(page, path);
                const shown = path
                    .replace(`/issues/${ISSUE}`, '/issues/{id}')
                    .replace(`/scans/${SCAN}`, '/scans/{id}')
                    .replace(`/projects/${PROJECT}`, '/projects/{id}');
                await examine(page, `[${scheme}] ${shown}`, found);
            }
            // A repository's tools — the pipeline snippets, the imports and the badge —, each a gesture of the row's
            // "⋯" menu, opened in its panel or on a page of its own, the list then opened again.
            for (const [tool, panel] of [
                ['CI/CD integration of checkout', 'CI/CD integration and pipeline gate — checkout'],
                ['Imports of checkout', 'Imports — checkout'],
                ['Security badge of checkout', 'README.md security badge — checkout'],
            ]) {
                await navigate(page, '/repositories');
                await page.locator('summary[aria-label="Actions on checkout"]').click();
                await page.getByRole('button', { name: tool }).click();
                await expect(
                    page.getByRole('region', { name: panel }).or(page.getByRole('heading', { name: panel })),
                ).toBeVisible();
                await settled(page);
                await examine(page, `[${scheme}] /repositories (${tool.split(' of ')[0]})`, found);
            }
            // The gate's policy form, a dialog of switches with their hints, cancelled.
            await navigate(page, '/gate-policies');
            await page.getByRole('button', { name: 'Edit the global policy' }).click();
            await expect(page.getByRole('alertdialog')).toBeVisible();
            await examine(page, `[${scheme}] /gate-policies (dialog)`, found);
            await page.keyboard.press('Escape');
            await expect(page.getByRole('alertdialog')).toHaveCount(0);
            // A question over a screen: the repositories' deletion, cancelled.
            await navigate(page, '/repositories');
            await page.locator('details.row-menu > summary').first().click();
            await page.locator('details.row-menu[open]').getByRole('button', { name: /^Delete/ }).click();
            await expect(page.getByRole('alertdialog')).toBeVisible();
            await examine(page, `[${scheme}] /repositories (dialog)`, found);
            await page.keyboard.press('Escape');
            await expect(page.getByRole('alertdialog')).toHaveCount(0);
            // The signature check over the compliance screen: three fields, two file pickers, the cosign command.
            await navigate(page, '/compliance');
            await page.locator('summary', { hasText: 'Exports and signatures' }).click();
            await page.getByRole('button', { name: 'Verify the signature' }).click();
            await expect(page.getByRole('alertdialog')).toBeVisible();
            await settled(page);
            await examine(page, `[${scheme}] /compliance (signature check)`, found);
            await page.keyboard.press('Escape');
            await expect(page.getByRole('alertdialog')).toHaveCount(0);
        }

        const accepted = exceptions();
        const used = new Set<number>();
        const refused = found.filter((f) => {
            const screen = f.screen.replace(/^\[\w+\] /, '');
            const match = accepted.find((e) => e.rule === f.rule && (e.screen === '*' || e.screen === screen));
            if (match) used.add(match.line);
            return !match;
        });
        const stale = accepted.filter((e) => !used.has(e.line));
        const report = [
            ...refused.map(describe),
            ...stale.map((e) => `axe-exceptions.txt:${e.line}: ${e.rule} ${e.screen} matched nothing — remove it`),
        ];
        expect(report, report.join('\n')).toEqual([]);
    });
});
