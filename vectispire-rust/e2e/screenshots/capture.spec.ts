import { expect, test, type Locator, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { mkdirSync } from 'node:fs';
import { navigate, settled } from '../support/session';

const OUT_ROOT = '/docs-site/assets/screens';
const ACCOUNTS_FILE = '/seed-state/.screenshots-accounts.json';
const CONTEXT_FILE = '/seed-state/.seed-context.json';

async function signInAs(page: Page, account: { username: string; password: string; backupCodes: string[] }): Promise<void> {
    await page.goto('/');
    await settled(page);
    await page.getByLabel('Username').fill(account.username);
    await page.getByLabel('Password').fill(account.password);
    await page.getByRole('button', { name: 'Sign in' }).click();
    const code = account.backupCodes.shift();
    if (!code) throw new Error(`out of backup codes for ${account.username}`);
    await page.getByLabel('Authentication Code').fill(code);
    await page.getByRole('button', { name: 'Verify' }).click();
    await expect(page.locator('main#content')).toBeVisible();
    await settled(page);
    await expect(page.getByTestId('footer-build')).toBeVisible();
}

async function setTheme(page: Page, theme: 'light' | 'dark'): Promise<void> {
    const index = theme === 'light' ? 1 : 2;
    await page.locator('header.topbar div.preferences div.segmented button').nth(index).click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
    await page.waitForTimeout(100);
}

async function setLang(page: Page, lang: 'en' | 'fr'): Promise<void> {
    const current = await page.locator('html').getAttribute('lang');
    if (current !== lang) {
        await page.locator('header.topbar div.preferences > button').last().click();
        await expect(page.locator('html')).toHaveAttribute('lang', lang);
        await page.waitForTimeout(150);
    }
}

async function ready(page: Page): Promise<void> {
    await settled(page);
    await page.evaluate(async () => {
        await document.fonts.ready;
    });
    await page.mouse.move(0, 0);
    await page.evaluate(() => {
        if (document.activeElement instanceof HTMLElement) {
            document.activeElement.blur();
        }
    });
    await page.waitForTimeout(150);
}

async function snap(page: Page, lang: 'en' | 'fr', filename: string): Promise<void> {
    await ready(page);
    const dir = `${OUT_ROOT}/${lang}`;
    mkdirSync(dir, { recursive: true });
    await page.screenshot({ path: `${dir}/${filename}`, fullPage: false });
    await measureWidth(page, `${lang}/${filename}`);
}

// Every screen wider than its window, or whose list runs out of its frame, at the two laptop widths: collected, and
// refused together at the end. The French audit log ran past the right edge in every picture taken of it, and nobody
// looking at the pictures one by one had said so.
const tooWide: string[] = [];

async function measureWidth(page: Page, name: string): Promise<void> {
    for (const width of [1280, 1440]) {
        await page.setViewportSize({ width, height: 900 });
        const found = await page.evaluate(() => {
            const root = document.documentElement;
            const out: string[] = [];
            if (root.scrollWidth > root.clientWidth) out.push(`the page by ${root.scrollWidth - root.clientWidth} px`);
            for (const frame of document.querySelectorAll('main .table-scroll')) {
                const table = frame.querySelector(':scope > table');
                const past = table ? Math.round(table.getBoundingClientRect().right - frame.getBoundingClientRect().right) : 0;
                if (past > 1 && getComputedStyle(frame).overflowX === 'visible') out.push(`a list by ${past} px`);
            }
            return out;
        });
        for (const what of found) tooWide.push(`${name} at ${width} px: ${what}`);
    }
}

async function gotoAndScrollTop(page: Page, path: string): Promise<void> {
    await navigate(page, path);
    await page.evaluate(() => window.scrollTo(0, 0));
    await ready(page);
}

async function scrollElementTop(target: Locator): Promise<void> {
    await expect(target).toBeVisible();
    await target.evaluate((el) => {
        el.scrollIntoView({ behavior: 'instant', block: 'start' });
        const topbar = document.querySelector('header.topbar');
        const offset = (topbar ? topbar.getBoundingClientRect().height : 56) + 20;
        window.scrollBy(0, -offset);
    });
    await target.page().waitForTimeout(120);
}

// A target's gestures sit behind its row's menu (the ⋯ summary at the end of the line): open it, then choose.
async function rowMenu(page: Page, rowText: string, action: RegExp): Promise<void> {
    const row = page.locator('table tbody tr', { hasText: rowText }).first();
    await row.locator('details.row-menu > summary').click();
    await row.getByRole('button', { name: action }).click();
}

async function dialogShown(page: Page): Promise<Locator> {
    const dialog = page.getByRole('dialog').or(page.getByRole('alertdialog')).first();
    await expect(dialog).toBeVisible();
    return dialog;
}

async function scrollToHeading(page: Page, pattern: RegExp): Promise<void> {
    const heading = page
        .locator('main#content h2, main#content h3, main#content legend')
        .filter({ hasText: pattern })
        .first();
    await scrollElementTop(heading);
}

test('capture all Rust UI screenshots in EN and FR', async ({ browser }) => {
    const accounts = JSON.parse(readFileSync(ACCOUNTS_FILE, 'utf8'));
    const ctx = JSON.parse(readFileSync(CONTEXT_FILE, 'utf8'));

    const checkoutRepo = ctx.repos.checkoutId;
    const checkoutProject = ctx.projects.checkoutId;
    const mainIssue = 5001;
    const mainScan = 1002;

    // Mock ONLY the external GitHub upstream catalogue preview so rule-catalogue-import.png is deterministic offline.
    const fakeCatalogue = {
        upstream: 'opengrep/opengrep-rules',
        commit: '9b4f21c8e3d0a7b61234567890abcdef12345678',
        licenceName: 'LGPL-2.1',
        licence: 'GNU Lesser General Public License v2.1\n\nPermission is granted to copy, distribute and modify under the terms of LGPL-2.1.',
        licence_sha256: '4c8a9d1e2b3f4a5c6d7e8f90123456789abcdef0123456789abcdef012345678',
        languages: { go: 112, java: 148, python: 194, rust: 42, typescript: 165 },
        categories: { 'A01:2021': 84, 'A02:2021': 53, 'A03:2021': 119, 'A05:2021': 71 },
        gitleaksDuplicates: 202,
        auditRules: { go: 38, java: 54, python: 72, rust: 14, typescript: 61 },
        lowConfidenceRules: { go: 22, java: 31, python: 44, rust: 9, typescript: 37 },
    };

    // -------------------------------------------------------------------------
    // Session 1: admin (SUPERUSER) — all platform, overview, estate, compliance,
    // configuration, administration, and account screens.
    // -------------------------------------------------------------------------
    const adminCtx = await browser.newContext({
        viewport: { width: 1440, height: 900 },
        deviceScaleFactor: 1,
        reducedMotion: 'reduce',
    });
    const page = await adminCtx.newPage();
    await page.route('**/api/v1/rule-sets/catalogue', async (route) => {
        if (route.request().method() === 'GET') {
            await route.fulfill({
                status: 200,
                contentType: 'application/json',
                body: JSON.stringify(fakeCatalogue),
            });
        } else {
            await route.continue();
        }
    });
    await signInAs(page, accounts.admin);

    for (const lang of ['en', 'fr'] as const) {
        await setLang(page, lang);
        await setTheme(page, 'light');

        // 1. Overview
        await gotoAndScrollTop(page, '/');
        await snap(page, lang, 'dashboard.png');
        await setTheme(page, 'dark');
        await snap(page, lang, 'dashboard-dark.png');
        await setTheme(page, 'light');

        await scrollToHeading(page, /Failing targets|Cibles en échec|Scorecards|Notes de posture/i);
        await snap(page, lang, 'dashboard-portfolio.png');

        await gotoAndScrollTop(page, '/security');
        await snap(page, lang, 'security-overview.png');

        await gotoAndScrollTop(page, '/quality');
        await snap(page, lang, 'code-quality.png');

        await gotoAndScrollTop(page, '/remediation');
        await snap(page, lang, 'remediation-plan.png');
        await scrollToHeading(page, /Remediation time|Délai de remédiation/i);
        await snap(page, lang, 'remediation-times.png');

        await gotoAndScrollTop(page, '/posture');
        await snap(page, lang, 'posture.png');

        await gotoAndScrollTop(page, '/scorecards');
        await snap(page, lang, 'scorecards.png');

        // 2. Findings (admin read views; lead handles /approvals, /issues, /issues/:id, /triage-rules)
        await gotoAndScrollTop(page, '/exceptions');
        await snap(page, lang, 'exceptions.png');

        await gotoAndScrollTop(page, '/history');
        await snap(page, lang, 'triage-history.png');

        await gotoAndScrollTop(page, `/history/${checkoutRepo}`);
        await snap(page, lang, 'history.png');

        await gotoAndScrollTop(page, '/threat-intel');
        await snap(page, lang, 'epss.png');

        await gotoAndScrollTop(page, '/blast-radius');
        await snap(page, lang, 'blast-radius.png');

        await gotoAndScrollTop(page, '/attack-surface');
        await snap(page, lang, 'attack-surface.png');

        await gotoAndScrollTop(page, '/attack-paths');
        await snap(page, lang, 'attack-paths.png');

        await gotoAndScrollTop(page, '/notifications');
        await snap(page, lang, 'notifications.png');

        // 3. Estate
        await gotoAndScrollTop(page, '/repositories');
        await snap(page, lang, 'repositories.png');

        // Repository edit form (HTTPS token selector), in a dialog from the row's menu
        await rowMenu(page, 'checkout-api', /^(Edit|Modifier) /);
        await dialogShown(page);
        await ready(page);
        await snap(page, lang, 'repository-form.png');
        await page.keyboard.press('Escape');

        // A repository's imports are a page of their own
        await gotoAndScrollTop(page, `/repositories/${checkoutRepo}/imports`);
        await snap(page, lang, 'repository-imports.png');

        await gotoAndScrollTop(page, `/repositories/${checkoutRepo}/apis`);
        await snap(page, lang, 'repository-apis.png');

        await gotoAndScrollTop(page, `/repositories/${checkoutRepo}/owasp`);
        await snap(page, lang, 'repository-owasp.png');

        await gotoAndScrollTop(page, '/containers');
        await snap(page, lang, 'containers.png');
        await rowMenu(page, 'checkout-api', /^(Latest SBOM of|Dernier SBOM de) /);
        await dialogShown(page);
        await ready(page);
        await snap(page, lang, 'container-sbom.png');
        await page.keyboard.press('Escape');

        await gotoAndScrollTop(page, '/solutions');
        await snap(page, lang, 'solutions.png');

        await gotoAndScrollTop(page, '/scans');
        await snap(page, lang, 'scans.png');

        // Inventory search + SBOM comparison
        await gotoAndScrollTop(page, '/inventory');
        const invForm = page.locator('main#content form').first();
        await invForm.locator('input').first().fill('jackson-databind');
        await invForm.locator('button[type="submit"]').click();
        await ready(page);
        await snap(page, lang, 'inventory.png');

        await scrollToHeading(page, /Compare two scans|Comparer deux analyses/i);
        // The repository is chosen by its name when the estate lists them, typed as a number otherwise.
        const diffBox = page.locator('main#content section.inventory-diff div.search-bar').first();
        if (await diffBox.locator('select').count()) {
            await diffBox.locator('select').selectOption(String(checkoutRepo));
        } else {
            await diffBox.locator('input').fill(String(checkoutRepo));
        }
        await page.getByRole('button', { name: /Compare the newest two|Comparer les deux dernières/i }).click();
        await ready(page);
        await scrollToHeading(page, /Compare two scans|Comparer deux analyses/i);
        await snap(page, lang, 'sbom-comparison.png');

        await gotoAndScrollTop(page, '/queue');
        await snap(page, lang, 'scan-queue.png');

        // 4. Compliance
        await gotoAndScrollTop(page, '/compliance');
        await snap(page, lang, 'compliance.png');

        await gotoAndScrollTop(page, '/owasp');
        await snap(page, lang, 'owasp-coverage.png');

        await gotoAndScrollTop(page, '/scan-coverage');
        await snap(page, lang, 'scan-coverage.png');

        await gotoAndScrollTop(page, '/certified-scope');
        await snap(page, lang, 'certified-scope.png');

        await gotoAndScrollTop(page, '/gate-verdicts');
        await snap(page, lang, 'gate-verdicts.png');

        await gotoAndScrollTop(page, '/compliance/soa');
        await snap(page, lang, 'statement-of-applicability.png');

        await gotoAndScrollTop(page, '/compliance/history');
        await snap(page, lang, 'compliance-progress.png');

        await gotoAndScrollTop(page, '/gate-policies');
        await snap(page, lang, 'gate-policies.png');

        await gotoAndScrollTop(page, '/checklist-templates');
        await snap(page, lang, 'checklist-templates.png');

        await gotoAndScrollTop(page, '/audit-log');
        await snap(page, lang, 'audit-log.png');

        // 5. Configuration
        await gotoAndScrollTop(page, '/settings');
        await snap(page, lang, 'settings.png');
        // One section at a time, each named in the address.
        await gotoAndScrollTop(page, '/settings?section=tickets');
        await snap(page, lang, 'settings-tickets.png');
        await gotoAndScrollTop(page, '/settings?section=credentials');
        await snap(page, lang, 'settings-ticket-token.png');

        await gotoAndScrollTop(page, '/integrations');
        await snap(page, lang, 'integrations.png');

        await gotoAndScrollTop(page, '/plugins');
        await snap(page, lang, 'plugins.png');
        await scrollToHeading(page, /Report plugins|Plugins de rapport/i);
        await snap(page, lang, 'report-plugins.png');

        await gotoAndScrollTop(page, '/licenses');
        await snap(page, lang, 'licenses.png');

        await gotoAndScrollTop(page, '/rule-sets');
        await snap(page, lang, 'rule-sets.png');
        await scrollToHeading(page, /Import the upstream catalogue|Importer le catalogue amont/i);
        await page.getByRole('button', { name: /Read the catalogue|Lire le catalogue/i }).click();
        await ready(page);
        await page.locator('main#content fieldset input[type="checkbox"]').first().check();
        await scrollToHeading(page, /Import the upstream catalogue|Importer le catalogue amont/i);
        await snap(page, lang, 'rule-catalogue-import.png');

        await gotoAndScrollTop(page, '/sarif-sources');
        await snap(page, lang, 'sarif-sources.png');

        await gotoAndScrollTop(page, '/siem');
        await snap(page, lang, 'settings-siem.png');

        // 6. Administration
        await gotoAndScrollTop(page, '/users');
        await snap(page, lang, 'users.png');

        await gotoAndScrollTop(page, '/teams');
        await snap(page, lang, 'teams.png');

        await gotoAndScrollTop(page, '/api-keys');
        await snap(page, lang, 'api-keys.png');

        await gotoAndScrollTop(page, '/agents');
        await snap(page, lang, 'agents.png');

        await gotoAndScrollTop(page, '/credentials');
        await snap(page, lang, 'ssh-keys.png');
        await scrollToHeading(page, /HTTPS tokens|Jetons HTTPS/i);
        await snap(page, lang, 'git-tokens.png');

        await gotoAndScrollTop(page, '/forge-connections');
        await snap(page, lang, 'forge-connections.png');
        await page
            .locator('table tbody tr', { hasText: 'Internal GitLab' })
            .getByRole('button', { name: /^(Import|Importer)$/i })
            .click();
        await ready(page);
        await scrollToHeading(page, /Select repositories|Sélectionner les dépôts/i);
        await snap(page, lang, 'forge-discovery.png');
        const candTable = page.locator('main#content section.import table').first();
        await scrollElementTop(candTable);
        await snap(page, lang, 'forge-selection.png');
        const previewBtn = page.getByRole('button', { name: /Preview the import|Prévisualiser l'import/i });
        await previewBtn.click();
        await ready(page);
        const previewBox = page.locator('main#content section.import .preview');
        await scrollElementTop(previewBox);
        await snap(page, lang, 'forge-import.png');

        // 7. Account & sessions
        await gotoAndScrollTop(page, '/account');
        await snap(page, lang, 'account.png');

        await gotoAndScrollTop(page, '/account/sessions');
        await snap(page, lang, 'sessions.png');
    }
    await adminCtx.close();

    // -------------------------------------------------------------------------
    // Session 2: lead (ADMIN) — triage, four-eyes approvals, project detail,
    // project reports, and project checklist (where practitioner buttons appear).
    // -------------------------------------------------------------------------
    const leadCtx = await browser.newContext({
        viewport: { width: 1440, height: 900 },
        deviceScaleFactor: 1,
        reducedMotion: 'reduce',
    });
    const leadPage = await leadCtx.newPage();
    await signInAs(leadPage, accounts.lead);

    for (const lang of ['en', 'fr'] as const) {
        await setLang(leadPage, lang);
        await setTheme(leadPage, 'light');

        await gotoAndScrollTop(leadPage, '/issues');
        await snap(leadPage, lang, 'issues.png');
        await setTheme(leadPage, 'dark');
        await snap(leadPage, lang, 'issues-dark.png');
        await setTheme(leadPage, 'light');

        await gotoAndScrollTop(leadPage, `/issues/${mainIssue}`);
        await snap(leadPage, lang, 'issue-detail.png');
        await setTheme(leadPage, 'dark');
        await snap(leadPage, lang, 'issue-detail-dark.png');
        await setTheme(leadPage, 'light');

        // The administrator's own account governs the platform and is refused the evidence: its page has no such card.
        await gotoAndScrollTop(leadPage, `/scans/${mainScan}`);
        await snap(leadPage, lang, 'scan-detail.png');
        await setTheme(leadPage, 'dark');
        await snap(leadPage, lang, 'scan-detail-dark.png');
        await setTheme(leadPage, 'light');
        await scrollToHeading(leadPage, /Occurrences in this scan|Occurrences dans ce scan/i);
        await snap(leadPage, lang, 'scan-detail-occurrences.png');
        await scrollToHeading(leadPage, /^(Provenance)$/);
        await snap(leadPage, lang, 'scan-provenance.png');

        await gotoAndScrollTop(leadPage, '/approvals');
        await snap(leadPage, lang, 'approvals.png');

        await gotoAndScrollTop(leadPage, '/triage-rules');
        await snap(leadPage, lang, 'triage-rules.png');

        await gotoAndScrollTop(leadPage, `/projects/${checkoutProject}`);
        await snap(leadPage, lang, 'project-detail.png');
        await scrollToHeading(leadPage, /Reports|Rapports/i);
        await snap(leadPage, lang, 'project-reports.png');

        await gotoAndScrollTop(leadPage, `/projects/${checkoutProject}/checklist`);
        await snap(leadPage, lang, 'project-checklist.png');
        await scrollToHeading(leadPage, /Contacts/i);
        await snap(leadPage, lang, 'checklist-contacts.png');
    }
    await leadCtx.close();

    expect(tooWide, 'screens wider than their window').toEqual([]);
});
