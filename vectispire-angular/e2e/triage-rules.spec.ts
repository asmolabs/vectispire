import { test, expect, type Page } from '@playwright/test';
import { resetLoginThrottle, seedOneIssue } from './support/fixture';
import { goTo, signInAs } from './support/session';

/**
 * A standing triage rule, proposed by one person and approved by another, against the real control plane
 * (decision 0050).
 *
 * **What only a browser can say.** The rule's validation, its four-eyes and independence checks and its
 * application at ingestion are the server's, covered by `TriageRuleServiceTest` and the HTTP suite. Here: that
 * a person can write a secret rule on the form, that it reads as waiting — not in force — on the proposer's
 * screen with no way for them to approve it, and that a second account's approval turns it active and names
 * them. A secret rule takes two people whatever the four-eyes setting says, which is why this case does not
 * depend on how the campaign's database left it.
 *
 * **Not covered: a new scan's issue decided by the rule.** That needs an agent finishing a scan whose report
 * holds a matching secret; the browser suite runs no agent, and seeding the issue in SQL would skip the very
 * sync that applies the rule.
 */
test.describe('standing triage rules', () => {
    test.beforeEach(async () => {
        await resetLoginThrottle();
        // A repository the rule can cover: the seeded finding's.
        await seedOneIssue();
    });

    /** Picks an option out of an overlay, which is appended to the body rather than inline. */
    async function choose(page: Page, inputId: string, label: string): Promise<void> {
        await page.locator('p-select', { has: page.locator(`#${inputId}`) }).click();
        await page.getByRole('option', { name: label, exact: true }).click();
    }

    /** `yyyy-MM-dd`, thirty days ahead: inside the ninety a secret rule allows. */
    function inThirtyDays(): string {
        const day = new Date(Date.now() + 30 * 86_400_000);
        return day.toISOString().slice(0, 10);
    }

    test('a secret rule waits for a second person, who makes it active', async ({ page }) => {
        // Unique per run, so the rule this case wrote is the one it finds again on a database kept across runs.
        const ruleId = `e2e-generic-api-key-${Date.now()}`;

        const proposer = await signInAs(page, 'CISO');
        await goTo(page, '/triage-rules');
        await page.getByTestId('triage-rule-new').click();
        await expect(page).toHaveURL(/\/triage-rules\/new$/, { timeout: 15_000 });

        await choose(page, 'rule-type', 'Exposed secret');
        await page.locator('#rule-identifier').fill(ruleId);
        await page.locator('#rule-path').fill('src/test/**');
        await choose(page, 'rule-repository', 'seed repository');
        await choose(page, 'rule-status', 'Will not fix — risk accepted');
        await page.locator('#rule-comment').fill('Placeholders written for the tests, invented for this case.');
        await page.locator('#rule-review').fill(inThirtyDays());
        await expect(page.getByTestId('rule-secret-note')).toBeVisible();

        await page.getByTestId('rule-submit').getByRole('button').click();
        await expect(page).toHaveURL(/\/triage-rules\/\d+$/, { timeout: 15_000 });
        const rulePath = new URL(page.url()).pathname;
        const number = rulePath.split('/').pop()!;

        // **Waiting, not in force** — and its proposer, who approves triage in general, is not offered the
        // approval of their own rule.
        await expect(page.getByTestId('triage-rule-state')).toHaveText('Waiting for approval');
        await expect(page.getByTestId('triage-rule-proposed')).toContainText(proposer);
        await expect(page.getByTestId('triage-rule-approve')).toHaveCount(0);
        await expect(page.getByTestId('triage-rule-refuse')).toBeVisible();

        const approver = await signInAs(page, 'ADMIN');
        await goTo(page, '/triage-rules');
        await page.getByRole('link', { name: `Rule #${number}`, exact: true }).click();
        await expect(page).toHaveURL(new RegExp(`${rulePath}$`), { timeout: 15_000 });
        await expect(page.getByTestId('triage-rule-identifier')).toHaveText(ruleId);

        await page.getByTestId('triage-rule-approve').getByRole('button').click();
        // What the approval's answer changes, not the absence of the old state: a negative assertion holds
        // while the request is still in flight.
        await expect(page.getByTestId('triage-rule-state')).toHaveText('Active', { timeout: 15_000 });
        await expect(page.getByTestId('triage-rule-approved')).toContainText(approver);
        await expect(page.getByTestId('triage-rule-approve')).toHaveCount(0);
        await expect(page.getByTestId('triage-rule-revoke')).toBeVisible();

        // And the list says so too, under its state filter.
        await goTo(page, '/triage-rules');
        await choose(page, 'triage-rule-state', 'Active');
        await expect(page.getByRole('link', { name: `Rule #${number}`, exact: true })).toBeVisible({
            timeout: 15_000
        });
    });
});
