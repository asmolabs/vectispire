import { expect, test } from '@playwright/test';
import { settled, signIn } from '../support/session';

/**
 * The backlog's filter is its address, and the figures that count issues open the list they count — Angular
 * learnt both the hard way: "8 high" on the dashboard opened every issue. Checked on the browser build against
 * the two issues `scripts/test-browser.sh` seeds: `CVE-2026-0001`, critical and actively exploited, and
 * `CVE-2026-0002`, high.
 */
test.describe('the backlog narrowed by its address', () => {
    test("the dashboard's high figure opens the high issues, and Back returns to the dashboard", async ({ page }) => {
        await signIn(page);
        await page.getByRole('link', { name: '1 — open high issues' }).click();
        await expect(page).toHaveURL(/\/issues\?severity=high&unsettled=true$/);
        await settled(page);

        // The list is the one the figure counts, and the controls say so.
        const rows = page.locator('section.issues table tbody tr');
        await expect(rows).toHaveCount(1);
        await expect(rows.first()).toContainText('CVE-2026-0002');
        await expect(page.getByRole('group', { name: 'Severity' }).getByRole('button', { name: 'High' })).toHaveAttribute(
            'aria-pressed',
            'true',
        );
        await expect(page.getByRole('checkbox', { name: /Hide settled triage/ })).toBeChecked();
        // Still the backlog's screen: its title and the menu's entry, filters aside.
        await expect(page).toHaveTitle(/^Issues — /);
        await expect(page.locator('nav#menu a.active')).toHaveText('Issues');

        // A filter changed rewrites the address in place: the KEV chip narrows to nothing high and exploited.
        await page.getByRole('button', { name: 'Actively exploited (KEV)' }).click();
        await expect(page).toHaveURL(/\/issues\?severity=high&is_kev=true&unsettled=true$/);
        await settled(page);
        await expect(rows).toHaveCount(1);
        await expect(rows.first()).toContainText('No issue matches');

        // Back returns to the page the list was opened from, not through every filter tried on the way…
        await page.goBack();
        await expect(page).toHaveURL(/\/$/);
        await settled(page);
        // …and Forward to the list as it was left.
        await page.goForward();
        await expect(page).toHaveURL(/\/issues\?severity=high&is_kev=true&unsettled=true$/);
        await settled(page);
        await expect(page.getByRole('button', { name: 'Actively exploited (KEV)' })).toHaveAttribute('aria-pressed', 'true');
    });

    test('an address the list does not understand opens it with what it does', async ({ page }) => {
        await signIn(page);
        // In the application, as a pasted link is followed: the router reads the address it is given.
        await page.evaluate(() => {
            history.pushState({}, '', '/issues?severity=extreme&repository_id=abc&type=vulnerability&open_at=2026-02-30');
            dispatchEvent(new PopStateEvent('popstate', { state: {} }));
        });
        await settled(page);
        await expect(page.locator('section.issues p.error, [role="alert"]')).toHaveCount(0);
        await expect(page.locator('section.issues table tbody tr').first()).toContainText('CVE-2026-000');
        await expect(page.getByRole('combobox', { name: 'Type', exact: true })).toHaveValue('vulnerability');
    });
});
