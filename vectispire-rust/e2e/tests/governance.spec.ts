import { expect, test } from '@playwright/test';
import { navigate, signIn } from '../support/session';

/**
 * The gate's global policy, changed on the screen and read back from the server: the half Java's first release
 * lacked — the policies were read from the start and written by nothing, so every install ran on the built-in one.
 * The value checked after the save is the one the page reads again on a fresh visit, not the form's own.
 */
test.describe('the gate policies', () => {
    test('the global policy is changed and the stored version is read back', async ({ page }) => {
        await signIn(page);
        await navigate(page, '/gate-policies');
        // A fresh database: nothing is stored, the built-in policy applies, and the card says so.
        await expect(page.getByText('not set', { exact: true })).toBeVisible();

        await page.getByRole('button', { name: 'Edit the global policy' }).click();
        const dialog = page.getByRole('alertdialog', { name: 'Policy for the global policy' });
        await expect(dialog).toBeVisible();
        await dialog.getByLabel('Fail the build at').selectOption('medium');
        await dialog.getByRole('checkbox', { name: /Count plugin and imported findings/ }).check();
        await dialog.getByLabel('Why (kept with the version)').fill('Tightened before the audit');
        await dialog.getByRole('button', { name: 'Save' }).click();
        await expect(dialog).toHaveCount(0);
        await expect(page.locator('p.ok[role=status]')).toHaveText('Saved: the global policy, version 1.');

        // Read again from the server, on a visit of its own.
        await navigate(page, '/');
        await navigate(page, '/gate-policies');
        const global = page.locator('.card').filter({ hasText: 'Global policy' });
        await expect(global).toContainText('version 1');
        await expect(global).toContainText('Medium and above');
        await expect(global).toContainText('Plugins and imports: counted');
        await expect(global).toContainText('“Tightened before the audit”');

        // The change is in the audit log, and the log's filters narrow to it: the operation and the free search
        // travel to the server, which answers that one entry among the sign-ins of the run.
        await navigate(page, '/audit-log');
        const filters = page.getByRole('search', { name: 'Filter the audit log' });
        await filters.getByRole('combobox', { name: 'Operation' }).selectOption('GATE_POLICY_UPDATED');
        await filters.getByRole('searchbox', { name: 'Search' }).fill('global policy');
        await filters.getByRole('button', { name: 'Filter' }).click();
        const rows = page.locator('table tbody tr');
        await expect(rows).toHaveCount(1);
        // The operation is shown in words since the log reads them out (59e7a9c24); the filter still sends its code.
        await expect(rows.first()).toContainText('Gate policy changed');
        await expect(rows.first()).toContainText('fail on medium');
        await filters.getByRole('button', { name: 'Clear the filters' }).click();
        await expect(rows).not.toHaveCount(1);
    });

    test('a new override without its target is refused in the dialog', async ({ page }) => {
        await signIn(page);
        await navigate(page, '/gate-policies');
        await page.getByRole('button', { name: 'Add an override' }).click();
        const dialog = page.getByRole('alertdialog', { name: 'Policy for a new override' });
        // No target chosen: refused before the server is asked.
        await dialog.getByRole('button', { name: 'Save' }).click({ force: true });
        await expect(dialog.getByRole('alert')).toContainText('Choose the repository or container');
        await dialog.getByRole('button', { name: 'Cancel' }).click();
        await expect(dialog).toHaveCount(0);
    });
});
