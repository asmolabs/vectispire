import { expect, test } from '@playwright/test';
import { navigate, signIn } from '../support/session';

/**
 * The evidence screens on the browser build, against what `scripts/test-browser.sh` seeds: the repository
 * `checkout`, a completed scan of it with no SBOM, and two verdicts of the gate on it — a refusal and a pass.
 * The bootstrap administrator is the platform's superuser: a security lead, who draws the scope.
 *
 * One case, one sign-in, four steps: the suite signs in with eight backup codes in all, shared by every file.
 */
const SCAN = process.env['VECTISPIRE_E2E_SCAN'] ?? '';

test('the evidence screens', async ({ page }) => {
    await signIn(page);

    /** A target put in the scope and taken out again, each change said and read back from the server's answer. */
    await test.step('the certified scope takes a repository in and out', async () => {
        await navigate(page, '/certified-scope');
        await expect(page.getByRole('heading', { level: 1, name: 'Certified scope' })).toBeVisible();
        // Nothing declared in the settings: no percentage, the reason said.
        await expect(page.getByText('Nobody has said how many assets the scope covers')).toBeVisible();
        const checkout = page.getByRole('checkbox', { name: 'checkout' });
        await expect(checkout).not.toBeChecked();
        await checkout.click();
        await expect(page.getByRole('status').filter({ hasText: 'checkout is now in the scope.' })).toBeAttached();
        await expect(checkout).toBeChecked();
        await expect(page.locator('dl.scan-figures div', { hasText: 'targets in scope' }).locator('dd')).toHaveText('1');

        // Read again from the server: the change was stored, not only drawn.
        await navigate(page, '/');
        await navigate(page, '/certified-scope');
        const again = page.getByRole('checkbox', { name: 'checkout' });
        await expect(again).toBeChecked();
        await again.click();
        await expect(page.getByRole('status').filter({ hasText: 'checkout is no longer in the scope.' })).toBeAttached();
        await expect(again).not.toBeChecked();
    });

    /** Both verdicts, what each examined, and the filter an auditor opens: the pass leaves, the refusal stays. */
    await test.step('the verdict register shows the refusal and filters to refusals only', async () => {
        await navigate(page, '/gate-verdicts');
        await expect(page.getByRole('heading', { level: 1, name: 'Verdict register' })).toBeVisible();
        const rows = page.locator('table tbody tr');
        await expect(rows).toHaveCount(2);
        await expect(rows.nth(0)).toContainText('passed');
        await expect(rows.nth(0)).toContainText('nothing to judge');
        await expect(rows.nth(1)).toContainText('refused');
        await expect(rows.nth(1)).toContainText('2 in violation');
        await expect(rows.nth(1)).toContainText('relaxation requested, refused');
        await expect(page.locator('dl.scan-figures div', { hasText: 'refusal rate' }).locator('dd')).toHaveText('50 %');

        await page.getByRole('checkbox', { name: 'Refusals only' }).check();
        await expect(rows).toHaveCount(1);
        await expect(rows.first()).toContainText('refused');
        // One page holds both: no cursor, no button for a next page.
        await expect(page.getByRole('button', { name: 'Load the next page' })).toHaveCount(0);
    });

    /**
     * A scan's documents, read with the session: the CSAF offered as a file, the attestation refused with the
     * server's reason — a scan with no SBOM names no artefact — and the SBOM said absent rather than missing.
     */
    await test.step("a scan's documents download, and a refusal is said", async () => {
        expect(SCAN, 'VECTISPIRE_E2E_SCAN names the seeded scan').toMatch(/^\d+$/);
        await navigate(page, `/scans/${SCAN}`);
        const documents = page.getByRole('region', { name: 'Documents' });
        await expect(documents.getByText('This scan carries no SBOM')).toBeVisible();
        await expect(documents.getByRole('button', { name: 'Download SBOM' })).toHaveCount(0);

        await documents.getByRole('button', { name: 'CSAF advisory' }).click();
        const save = documents.getByRole('link', { name: `Save vectispire-scan-${SCAN}.csaf.json` });
        await expect(save).toBeVisible();
        await expect(save).toHaveAttribute('href', /^blob:https?:\/\//);

        await documents.getByRole('button', { name: 'in-toto attestation' }).click();
        await expect(documents.getByRole('alert')).toContainText('The download failed:');
        await expect(documents.getByRole('alert')).toContainText('recorded no SBOM');
    });

    /** The estate's advisory, and the signature check answering on an unsigned text. */
    await test.step('the compliance screen exports and checks a signature', async () => {
        await navigate(page, '/compliance');
        // The exports are a menu in the page's head: opened first.
        await page.locator('summary', { hasText: 'Exports and signatures' }).click();
        const exports = page.getByRole('region', { name: 'Exports and signatures' });
        await exports.getByRole('button', { name: 'OpenVEX advisory' }).click();
        await expect(exports.getByRole('link', { name: 'Save vectispire-aggregate-openvex.json' })).toBeVisible();
        await expect(exports.getByRole('link', { name: 'Cosign key (.pub)' })).toHaveAttribute(
            'href',
            '/api/v1/crypto/public-key.pub',
        );

        await exports.getByRole('button', { name: 'Verify the signature' }).click();
        const dialog = page.getByRole('alertdialog');
        await expect(dialog.getByText('The equivalent Cosign command:')).toBeVisible();
        await dialog.getByLabel('1. Signed document').fill('{"hello":"world"}');
        await dialog.getByLabel('2. Signature (Base64)').fill('MEUCIQDdummysignaturedummysignaturedummysignatureAAA==');
        await dialog.getByRole('button', { name: 'Check the integrity' }).click();
        // Either answer is a word on the screen, never silence: a verdict, or the server's reason.
        await expect(dialog.locator('p.error, p.warning, p.ok')).toBeVisible();
        await page.keyboard.press('Escape');
        await expect(dialog).toHaveCount(0);
    });
});
