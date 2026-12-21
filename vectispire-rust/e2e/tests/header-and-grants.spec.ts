import { expect, test } from '@playwright/test';
import { navigate, signIn } from '../support/session';

/**
 * Two defects of the Java interface, checked on the browser build against the data `scripts/test-browser.sh`
 * seeds: the installation named `CloudSecElection`, two projects of the solution `Payments`, and an account
 * `grantee` with no grant.
 */
test.describe('the shell and the grants', () => {
    /** Java `ada2a6d3b`: the header set the name in capitals, `CLOUDSECELECTION`, there and only there. */
    test('the header shows the instance name with the case it was given', async ({ page }) => {
        await signIn(page);
        const name = page.locator('header.topbar .brand-name');
        await expect(name).toHaveText('CloudSecElection');
        // What is drawn, not only what is in the DOM: a `text-transform` would change this and not the text.
        expect(await name.evaluate((element) => (element as HTMLElement).innerText)).toBe('CloudSecElection');

        // Every control on the right of the top bar shares the same height and vertical center line.
        const boxes = await page.evaluate(() => {
            const selectors = [
                'header.topbar .segmented',
                'header.topbar .accent-toggle',
                'header.topbar .preferences > button',
                'header.topbar .user',
                // The sign-out, in the account's tools since E-3: the bar's last button is now their phone toggle.
                'header.topbar .sign-out',
            ];
            return selectors.map((sel) => {
                const el = document.querySelector(sel);
                if (!el) throw new Error(`missing topbar element: ${sel}`);
                const r = el.getBoundingClientRect();
                return { sel, height: r.height, mid: r.top + r.height / 2 };
            });
        });
        const base = boxes[0];
        for (const box of boxes) {
            expect(Math.abs(box.height - base.height), `${box.sel} height ${box.height} vs ${base.height}`).toBeLessThanOrEqual(1.5);
            expect(Math.abs(box.mid - base.mid), `${box.sel} mid ${box.mid} vs ${base.mid}`).toBeLessThanOrEqual(1.5);
        }
    });

    /**
     * RC 1 review, E-3: at 375 px the bar ran 29 px past the screen and every page slid sideways. On a phone the
     * account's tools fold behind its name; the page is never wider than the screen, and sign-out is one tap away.
     */
    test('on a phone the bar fits and the account tools open behind the name', async ({ page }) => {
        await page.setViewportSize({ width: 375, height: 812 });
        await signIn(page);
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        expect(overflow).toBeLessThanOrEqual(0);
        const signOut = page.locator('header.topbar .sign-out');
        await expect(signOut).toBeHidden();
        const toggle = page.locator('header.topbar button.account-toggle');
        await toggle.click();
        await expect(toggle).toHaveAttribute('aria-expanded', 'true');
        await expect(signOut).toBeVisible();
        await page.keyboard.press('Escape');
        await expect(signOut).toBeHidden();
    });

    /**
     * Java `5b085ff99`: the users screen's visibility dialog offered every project in a drop-down clipped by the
     * dialog's scrolling body, so none could be ticked. Here the project is ticked as a reader would — the click
     * refused if anything covers or clips the box —, saved, and read back from the server.
     */
    test("a user's authorized project is picked by name and saved", async ({ page }) => {
        await signIn(page);
        await navigate(page, '/users');
        // The visibility is a gesture of the account's "⋯" menu, which closes once one is chosen.
        const menu = page.locator('summary[aria-label="Gestures for grantee"]');
        const open = page.getByRole('button', { name: 'Visibility of grantee' });
        await menu.click();
        await open.click();
        const panel = page.getByRole('region', { name: 'Visibility of grantee' });
        const checkout = panel.getByRole('checkbox', { name: 'Payments / Checkout' });
        await expect(checkout).not.toBeChecked();
        await expect(panel.getByRole('checkbox', { name: 'Payments / Ledger' })).toBeVisible();
        await checkout.click();
        await expect(checkout).toBeChecked();
        await panel.getByRole('button', { name: 'Save' }).click();
        await expect(panel).toHaveCount(0);

        // Opened again, the panel reads the grants from the server: the project is held, and only it.
        await menu.click();
        await open.click();
        const again = page.getByRole('region', { name: 'Visibility of grantee' });
        await expect(again.getByRole('checkbox', { name: 'Payments / Checkout' })).toBeChecked();
        await expect(again.getByRole('checkbox', { name: 'Payments / Ledger' })).not.toBeChecked();
    });
});
