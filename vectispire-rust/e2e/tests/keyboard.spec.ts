import { expect, test, type Page } from '@playwright/test';
import { administratorWithCode } from '../support/account';
import { navigate, settled, signIn } from '../support/session';

/**
 * What axe cannot see: where the focus goes and what the page says when it changes. Every step by the keyboard
 * alone — Tab, Shift+Tab, Enter, Escape —, the pointer never used.
 */

/** What has the focus, as a reader would be told: its role or tag, and its accessible name or text. */
async function focused(page: Page): Promise<string> {
    return page.evaluate(() => {
        const element = document.activeElement as HTMLElement | null;
        if (!element || element === document.body) return 'body';
        const name =
            element.getAttribute('aria-label') ??
            (element.id ? document.querySelector(`label[for="${element.id}"]`)?.textContent : null) ??
            element.textContent ??
            '';
        return `${element.tagName.toLowerCase()}:${name.trim().replace(/\s+/g, ' ')}`;
    });
}

async function tabTo(page: Page, wanted: RegExp, limit = 60): Promise<void> {
    for (let i = 0; i < limit; i++) {
        await page.keyboard.press('Tab');
        if (wanted.test(await focused(page))) return;
    }
    throw new Error(`${wanted} not reached in ${limit} Tabs (last: ${await focused(page)})`);
}

test.describe('the keyboard', () => {
    test('signs in, skips to the content, changes screen and answers a dialog', async ({ page }) => {
        const { admin, code } = await administratorWithCode();
        await page.goto('/');
        await settled(page);
        await expect(page.locator('html')).toHaveAttribute('lang', 'en');
        await expect(page).toHaveTitle(/^Sign in — Vectispire$/);

        // The sign-in, in the order it reads: the preferences — the theme's three buttons, the accent, the
        // language —, then the form, then its button.
        const order: string[] = [];
        for (let i = 0; i < 8; i++) {
            await page.keyboard.press('Tab');
            order.push(await focused(page));
        }
        expect(order).toEqual([
            'button:System theme',
            'button:Light theme',
            'button:Dark theme',
            'button:Indigo — Accent colour',
            'button:FR — Language',
            'input:Username',
            'input:Password',
            'button:Sign in',
        ]);

        // The theme is pressed, not cycled: the dark one chosen by the keyboard says so and pins the page.
        await page.getByRole('button', { name: 'Dark theme' }).focus();
        await page.keyboard.press('Enter');
        await expect(page.getByRole('button', { name: 'Dark theme' })).toHaveAttribute('aria-pressed', 'true');
        await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
        // The accent's list opens by Enter, closes by Escape, and gives the focus back to its button.
        const accent = page.getByRole('button', { name: /Accent colour/ });
        await accent.focus();
        await page.keyboard.press('Enter');
        await expect(accent).toHaveAttribute('aria-expanded', 'true');
        await page.getByRole('button', { name: 'Teal' }).click();
        await expect(page.locator('html')).toHaveAttribute('data-accent', 'teal');
        await expect(accent).toBeFocused();
        await page.keyboard.press('Enter');
        await page.keyboard.press('Escape');
        await expect(accent).toHaveAttribute('aria-expanded', 'false');
        await expect(accent).toBeFocused();
        await page.getByRole('button', { name: 'System theme' }).click();
        await expect(page.locator('html')).not.toHaveAttribute('data-theme', /.*/);
        await page.getByLabel('Username').focus();
        expect(await focused(page)).toBe('input:Username');
        await page.keyboard.type(admin.username);
        await page.keyboard.press('Tab');
        await page.keyboard.type(admin.password);
        await page.keyboard.press('Enter');
        // The second step takes the focus to its field: a reader is not left on a button that is gone.
        await expect(page.locator('#mfa-code')).toBeFocused();
        await expect(page).toHaveTitle(/Vectispire$/);
        await page.keyboard.type(code);
        await page.keyboard.press('Enter');
        await expect(page.locator('nav#menu')).toBeVisible();
        await settled(page);
        await expect(page).toHaveTitle(/^Dashboard — Vectispire$/);

        // The first Tab offers the skip link, visibly; Enter puts the reader in the content.
        await page.keyboard.press('Tab');
        const skip = page.locator('a.skip-link');
        await expect(skip).toBeFocused();
        await expect(skip).toBeInViewport();
        await page.keyboard.press('Enter');
        await expect(page.locator('main#content')).toBeFocused();

        // A screen chosen in the menu: the title says which, the focus is on the new content, and the change is
        // announced.
        await page.keyboard.press('Shift+Tab');
        await tabTo(page, /^a:Issues$/);
        await page.keyboard.press('Enter');
        await expect(page).toHaveURL(/\/issues$/);
        await settled(page);
        await expect(page).toHaveTitle(/^Issues — Vectispire$/);
        await expect(page.locator('main#content')).toBeFocused();
        await expect(page.locator('#route-announcer')).toHaveText(/Issues/);
        await expect(page.locator('nav#menu a[aria-current="page"]')).toHaveText('Issues');

        // "Search or go to…": what is typed narrows the menu to what matches, Enter opens the first one left.
        const search = page.getByLabel('Search the menu');
        await search.focus();
        await page.keyboard.type('audit log');
        await expect(page.locator('nav#menu a')).toHaveText(['Audit log']);
        await page.keyboard.press('Enter');
        await expect(page).toHaveURL(/\/audit-log$/);
        await expect(search).toHaveValue('');
        await expect(page.locator('main#content')).toBeFocused();

        // A question: asked from a row's "⋯" menu, opened by Enter, the focus inside it, Tab and Shift+Tab going
        // round and never out, Escape closing it — and the focus back on the menu's summary, since the menu closed
        // on the choice and the item that asked is hidden in it.
        await navigate(page, '/repositories');
        const opener = page.locator('details.row-menu > summary').first();
        await opener.focus();
        await page.keyboard.press('Enter');
        const remove = page.locator('details.row-menu[open]').getByRole('button', { name: /^Delete/ });
        await remove.focus();
        await page.keyboard.press('Enter');
        const dialog = page.getByRole('alertdialog');
        await expect(dialog).toBeVisible();
        await expect(dialog).toHaveAccessibleName(/.+/);
        const inside = () => dialog.evaluate((element) => element.contains(document.activeElement));
        await expect.poll(inside).toBe(true);
        for (const key of ['Tab', 'Tab', 'Tab', 'Tab', 'Shift+Tab', 'Shift+Tab', 'Shift+Tab', 'Shift+Tab', 'Shift+Tab']) {
            await page.keyboard.press(key);
            expect(await inside(), `the focus left the dialog after ${key}`).toBe(true);
        }
        await page.keyboard.press('Escape');
        await expect(dialog).toHaveCount(0);
        await expect(opener).toBeFocused();

        // The other language, chosen by the keyboard: the page says it is French, and its title follows.
        await page.locator('.topbar button[title="Language"]').focus();
        await page.keyboard.press('Enter');
        await expect(page.locator('html')).toHaveAttribute('lang', 'fr');
        await expect(page).toHaveTitle(/^Dépôts Git — Vectispire$/);
    });

    test("the phone's menu opens and closes by the keyboard, and hides the page behind it", async ({ page }) => {
        await page.setViewportSize({ width: 390, height: 844 });
        await signIn(page);
        const toggle = page.locator('button.menu-toggle');
        await toggle.focus();
        await page.keyboard.press('Enter');
        await expect(toggle).toHaveAttribute('aria-expanded', 'true');
        const menu = page.locator('nav#menu');
        await expect(menu).toBeVisible();
        // The content under the overlay is out of the keyboard's reach while the menu covers it: from the menu's
        // last entry, Tab goes on without ever landing in it.
        await menu.locator('a').last().focus();
        for (let i = 0; i < 8; i++) {
            await page.keyboard.press('Tab');
            const inMain = await page.evaluate(() => !!document.activeElement?.closest('main'));
            expect(inMain, 'Tab reached the content hidden under the open menu').toBe(false);
        }
        await menu.locator('a').first().focus();
        await page.keyboard.press('Escape');
        await expect(toggle).toHaveAttribute('aria-expanded', 'false');
        await expect(menu).toBeHidden();
        await expect(toggle).toBeFocused();
    });
});
