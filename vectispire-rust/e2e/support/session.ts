import { expect, type Page } from '@playwright/test';
import { administratorWithCode } from './account';

/**
 * Signs in through the screens — the session lives in the page's memory, never in storage, so every case
 * signs in in its own page and moves between screens with `navigate`, never `page.goto`, which would drop it.
 */
export async function signIn(page: Page): Promise<void> {
    const { admin, code } = await administratorWithCode();
    await page.goto('/');
    await page.getByLabel('Username').fill(admin.username);
    await page.getByLabel('Password').fill(admin.password);
    await page.getByRole('button', { name: 'Sign in' }).click();
    await page.getByLabel('Authentication Code').fill(code);
    await page.getByRole('button', { name: 'Verify' }).click();
    // The content, not the menu: at a phone's width the menu waits behind its button.
    await expect(page.locator('main#content')).toBeVisible();
    await settled(page);
}

/** An in-application navigation: the router follows `popstate`, and the session is kept. */
export async function navigate(page: Page, path: string): Promise<void> {
    await page.evaluate((target) => {
        history.pushState({}, '', target);
        dispatchEvent(new PopStateEvent('popstate', { state: {} }));
    }, path);
    await expect(page).toHaveURL(new RegExp(`${path.replace(/[?]/g, '\\?')}(\\?|$)`));
    await settled(page);
}

/** A screen's first answers drawn: what is examined is the screen, not its spinner. */
export async function settled(page: Page): Promise<void> {
    await page.waitForLoadState('networkidle');
    await expect(page.locator('[aria-busy="true"]')).toHaveCount(0, { timeout: 15_000 });
    await expect(page.locator('main h1, section.sign-in h1').first()).toBeVisible();
}
