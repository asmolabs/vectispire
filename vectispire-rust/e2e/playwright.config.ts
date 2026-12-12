import { defineConfig, devices } from '@playwright/test';

// The control plane `scripts/test-browser.sh` started, serving the browser build as VECTISPIRE_UI_DIR on the
// API's origin — the interface exactly as an installation serves it, not a development server.
const baseURL = process.env['VECTISPIRE_BASE_URL'];
if (!baseURL) {
    throw new Error('VECTISPIRE_BASE_URL is not set: run the suite through scripts/test-browser.sh');
}

export default defineConfig({
    testDir: './tests',
    globalSetup: './support/global-setup.ts',
    // One account, one client address: the server's sign-in budgets are shared by every case, and the backup
    // codes the cases sign in with are spent one by one. Serial, as the Angular suite learnt to be.
    fullyParallel: false,
    workers: 1,
    forbidOnly: !!process.env['CI'],
    // No retry: a violation is not flaky, and a keyboard path that passes once in two is a defect.
    retries: 0,
    reporter: [['list'], ['html', { open: 'never' }]],
    timeout: 300_000,
    use: {
        baseURL,
        // The words the cases look for are English: pinned, so a machine set to French does not decide.
        locale: 'en-US',
        trace: 'retain-on-failure',
        screenshot: 'only-on-failure',
    },
    projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
});
