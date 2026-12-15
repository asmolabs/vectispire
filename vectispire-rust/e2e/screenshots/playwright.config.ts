import { defineConfig, devices } from '@playwright/test';

const baseURL = process.env['VECTISPIRE_BASE_URL'];
if (!baseURL) {
    throw new Error('VECTISPIRE_BASE_URL is not set: run via scripts/screenshots.sh');
}

export default defineConfig({
    testDir: '.',
    fullyParallel: false,
    workers: 1,
    retries: 0,
    reporter: [['list']],
    timeout: 600_000,
    expect: {
        timeout: 15_000,
    },
    use: {
        baseURL,
        actionTimeout: 15_000,
        navigationTimeout: 30_000,
        locale: 'en-US',
        viewport: { width: 1440, height: 900 },
        deviceScaleFactor: 1,
        reducedMotion: 'reduce',
        screenshot: 'off',
        trace: 'off',
    },
    projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
});
