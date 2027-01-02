import { defineConfig, devices } from '@playwright/test';

// E2E runs the real controller binary with the built console embedded; each
// test gets its own process and seeded data dir (e2e/fixtures.ts). Set
// PW_CHROMIUM to use a system Chromium instead of Playwright's download.
const executablePath = process.env.PW_CHROMIUM || undefined;

export default defineConfig({
    testDir: './e2e',
    globalSetup: './e2e/global-setup.ts',
    fullyParallel: true,
    forbidOnly: !!process.env.CI,
    retries: process.env.CI ? 1 : 0,
    reporter: process.env.CI ? [['github'], ['html', { open: 'never' }]] : 'list',
    use: {
        ...devices['Desktop Chrome'],
        viewport: { width: 1440, height: 900 },
        launchOptions: { executablePath },
        trace: 'retain-on-failure',
    },
});
