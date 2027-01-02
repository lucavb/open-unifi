// Behaviours that protect real devices and the user's typing.
import type { Page } from '@playwright/test';
import { TOKEN, apMac, clients, colon, expect, test } from './fixtures';

const auth = { Authorization: 'Bearer ' + TOKEN };
const deviceUrl = (base: string, i: number) => `${base}/api/v1/devices/${colon(apMac(i))}`;

/** Lets the console's next poll run and land. */
async function poll(page: Page): Promise<void> {
    // Two rounds: the first may have been in flight before the change.
    for (let i = 0; i < 2; i += 1) {
        const round = page.waitForResponse((r) => r.url().endsWith('/api/v1/pending'));
        await page.clock.runFor(6_000);
        await round;
    }
}

test("the WiFi tab of a removed access point shows its own draft, never another's", async ({
    page,
    controller,
    ui,
}) => {
    await page.clock.install();
    await controller.open('#/devices');
    const ssid = page.getByRole('textbox', { name: 'SSID, row 1' });
    await ui.openDevice('Office ceiling', 'WiFi');
    await expect(page.getByText('No unsaved changes.')).toBeVisible();
    await ssid.fill('office-draft');
    await ui.openDevice('Hallway', 'WiFi');
    await expect(ssid).toHaveValue('');
    await ui.openDevice('Office ceiling', 'Overview');

    await page.request.delete(deviceUrl(controller.url, 0), { headers: auth });
    await poll(page);

    await expect(ui.panel.getByText('No longer managed', { exact: true })).toBeVisible();
    await expect(ssid).toHaveValue('office-draft');
});

// The controller normalises some values: 100% brightness is stored as unset,
// and surrounding space is trimmed.
test('a saved setting is clean, even when the controller normalises it', async ({ page, controller, ui }) => {
    await controller.open('#/devices');
    await ui.openDevice('Hallway', 'Settings');
    await page.getByLabel(/LED brightness/).fill('100');
    await page.getByLabel('Name', { exact: true }).fill('Landing ');
    await page.getByRole('button', { name: 'Save changes' }).click();
    await expect(ui.panel.getByRole('heading', { name: 'Landing' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Save changes' })).toBeDisabled();
    await expect(page.getByLabel(/LED brightness/)).toHaveValue('');
    await expect(page.getByLabel('Name', { exact: true })).toHaveValue('Landing');
});

const crowd = Array.from({ length: 22 }, (_, i) => `guest-${i + 1}`);

test.describe('an access point with more clients than fit', () => {
    test.use({ seed: { aps: [{ name: 'Hall', clients: clients(0, crowd) }] } });

    test('still draws the client that was searched for, and counts the rest', async ({ page, controller }) => {
        await controller.open();
        await expect(page.locator('.map .hidden-count')).toHaveText('\u00b7 +4 more');
        await page.getByRole('searchbox', { name: 'Find a client on the map' }).fill('guest-22');
        await page.getByRole('button', { name: 'guest-22', exact: true }).click();
        await expect(page.getByRole('button', { name: 'Client guest-22 on Hall' })).toBeVisible();
    });
});

for (const n of [8, 11, 30]) {
    test.describe(`map labels with ${n} access points`, () => {
        test.use({ seed: { aps: Array.from({ length: n }, (_, i) => ({ name: `Building ${i + 1} AP` })) } });

        for (const [where, hash] of [
            ['home', ''],
            ['list', '#/devices'],
        ]) {
            test(`stay readable and apart on the ${where} page`, async ({ page, controller }) => {
                await controller.open(hash);
                const names = page.locator('.map .ap .name');
                await expect(names).toHaveCount(n);
                const boxes = await names.evaluateAll((els) => els.map((e) => e.getBoundingClientRect().toJSON()));
                for (const [i, a] of boxes.entries()) {
                    expect(a.height, 'label height in px').toBeGreaterThanOrEqual(12);
                    for (const b of boxes.slice(i + 1)) {
                        const apart = a.right <= b.left || b.right <= a.left || a.bottom <= b.top || b.bottom <= a.top;
                        expect(apart, `labels ${i} overlaps another`).toBe(true);
                    }
                }
            });
        }
    });
}

test.describe('settings buttons next to unsaved edits', () => {
    test.beforeEach(async ({ page, controller, ui }) => {
        await controller.open('#/devices');
        await ui.openDevice('Hallway', 'Settings');
        page.on('dialog', (d) => d.accept());
    });
    const patched = (page: Page) => page.waitForRequest((r) => r.method() === 'PATCH');

    test('clearing SSH keys keeps the other edits', async ({ page }) => {
        await page.getByLabel('Name', { exact: true }).fill('Landing');
        const request = patched(page);
        await page.getByRole('button', { name: 'Clear keys' }).click();
        await request;
        await expect(page.getByRole('button', { name: 'Save changes' })).toBeEnabled();
        await expect(page.getByLabel('Name', { exact: true })).toHaveValue('Landing');
    });

    test('stopping password management forgets a typed password', async ({ page }) => {
        await page.getByLabel(/SSH password/).fill('typed-password');
        const request = patched(page);
        await page.getByRole('button', { name: 'Stop managing password' }).click();
        await request;
        await expect(page.getByLabel(/SSH password/)).toHaveValue('');
    });
});

test.describe('phone with a device open', () => {
    test.use({ viewport: { width: 390, height: 844 } });
    test('can still enter the token when it is asked for', async ({ page, controller, ui }) => {
        await controller.open('#/devices');
        await ui.openDevice('Hallway');
        await page.evaluate(() => window.sessionStorage.setItem('ou_token', 'expired'));
        const token = page.getByLabel('Admin token');
        await expect(token).toBeVisible({ timeout: 10_000 });
        await token.click({ timeout: 2_000 });
    });
});

// More than even the three rows of the list-page map hold.
const throng = Array.from({ length: 30 }, (_, i) => `guest-${i + 1}`);

test.describe('more clients than fit on a list page', () => {
    test.use({
        seed: {
            aps: [
                { name: 'Hall', clients: clients(0, throng) },
                { name: 'Shed', clients: clients(1, throng) },
            ],
        },
    });

    for (const hash of ['', '#/devices']) {
        test(`the count of the rest is not covered (${hash || 'home'})`, async ({ page, controller }) => {
            await controller.open(hash);
            const counts = page.locator('.map .hidden-count');
            await expect(counts).toHaveCount(2);
            const others = await page
                .locator('.map .dot, .map .ap .core, .map .ap .count, .map .ap .name')
                .evaluateAll((els) => els.map((e) => e.getBoundingClientRect().toJSON()));
            for (const count of await counts.all()) {
                await expect(count).toBeVisible();
                await expect(count).toHaveText(/\+\d+ more/);
                const box = (await count.boundingBox())!;
                for (const o of others) {
                    const apart =
                        box.x + box.width <= o.left ||
                        o.right <= box.x ||
                        box.y + box.height <= o.top + 1 ||
                        o.bottom <= box.y + 1;
                    expect(apart, JSON.stringify({ box, o })).toBe(true);
                }
            }
        });
    }
});

test.describe('finding a client among many access points', () => {
    test.use({
        seed: {
            aps: Array.from({ length: 48 }, (_, i) => ({ name: `AP ${i + 1}`, clients: clients(i, [`guest-${i}`]) })),
        },
    });

    test('says where it is without scrolling past the map', async ({ page, controller }) => {
        await controller.open();
        await page.getByRole('searchbox', { name: 'Find a client on the map' }).fill('guest-47');
        await page.getByRole('button', { name: 'guest-47', exact: true }).click();
        await expect(page.getByRole('status')).toBeInViewport();
    });
});
