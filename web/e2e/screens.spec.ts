// Writes screenshots for visual review when SCREENSHOTS=<dir> is set.
import { HOME, clients, expect, test, type Seed } from './fixtures';

const dir = process.env.SCREENSHOTS;
test.skip(!dir, 'set SCREENSHOTS=<dir> to capture');

const big: Seed = {
    aps: Array.from({ length: 24 }, (_, i) => ({
        name: `Floor ${Math.floor(i / 6) + 1} · AP ${i + 1}`,
        state: i === 7 ? 4 : 3,
        clients: clients(i, ['a', 'b', 'c'].slice(0, i % 4)),
    })),
};
const one: Seed = {
    aps: [
        {
            name: 'Living room',
            clients: clients(0, ['work-laptop', 'pixel-9', 'tv', 'speaker', 'thermostat', 'tablet']),
        },
    ],
};

for (const scheme of ['dark', 'light'] as const) {
    test(`screens ${scheme}`, async ({ page, controller }) => {
        await page.emulateMedia({ colorScheme: scheme, reducedMotion: 'reduce' });
        await controller.open();
        await expect(page.locator('.map .ap')).toHaveCount(4);
        await page.screenshot({ path: `${dir}/map-${scheme}.png` });
        await page.locator('.map .ap').first().click();
        await page.waitForTimeout(100);
        await page.screenshot({ path: `${dir}/panel-${scheme}.png` });
        await page.getByRole('tab', { name: 'Settings' }).click();
        await page.screenshot({ path: `${dir}/settings-${scheme}.png` });
        await page.getByRole('button', { name: 'Close panel' }).click();
        await controller.open('#/clients');
        await page.getByRole('button', { name: 'Show AP history for work-laptop' }).click();
        await expect(page.locator('.history li').first()).toBeVisible();
        await page.screenshot({ path: `${dir}/clients-${scheme}.png` });
        await controller.open('#/events');
        await page.locator('#eventRows tbody tr').first().click();
        await page.screenshot({ path: `${dir}/events-${scheme}.png` });
    });
}

for (const [name, seed] of [
    ['one', one],
    ['many', big],
] as const) {
    test.describe(name, () => {
        test.use({ seed });
        test(`screen ${name}`, async ({ page, controller }) => {
            await page.emulateMedia({ colorScheme: 'dark', reducedMotion: 'reduce' });
            await controller.open();
            await expect(page.locator('.map .ap').first()).toBeVisible();
            await page.screenshot({ path: `${dir}/map-${name}.png`, fullPage: true });
        });
    });
}

test.describe('phone', () => {
    test.use({ viewport: { width: 390, height: 844 }, seed: HOME });
    test('screen phone', async ({ page, controller }) => {
        await page.emulateMedia({ colorScheme: 'dark', reducedMotion: 'reduce' });
        await controller.open();
        await expect(page.locator('.map .ap')).toHaveCount(4);
        await page.screenshot({ path: `${dir}/phone.png`, fullPage: true });
    });
});
