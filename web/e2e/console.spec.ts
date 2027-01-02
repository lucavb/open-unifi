import { HOME, TOKEN, apMac, clients, colon, expect, test, type Seed } from './fixtures';

const auth = { Authorization: 'Bearer ' + TOKEN };
const deviceUrl = (base: string, i: number) => `${base}/api/v1/devices/${colon(apMac(i))}`;

test('asks for the token, then shows the network', async ({ page, controller, ui }) => {
    await page.goto(controller.url);
    const token = page.getByLabel('Admin token');
    await expect(token).toBeFocused();
    await token.fill('wrong');
    await token.press('Enter');
    await expect(page.getByRole('navigation', { name: 'Sections' })).toContainText('401');
    await token.fill(TOKEN);
    await token.press('Enter');
    await expect(ui.ap('Office ceiling')).toBeVisible();
    await expect(token).toBeHidden();
});

test.describe('map', () => {
    test('shows access points, their clients and what needs attention', async ({ page, controller, ui }) => {
        await controller.open();
        await expect(ui.ap('Office ceiling')).toHaveAccessibleName(/Online, 4 clients/);
        await expect(ui.ap('Garage')).toHaveAccessibleName(/Lost, 0 clients/);
        await expect(ui.ap(colon('f09fc277310d'))).toHaveAccessibleName(/Waiting to be adopted/);
        await expect(page.getByRole('region', { name: 'Needs attention' })).toContainText('Garage is not responding');
        await expect(page.getByRole('region', { name: 'Recent activity' })).toContainText('roamed from Hallway');
    });

    test('opens a device beside the map from the keyboard', async ({ page, controller, ui }) => {
        await controller.open();
        await ui.ap('Hallway').focus();
        await page.keyboard.press('Enter');
        await expect(ui.panel.getByRole('heading', { name: 'Hallway' })).toBeVisible();
        await expect(ui.panel).toContainText('6.8.2.15592');
        await expect(ui.panel.getByRole('group', { name: 'This access point and its clients' })).toContainText(
            'thermostat',
        );
    });

    test('finds a client', async ({ page, controller }) => {
        await controller.open();
        await page.getByRole('searchbox', { name: 'Find a client on the map' }).fill('therm');
        await page.getByRole('button', { name: 'thermostat', exact: true }).click();
        await expect(page.getByRole('status')).toContainText('thermostat is on Hallway');
    });
});

test.describe('device settings', () => {
    test('saves to the controller and survives a reload', async ({ page, controller, ui }) => {
        await controller.open('#/devices');
        await ui.openDevice('Office ceiling', 'Settings');
        const save = page.getByRole('button', { name: 'Save changes' });
        await expect(save).toBeDisabled();
        await page.getByLabel('Name', { exact: true }).fill('Study');
        await page.getByLabel(/Regulatory country/).fill('276');
        await save.click();
        await expect(save).toBeDisabled();
        await page.reload();
        await ui.openDevice('Study', 'Settings');
        await expect(page.getByLabel(/Regulatory country/)).toHaveValue('276');
    });

    test('keeps an unsaved edit across polls', async ({ page, controller, ui }) => {
        await page.clock.install();
        await controller.open('#/devices');
        await ui.openDevice('Hallway', 'Settings');
        await page.getByLabel('LED colour').fill('#ff8c00');
        // A change made elsewhere proves the poll has been applied.
        await page.request.patch(deviceUrl(controller.url, 1), { headers: auth, data: { name: 'Landing' } });
        await page.clock.runFor(6_000);
        await expect(ui.panel.getByRole('heading', { name: 'Landing' })).toBeVisible();
        await expect(page.getByLabel('LED colour')).toHaveValue('#ff8c00');
    });

    test('forgets a device only after confirmation', async ({ page, controller, ui }) => {
        await page.clock.install();
        const deletes: string[] = [];
        page.on('request', (r) => r.method() === 'DELETE' && deletes.push(r.url()));
        await controller.open('#/devices');
        await ui.openDevice('Garage');
        const forget = ui.panel.getByRole('button', { name: 'Forget device' });
        page.once('dialog', (d) => d.dismiss());
        await forget.click();
        const round = page.waitForResponse((r) => r.url().endsWith('/api/v1/pending'));
        await page.clock.runFor(6_000);
        await round;
        expect(deletes).toEqual([]);
        page.once('dialog', (d) => d.accept());
        await forget.click();
        await expect(ui.deviceRows).toHaveCount(2);
    });
});

test.describe('refusing a confirmation', () => {
    for (const button of ['Clear keys', 'Stop managing password']) {
        test(`sends nothing for "${button}"`, async ({ page, controller, ui }) => {
            const writes: string[] = [];
            page.on('request', (r) => r.method() === 'PATCH' && writes.push(r.url()));
            await controller.open('#/devices');
            await ui.openDevice('Hallway', 'Settings');
            page.on('dialog', (d) => d.dismiss());
            await page.getByRole('button', { name: button }).click();
            // A following request of our own flushes anything the click had queued.
            await page.evaluate(() => fetch('/healthz'));
            expect(writes).toEqual([]);
        });
    }
});

test('saves a WiFi network for one access point', async ({ page, controller, ui }) => {
    await controller.open('#/devices');
    await ui.openDevice('Office ceiling', 'WiFi');
    await expect(page.getByText('No unsaved changes.')).toBeVisible();
    await page.getByRole('textbox', { name: 'SSID, row 1' }).fill('Home');
    await page.getByLabel('Passphrase, row 1').fill('correct horse battery');
    await page.getByRole('checkbox', { name: 'Enable WLAN, row 1' }).check();
    await page.getByRole('button', { name: 'Save', exact: true }).click();
    await expect(page.getByText('No unsaved changes.')).toBeVisible();
    await page.reload();
    await ui.openDevice('Office ceiling', 'WiFi');
    await expect(page.getByRole('textbox', { name: 'SSID, row 1' })).toHaveValue('Home');
    // The name was left empty, so the network name stands in for it.
    await expect(page.getByRole('textbox', { name: 'Name, row 1' })).toHaveValue('Home');
});

test('shows where a client has been', async ({ page, controller }) => {
    await controller.open('#/clients');
    await page.getByRole('button', { name: 'Show AP history for work-laptop' }).click();
    const history = page.getByRole('complementary', { name: 'Client history' });
    await expect(history.getByRole('listitem')).toHaveCount(2);
    await expect(history).toContainText('Hallway');
    await expect(page.locator('.map .ap.trail')).toHaveAttribute('data-mac', colon(apMac(1)));
});

test.describe('events', () => {
    test('filters by type and places the event on the map', async ({ page, controller, ui }) => {
        await controller.open('#/events');
        await expect(ui.eventRows).toHaveCount(2);
        await page.getByRole('combobox', { name: 'Event type' }).selectOption('EVT_WU_Roam');
        await expect(ui.eventRows).toHaveCount(1);
        await ui.eventRows.first().click();
        await expect(page.locator('.map .ap.trail')).toHaveAttribute('data-mac', colon(apMac(1)));
        await expect(page.locator('.map .ap.selected')).toHaveAttribute('data-mac', colon(apMac(0)));
    });

    test.describe('with client history off', () => {
        test.use({ seed: { ...HOME, history: false } });
        test('explains how to switch it on', async ({ page, controller }) => {
            await controller.open('#/events');
            await expect(page.getByRole('heading', { name: 'Client history is off' })).toBeVisible();
        });
    });
});

test('adopts a discovered device and registers one by hand', async ({ page, controller, ui }) => {
    await controller.open('#/adopt');
    await expect(ui.nav('Adopt')).toContainText('1');
    await page.getByRole('button', { name: 'Adopt', exact: true }).click();
    await expect(page.getByText('Added, not yet seen. Adopt again if it does not check in.')).toBeVisible();
    await expect(ui.nav('Adopt')).toHaveText('Adopt');
    await page.getByRole('textbox', { name: 'MAC address' }).fill('F0-9F-C2-84-8F-2A');
    await page.getByRole('textbox', { name: 'Device name' }).fill('Attic');
    await page.getByRole('button', { name: 'Add device' }).click();
    await ui.nav('Devices').click();
    await expect(ui.deviceRows.filter({ hasText: 'Attic' })).toBeVisible();
});

const many = (n: number): Seed => ({
    aps: Array.from({ length: n }, (_, i) => ({
        name: `AP ${i + 1}`,
        clients: clients(
            i,
            Array.from({ length: (i % 5) + 1 }, (_, j) => `client-${i}-${j}`),
        ),
    })),
});

for (const n of [1, 8, 30]) {
    test.describe(`${n} access points`, () => {
        test.use({ seed: many(n) });
        test('all fit on the map without overlapping', async ({ page, controller }) => {
            await controller.open();
            const nodes = page.locator('.map .ap .core');
            await expect(nodes).toHaveCount(n);
            const boxes = await nodes.evaluateAll((els) => els.map((e) => e.getBoundingClientRect().toJSON()));
            for (const [i, a] of boxes.entries()) {
                for (const b of boxes.slice(i + 1)) {
                    const apart = a.right <= b.left || b.right <= a.left || a.bottom <= b.top || b.bottom <= a.top;
                    expect(apart).toBe(true);
                }
            }
        });
    });
}

test.describe('phone', () => {
    test.use({ viewport: { width: 390, height: 844 } });
    test('stacks the map and never scrolls sideways', async ({ page, controller, ui }) => {
        await controller.open();
        await expect(ui.ap('Office ceiling')).toBeVisible();
        for (const name of ['Map', 'Devices', 'Clients', 'Events', 'Adopt']) {
            await ui.nav(name).click();
            const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
            expect(overflow, name).toBeLessThanOrEqual(0);
        }
    });
});
