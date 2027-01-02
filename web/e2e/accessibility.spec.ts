// axe over every screen and panel tab, in both colour schemes.
import AxeBuilder from '@axe-core/playwright';
import type { Page } from '@playwright/test';
import { expect, test } from './fixtures';

async function violations(page: Page, where: string): Promise<string[]> {
    // The policy forbids inline script; axe is injected by the test harness.
    const result = await new AxeBuilder({ page }).analyze();
    return result.violations.map(
        (v) =>
            `${where}: ${v.id} (${v.nodes
                .map((n) => n.target.join(' '))
                .slice(0, 3)
                .join(', ')})`,
    );
}

for (const colorScheme of ['light', 'dark'] as const) {
    test.describe(colorScheme, () => {
        test.use({ colorScheme, contextOptions: { reducedMotion: 'reduce' } });

        test('has no detectable accessibility violations', async ({ page, controller, ui }) => {
            const found: string[] = [];
            await controller.open();
            await expect(ui.ap('Office ceiling')).toBeVisible();
            found.push(...(await violations(page, 'map')));
            await ui.nav('Devices').click();
            await ui.openDevice('Office ceiling');
            for (const tab of ['Overview', 'Settings', 'WiFi', 'Clients']) {
                await ui.panel.getByRole('tab', { name: tab }).click();
                found.push(...(await violations(page, `panel ${tab}`)));
            }
            await ui.nav('Clients').click();
            await page.getByRole('button', { name: 'Show AP history for work-laptop' }).click();
            await expect(page.getByRole('complementary', { name: 'Client history' })).toContainText('Hallway');
            found.push(...(await violations(page, 'clients')));
            for (const name of ['Events', 'Adopt']) {
                await ui.nav(name).click();
                found.push(...(await violations(page, name)));
            }
            expect(found).toEqual([]);
        });
    });
}
