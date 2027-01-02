// The console as a user drives it: by role and accessible name.
import type { Locator, Page } from '@playwright/test';

export class ConsolePage {
    constructor(private readonly page: Page) {}

    nav(name: string): Locator {
        return this.page.getByRole('navigation', { name: 'Sections' }).getByRole('link', { name });
    }
    ap(name: string): Locator {
        return this.page.getByRole('button', { name: new RegExp(`^Access point ${name},`) });
    }
    get panel(): Locator {
        return this.page.getByRole('complementary', { name: 'Device details' });
    }
    get deviceRows(): Locator {
        return this.page.getByRole('table', { name: 'Devices' }).locator('tbody tr');
    }
    get eventRows(): Locator {
        return this.page.getByRole('table', { name: 'Client events' }).locator('tbody tr');
    }
    async openDevice(name: string, tab?: 'Overview' | 'Settings' | 'WiFi' | 'Clients'): Promise<void> {
        await this.page.getByRole('table', { name: 'Devices' }).getByRole('button', { name, exact: true }).click();
        if (tab) await this.panel.getByRole('tab', { name: tab }).click();
    }
}
