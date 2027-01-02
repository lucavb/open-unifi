import { mount, flushPromises } from '@vue/test-utils';
import { defineComponent, h, provide } from 'vue';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { CONSOLE_KEY, useConsole, type ConsoleStore } from './useConsole';
import DevicePanel from './components/DevicePanel.vue';
import DevicesView from './views/DevicesView.vue';
import MapView from './views/MapView.vue';

const json = (data: unknown, status = 200) =>
    new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } });

let store: ConsoleStore;
let wrapper: ReturnType<typeof mount> | undefined;

let requests: string[] = [];
let failing: string[] = [];
let patchDevice: (body: unknown) => Promise<Response> | Response;

async function mountMap(devices: () => Response, page: typeof MapView = MapView) {
    requests = [];
    vi.stubGlobal(
        'fetch',
        vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
            const url = new URL(String(input), 'http://console.test');
            const path = url.pathname;
            requests.push(path + url.search);
            if (failing.includes(path)) return json({ error: path.split('/').pop() + ' down' }, 500);
            if (init?.method === 'PATCH') return patchDevice(JSON.parse(String(init.body)));
            if (path.endsWith('/wireless')) return json({ wlans: [] });
            if (path === '/api/v1/whoami') return json({ server: 't', version: '1', authConfigured: false });
            if (path === '/api/v1/devices') return devices();
            if (path === '/api/v1/pending') return json({ pending: [] });
            if (path === '/api/v1/clients') return json({ clients: [] });
            return json({ enabled: true, events: [] });
        }),
    );
    wrapper = mount(
        defineComponent({
            setup() {
                store = useConsole();
                provide(CONSOLE_KEY, store);
                return () => h(page);
            },
        }),
    );
    for (let i = 0; i < 8; i += 1) await flushPromises();
    return wrapper;
}

afterEach(() => {
    failing = [];
    wrapper?.unmount();
    vi.unstubAllGlobals();
});

describe('map page', () => {
    it('claims nothing about the network when the devices could not be loaded', async () => {
        const view = await mountMap(() => json({ error: 'boom' }, 500));
        expect(view.get('[role="alert"]').text()).toContain('devices:');
        expect(view.text()).not.toContain('Everything looks fine');
        expect(view.text()).not.toContain('No access points yet');
        expect(view.text()).not.toContain('0 / 0');
    });

    it('says its picture is out of date when a later poll fails', async () => {
        let fail = false;
        const view = await mountMap(() =>
            fail ? json({ error: 'boom' }, 500) : json({ devices: [{ mac: 'aa:aa:aa:aa:aa:01', state: 3 }] }),
        );
        expect(view.text()).toContain('Everything looks fine');
        fail = true;
        await store.refreshAll();
        await flushPromises();
        expect(view.get('[role="alert"]').text()).toContain('last loaded');
        expect(view.text()).not.toContain('Everything looks fine');
    });
});

describe('devices page', () => {
    it('says why the list is missing', async () => {
        const view = await mountMap(() => json({ error: 'boom' }, 500), DevicesView);
        expect(view.get('[role="alert"]').text()).toContain('devices:');
    });
});

const TWO = () =>
    json({
        devices: [
            { mac: 'aa:aa:aa:aa:aa:01', name: 'One', state: 3 },
            { mac: 'aa:aa:aa:aa:aa:02', name: 'Two', state: 3 },
        ],
    });

describe('device panel', () => {
    it("keeps one access point's save and its failure away from another", async () => {
        let finish!: (r: Response) => void;
        patchDevice = () => new Promise<Response>((r) => (finish = r));
        const view = await mountMap(TWO, DevicePanel);
        store.openDevice('aa:aa:aa:aa:aa:01', 'settings');
        await flushPromises();
        await view.get('input[name="name"]').setValue('Renamed');
        await view.get('#settingsForm').trigger('submit');
        store.openDevice('aa:aa:aa:aa:aa:02', 'settings');
        await flushPromises();
        expect(view.get('#settingsSave').text()).toBe('Save changes');
        finish(json({ error: 'boom' }, 500));
        for (let i = 0; i < 8; i += 1) await flushPromises();
        expect(view.text()).not.toContain('boom');
        store.openDevice('aa:aa:aa:aa:aa:01', 'settings');
        await flushPromises();
        expect(view.text()).toContain('Save failed: boom');
    });

    it('stops fetching WiFi secrets once it is closed', async () => {
        await mountMap(TWO, DevicePanel);
        store.openDevice('aa:aa:aa:aa:aa:01', 'wifi');
        for (let i = 0; i < 8; i += 1) await flushPromises();
        store.closePanel();
        requests = [];
        await store.refreshAll();
        expect(requests.filter((r) => r.endsWith('/wireless'))).toEqual([]);
    });
});

describe('recent activity', () => {
    it('is not narrowed by a filter left on the events page', async () => {
        await mountMap(TWO);
        store.go('events');
        await flushPromises();
        store.evKey = 'EVT_WU_Roam';
        store.evRange = '1D';
        store.onEventFilterChange();
        await flushPromises();
        requests = [];
        store.go('map');
        for (let i = 0; i < 8; i += 1) await flushPromises();
        const events = requests.filter((r) => r.startsWith('/api/v1/events'));
        expect(events.length).toBeGreaterThan(0);
        expect(events.every((r) => !r.includes('key='))).toBe(true);
        expect(store.evRange).toBe('1W');
    });
});

describe('leaving the page', () => {
    const leave = () => {
        const event = new Event('beforeunload', { cancelable: true });
        window.dispatchEvent(event);
        return event.defaultPrevented;
    };

    it('warns while device settings are unsaved', async () => {
        const view = await mountMap(TWO, DevicePanel);
        store.openDevice('aa:aa:aa:aa:aa:01', 'settings');
        await flushPromises();
        expect(leave()).toBe(false);
        await view.get('input[name="name"]').setValue('Renamed');
        expect(leave()).toBe(true);
    });
});

describe('saving while a device is not online', () => {
    it('sends only the name and keeps the edits that were not sent', async () => {
        let state = 3;
        const sent: unknown[] = [];
        patchDevice = (body) => {
            sent.push(body);
            return json({});
        };
        const view = await mountMap(
            () => json({ devices: [{ mac: 'aa:aa:aa:aa:aa:01', name: 'One', state }] }),
            DevicePanel,
        );
        store.openDevice('aa:aa:aa:aa:aa:01', 'settings');
        await flushPromises();
        await view.get('input[name="ssh_password"]').setValue('typed-while-online');
        await view.get('input[name="led_color"]').setValue('#ff0000');
        state = 4;
        await store.refreshAll();
        await flushPromises();
        await view.get('input[name="name"]').setValue('Shed');
        await view.get('#settingsForm').trigger('submit');
        for (let i = 0; i < 8; i += 1) await flushPromises();
        expect(sent).toEqual([{ name: 'Shed' }]);
        state = 3;
        await store.refreshAll();
        await flushPromises();
        expect((view.get('input[name="ssh_password"]').element as HTMLInputElement).value).toBe('typed-while-online');
        expect((view.get('input[name="led_color"]').element as HTMLInputElement).value).toBe('#ff0000');
    });
});

describe('errors and unknowns', () => {
    it('shows a failed action next to a failing device list', async () => {
        let fail = false;
        patchDevice = () => json({ error: 'refused' }, 500);
        const view = await mountMap(() => (fail ? json({ error: 'gone' }, 500) : TWO()), DevicePanel);
        store.openDevice('aa:aa:aa:aa:aa:01', 'settings');
        await flushPromises();
        await view.get('input[name="name"]').setValue('Renamed');
        await view.get('#settingsForm').trigger('submit');
        for (let i = 0; i < 8; i += 1) await flushPromises();
        fail = true;
        await store.refreshAll();
        await flushPromises();
        expect(view.get('#devError').text()).toContain('refused');
        expect(view.get('#devError').text()).toContain('gone');
    });

    it('does not report an all-clear or an empty feed that failed to load', async () => {
        failing = ['/api/v1/pending', '/api/v1/events'];
        const view = await mountMap(TWO);
        expect(view.text()).not.toContain('Everything looks fine');
        expect(view.text()).not.toContain('Nothing yet');
        expect(view.get('section[aria-label="Recent activity"]').text()).toContain('events down');
    });
});

describe('edits hidden because the device went offline', () => {
    it('are mentioned and can be discarded', async () => {
        let state = 3;
        const view = await mountMap(
            () => json({ devices: [{ mac: 'aa:aa:aa:aa:aa:01', name: 'One', state }] }),
            DevicePanel,
        );
        store.openDevice('aa:aa:aa:aa:aa:01', 'settings');
        await flushPromises();
        await view.get('input[name="led_color"]').setValue('#ff0000');
        expect(view.text()).not.toContain('settings that are hidden');
        state = 4;
        await store.refreshAll();
        await flushPromises();
        expect(view.text()).toContain('Unsaved changes to settings that are hidden while the device is offline');
        const discard = view.findAll('button').find((b) => b.text() === 'Discard')!;
        expect(discard.attributes('disabled')).toBeUndefined();
        // Still said once the visible name is edited too: Discard drops both.
        await view.get('input[name="name"]').setValue('Shed');
        expect(view.text()).toContain('settings that are hidden');
        await discard.trigger('click');
        expect(view.text()).not.toContain('Unsaved changes');
        // A visible edit alone is not a hidden one.
        await view.get('input[name="name"]').setValue('Shed');
        expect(view.text()).not.toContain('settings that are hidden');
    });
});

describe('before the first load', () => {
    it('does not call an unknown network fine or empty', async () => {
        const view = await mountMap(() => new Promise<Response>(() => {}) as unknown as Response);
        expect(view.text()).not.toContain('Everything looks fine');
        expect(view.text()).not.toContain('No access points yet');
    });
});
