// A controller per test, seeded through its own on-disk formats.
import { test as base, expect } from '@playwright/test';
import { spawn, type ChildProcess } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ConsolePage } from './pages';

const BIN = fileURLToPath(new URL('../test-results-bin/openunifi', import.meta.url));
export const TOKEN = 'e2e-token';

export interface SeedClient {
    mac: string;
    hostname?: string;
    channel?: number;
    essid?: string;
}
export interface SeedAp {
    name: string;
    model?: string;
    state?: 1 | 2 | 3 | 4;
    clients?: SeedClient[];
}
export interface Seed {
    aps?: SeedAp[];
    pending?: string[];
    history?: boolean;
}

const hex = (n: number) => n.toString(16).padStart(2, '0');
export const apMac = (i: number) => `f09fc20000${hex(i + 1)}`;
export const colon = (mac: string) => mac.match(/../g)!.join(':');
export const clientMac = (ap: number, i: number) => `3c286d00${hex(ap)}${hex(i)}`;

/** n clients on access point `ap`, alternating bands. */
export function clients(ap: number, names: string[]): SeedClient[] {
    return names.map((hostname, i) => ({
        mac: clientMac(ap, i),
        hostname,
        channel: i % 3 === 2 ? 6 : 36,
        essid: i % 3 === 2 ? 'IoT' : 'Home',
    }));
}

export const HOME: Seed = {
    history: true,
    aps: [
        {
            name: 'Office ceiling',
            model: 'U7PG2',
            clients: clients(0, ['work-laptop', 'pixel-9', 'kitchen-speaker', 'tablet']),
        },
        { name: 'Hallway', model: 'U7LT', clients: clients(1, ['tv-livingroom', 'thermostat']) },
        { name: 'Garage', model: 'U7MSH', state: 4 },
    ],
    pending: ['f09fc277310d'],
};

function devicesFile(seed: Seed): string {
    const now = Math.floor(Date.now() / 1000);
    const devices: Record<string, unknown> = {};
    (seed.aps ?? []).forEach((ap, i) => {
        const state = ap.state ?? 3;
        const sessions = Object.fromEntries(
            (ap.clients ?? []).map((c) => [
                c.mac,
                {
                    connected: true,
                    last_seen: now,
                    since: now - 600,
                    hostname: c.hostname,
                    channel: c.channel,
                    essid: c.essid,
                    radio: (c.channel ?? 36) > 14 ? 'na' : 'ng',
                },
            ]),
        );
        devices[apMac(i)] = {
            mac: apMac(i),
            name: ap.name,
            model: ap.model ?? 'U7PG2',
            firmware: '6.8.2.15592',
            ip: `192.168.1.${21 + i}`,
            state,
            last_seen: state === 4 ? now - 1560 : now,
            extra: { client_sessions: sessions },
        };
    });
    const pending = Object.fromEntries((seed.pending ?? []).map((mac) => [mac, 'discovery']));
    return JSON.stringify({ version: 1, saved_at: now, devices, pending });
}

// The first client of the first AP has roamed there from the second.
function eventsFile(seed: Seed): string {
    const [first, second] = seed.aps ?? [];
    const client = first?.clients?.[0];
    if (!first || !second || !client) return '';
    const now = Date.now();
    const base = { client: colon(client.mac), hostname: client.hostname, ssid: client.essid };
    const a = { mac: colon(apMac(0)), name: first.name };
    const b = { mac: colon(apMac(1)), name: second.name };
    const events = [
        {
            ...base,
            key: 'EVT_WU_Connected',
            time: now - 7_200_000,
            ap: b.mac,
            ap_name: b.name,
            channel: 44,
            msg: `${client.hostname} connected to ${b.name}`,
        },
        {
            ...base,
            key: 'EVT_WU_Roam',
            time: now - 600_000,
            ap_from: b.mac,
            ap_from_name: b.name,
            ap_to: a.mac,
            ap_to_name: a.name,
            channel_from: 44,
            channel_to: 36,
            msg: `${client.hostname} roamed from ${b.name} to ${a.name}`,
        },
    ];
    return events.map((e) => JSON.stringify(e)).join('\n') + '\n';
}

function freePort(): Promise<number> {
    return new Promise((resolve, reject) => {
        const server = createServer();
        server.on('error', reject);
        server.listen(0, '127.0.0.1', () => {
            const address = server.address();
            server.close(() => resolve(typeof address === 'object' && address ? address.port : 0));
        });
    });
}

export interface Controller {
    url: string;
    /** Opens the console already signed in. */
    open(hash?: string): Promise<void>;
}

export const test = base.extend<{ seed: Seed; controller: Controller; ui: ConsolePage; noBrowserErrors: void }>({
    seed: [HOME, { option: true }],

    ui: async ({ page }, use) => use(new ConsolePage(page)),

    controller: async ({ seed, page }, use) => {
        const dir = await mkdtemp(join(tmpdir(), 'openunifi-e2e-'));
        await writeFile(join(dir, 'devices.json'), devicesFile(seed), { mode: 0o600 });
        if (seed.history) await writeFile(join(dir, 'client-events.jsonl'), eventsFile(seed), { mode: 0o600 });
        const admin = await freePort();
        const inform = await freePort();
        let log = '';
        const proc: ChildProcess = spawn(BIN, [
            '--data-dir',
            dir,
            '--listen-admin',
            `127.0.0.1:${admin}`,
            '--listen-inform',
            `127.0.0.1:${inform}`,
            '--discovery=false',
            '--admin-token',
            TOKEN,
            `--client-history=${seed.history ?? false}`,
        ]);
        proc.stdout?.on('data', (d) => (log += d));
        proc.stderr?.on('data', (d) => (log += d));
        const exited = new Promise<void>((done) => proc.once('exit', () => done()));
        const url = `http://127.0.0.1:${admin}`;
        try {
            await expect
                .poll(() =>
                    fetch(url + '/healthz').then(
                        (r) => r.ok,
                        () => false,
                    ),
                )
                .toBe(true)
                .catch((e) => {
                    throw new Error('controller did not start:\n' + log, { cause: e });
                });

            await use({
                url,
                async open(hash = '') {
                    await page.addInitScript((token) => window.sessionStorage.setItem('ou_token', token), TOKEN);
                    await page.goto(url + '/' + hash);
                },
            });
        } finally {
            // The page polls; closing it first keeps the shutdown out of its console.
            await page.close();
            proc.kill();
            await exited;
            await rm(dir, { recursive: true, force: true });
        }
    },

    // Any script error or CSP violation fails the test: the real server sends
    // the strict policy, so this is where an inline style or eval would show.
    noBrowserErrors: [
        async ({ page }, use) => {
            const errors: string[] = [];
            page.on('pageerror', (e) => errors.push(String(e)));
            page.on('console', (m) => {
                // A deliberate 401 is logged by the browser as a failed resource.
                if (m.type() === 'error' && !m.text().includes('status of 401')) errors.push(m.text());
            });
            await use();
            expect(errors).toEqual([]);
        },
        { auto: true },
    ],
});

export { expect };
