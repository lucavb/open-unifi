import { describe, expect, it } from 'vitest';
import { draftDirty, draftFrom, patchFrom, reconcileDraft } from './devices';
import { layoutMap, type MapVariant } from './mapLayout';
import { buildNetwork } from './network';
import type { DeviceView, SiteClientView } from './types';

const dev = (i: number, extra: Partial<DeviceView> = {}): DeviceView => ({
    mac: `aa:aa:aa:aa:aa:${10 + i}`,
    state: 3,
    ...extra,
});
const client = (i: number, ap: string): SiteClientView => ({
    mac: `11:22:33:44:55:${10 + i}`,
    connected: true,
    ap,
    channel: 36,
});

describe('map', () => {
    it('joins clients to their AP across MAC spellings and adds discovery-only candidates', () => {
        const net = buildNetwork(
            [dev(0)],
            [client(0, 'AAAAAAAAAA10'), { ...client(1, dev(0).mac), connected: false }],
            [{ mac: dev(0).mac }, { mac: 'bb:bb:bb:bb:bb:bb' }],
        );
        expect(net.map((a) => a.clients.length)).toEqual([1, 0]);
        expect(net[1]).toMatchObject({ candidate: true, tone: 'warn' });
    });

    it('keeps access points inside the canvas and apart for 1..40 of them', () => {
        for (const variant of ['orbit', 'strip', 'stack'] as MapVariant[]) {
            for (let n = 1; n <= 40; n += 1) {
                const devices = Array.from({ length: n }, (_, i) => dev(i));
                const clients = Array.from({ length: 20 }, (_, i) => client(i, devices[0].mac));
                const map = layoutMap(buildNetwork(devices, clients, []), variant);
                for (const node of map.nodes) {
                    for (const p of [node, ...node.clients]) {
                        expect(p.x).toBeGreaterThanOrEqual(0);
                        expect(p.x).toBeLessThanOrEqual(map.width);
                        expect(p.y).toBeGreaterThanOrEqual(0);
                        expect(p.y).toBeLessThanOrEqual(map.height);
                    }
                    expect(node.clients.length + node.hidden).toBe(node.ap.clients.length);
                    for (const other of map.nodes) {
                        if (other !== node)
                            expect(Math.hypot(other.x - node.x, other.y - node.y)).toBeGreaterThanOrEqual(90);
                    }
                }
            }
        }
    });

    it('collapses clients into counts above six access points', () => {
        const devices = Array.from({ length: 7 }, (_, i) => dev(i));
        const map = layoutMap(buildNetwork(devices, [client(0, devices[0].mac)], []), 'orbit');
        expect(map.nodes[0]).toMatchObject({ clients: [], hidden: 1 });
    });

    it('fans out the selected access point on a crowded map', () => {
        for (const n of [8, 20]) {
            const devices = Array.from({ length: n }, (_, i) => dev(i));
            const net = buildNetwork(devices, [client(0, devices[3].mac)], []);
            expect(layoutMap(net, 'orbit', devices[3].mac).nodes[3].clients).toHaveLength(1);
        }
    });

    it('always names the selected client in the focus view', () => {
        const clients = Array.from({ length: 12 }, (_, i) => client(i, dev(0).mac));
        const map = layoutMap(buildNetwork([dev(0)], clients, []), 'focus', dev(0).mac, clients[11].mac);
        expect(map.nodes[0].clients.map((c) => c.client.mac)).toContain(clients[11].mac);
    });
});

describe('device settings draft', () => {
    it('sends only changed fields and keeps edits across server refreshes', () => {
        const draft = draftFrom(dev(0, { name: 'Office', led_override_color: '#ff0000', ssh_password: 'server-side' }));
        expect(draft.sshPwd).toBe('');
        expect(draftDirty(draft)).toBe(false);
        draft.country = '276';
        reconcileDraft(draft, dev(0, { name: 'Renamed elsewhere', led_override_color: '#ff0000' }));
        expect(draft.name).toBe('Renamed elsewhere');
        expect(draft.country).toBe('276');
        expect(patchFrom(draft)).toEqual({ patch: { regulatory_country_code: 276 } });
    });

    it('rejects out-of-range values', () => {
        const draft = draftFrom(dev(0));
        draft.ledBright = '101';
        expect(patchFrom(draft)).toEqual({ error: 'LED brightness must be 0..100' });
    });
});

describe('settings drafts', () => {
    // Number inputs hand back numbers, not the strings the draft was filled with.
    it('keep following the server after a number field was saved', () => {
        const draft = draftFrom(dev(0));
        draft.country = 276 as unknown as string;
        reconcileDraft(draft, dev(0, { regulatory_country_code: 276 }));
        reconcileDraft(draft, dev(0, { regulatory_country_code: 840 }));
        expect(String(draft.country)).toBe('840');
        expect(draftDirty(draft)).toBe(false);
    });
});

describe('settings of a device that is not online', () => {
    it('only sends the name, the one field on screen', () => {
        const draft = draftFrom(dev(0));
        draft.name = 'Shed';
        draft.sshPwd = 'typed-while-online';
        draft.ledColor = '#ff0000';
        expect(patchFrom(draft, false)).toEqual({ patch: { name: 'Shed' } });
        expect(draftDirty({ ...draft, name: '' }, false)).toBe(false);
    });
});

describe('selecting a client', () => {
    const net = buildNetwork(
        [dev(0)],
        Array.from({ length: 22 }, (_, i) => client(i, dev(0).mac)),
        [],
    );
    const drawn = (selected: string) => layoutMap(net, 'orbit', '', selected).nodes[0].clients.map((p) => p.client.mac);

    it('does not move dots that are already drawn', () => {
        expect(drawn(net[0].clients[5].mac)).toEqual(drawn(''));
    });

    it('swaps a client that did not fit into the last place', () => {
        const hidden = net[0].clients[21].mac;
        expect(drawn(hidden)).toEqual([...drawn('').slice(0, -1), hidden]);
    });

    it('keeps it drawn in every layout', () => {
        const aps = Array.from({ length: 12 }, (_, i) => dev(i));
        for (const [variant, n] of [
            ['orbit', 4],
            ['orbit', 8],
            ['orbit', 12],
            ['strip', 5],
            ['strip', 12],
            ['stack', 3],
        ] as const) {
            const many = buildNetwork(
                aps.slice(0, n),
                Array.from({ length: 40 }, (_, i) => client(i, aps[0].mac)),
                [],
            );
            const wanted = many[0].clients[39].mac;
            const map = layoutMap(many, variant, aps[0].mac, wanted);
            expect(
                map.nodes[0].clients.map((p) => p.client.mac),
                `${variant} ${n}`,
            ).toContain(wanted);
        }
    });
});

describe('client dots on the orbit map', () => {
    it("never stack, leave the canvas or sit on their AP's labels", () => {
        const bad: string[] = [];
        for (let n = 2; n <= 10; n += 1) {
            for (let c = 1; c <= 22; c += 1) {
                const devices = Array.from({ length: n }, (_, i) => dev(i));
                const clients = devices.flatMap((d, i) =>
                    Array.from({ length: c }, (_, j) => ({ mac: `c${i}-${j}`, connected: true, ap: d.mac })),
                );
                // A crowded ring only draws the selected AP's clients, so select each side.
                for (const selected of devices) {
                    const map = layoutMap(buildNetwork(devices, clients, []), 'orbit', selected.mac);
                    const dots = map.nodes.flatMap((node) => node.clients);
                    const at = `${n} APs x ${c} clients`;
                    if (dots.some((a, i) => dots.slice(i + 1).some((b) => Math.hypot(a.x - b.x, a.y - b.y) < 14)))
                        bad.push(at + ': stacked');
                    if (dots.some((p) => p.x < 7 || p.x > map.width - 7 || p.y < 7 || p.y > map.height - 7))
                        bad.push(at + ': outside');
                    // Name and status of a typical name: two lines around labelY, about 70 units to each side.
                    if (
                        map.nodes.some((node) =>
                            node.clients.some(
                                (p) => Math.abs(p.x - node.x) < 70 && p.y > node.labelY - 12 && p.y < node.labelY + 22,
                            ),
                        )
                    )
                        bad.push(at + ': on labels');
                }
            }
        }
        expect(bad).toEqual([]);
    });
});
