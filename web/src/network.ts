// The logical network the map draws: controller -> access point -> client.
// The controller has no uplink data, so this is association, not cabling.
import { deviceName, normMac, stateOf, type Tone } from './devices';
import type { DeviceView, PendingView, SiteClientView } from './types';

export interface MapClient {
    mac: string;
    name: string;
    band: '2g' | '5g' | 'unknown';
    ssid: string;
}

export interface MapAp {
    mac: string;
    name: string;
    model: string;
    tone: Tone;
    status: string;
    /** Pending: heard from, not registered; no device record yet. */
    candidate: boolean;
    clients: MapClient[];
}

export function bandOf(channel: number | undefined): MapClient['band'] {
    if (!channel) return 'unknown';
    return channel <= 14 ? '2g' : '5g';
}

export function buildNetwork(devices: DeviceView[], clients: SiteClientView[], pending: PendingView[]): MapAp[] {
    const aps: MapAp[] = devices.map((d) => {
        const state = stateOf(d.state);
        return {
            mac: d.mac,
            name: deviceName(d),
            model: d.model ?? '',
            tone: state.tone,
            status: state.label,
            candidate: false,
            clients:
                d.state === 3
                    ? clients
                          .filter((c) => c.connected && normMac(c.ap) === normMac(d.mac))
                          .map((c) => ({
                              mac: c.mac,
                              name: c.hostname || c.mac,
                              band: bandOf(c.channel),
                              ssid: c.ssid ?? '',
                          }))
                    : [],
        };
    });
    const known = new Set(devices.map((d) => normMac(d.mac)));
    for (const p of pending) {
        if (known.has(normMac(p.mac))) continue;
        aps.push({
            mac: p.mac,
            name: p.name || p.mac,
            model: '',
            tone: 'warn',
            status: 'Waiting to be adopted',
            candidate: true,
            clients: [],
        });
    }
    return aps;
}
