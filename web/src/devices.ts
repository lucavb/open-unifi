// Device-side pure helpers: state vocabulary, MAC identity, and the
// per-device settings draft (server values and in-progress edits).
import type { DeviceDraft, DeviceDraftFields, DevicePatch, DeviceView } from './types';

/** adminapi device states -> label + tone class. */
export const STATES: { [state: number]: { label: string; tone: Tone } | undefined } = {
    1: { label: 'Pending', tone: 'warn' },
    2: { label: 'Adopting', tone: 'busy' },
    3: { label: 'Online', tone: 'ok' },
    4: { label: 'Lost', tone: 'bad' },
};

export type Tone = 'ok' | 'bad' | 'warn' | 'busy' | 'off';

export function stateOf(state: number): { label: string; tone: Tone } {
    return STATES[state] ?? { label: 'Unknown (' + state + ')', tone: 'off' };
}

/** Separator- and case-insensitive MAC identity for joining API payloads. */
export function normMac(mac: string | undefined): string {
    return (mac ?? '').toLowerCase().replace(/[^0-9a-f]/g, '');
}

export function deviceName(d: { name?: string; mac: string }): string {
    return d.name || d.mac;
}

export function lastSeenText(unix?: number): string {
    return unix ? new Date(unix * 1000).toLocaleTimeString() : '\u2014';
}

/** "4s ago" / "26 min ago" relative to now; zero/absent means never. */
export function agoText(unix: number | undefined, now = Date.now()): string {
    if (!unix) return 'never';
    const s = Math.max(0, Math.floor(now / 1000 - unix));
    if (s < 60) return s + 's ago';
    if (s < 3600) return Math.floor(s / 60) + ' min ago';
    if (s < 86400) return Math.floor(s / 3600) + ' h ago';
    return Math.floor(s / 86400) + ' d ago';
}

export function wifiStateText(d: DeviceView): string {
    if (d.vaps_not_running?.length) return 'Not running: ' + d.vaps_not_running.join(', ');
    if (d.in_sync === true) return 'Up to date';
    if (d.in_sync === false) return 'Waiting for the device';
    return 'Unknown';
}

const FIELDS: (keyof DeviceDraftFields)[] = ['name', 'ledBright', 'ledColor', 'country', 'keysText'];

function fieldsOf(d: DeviceView): DeviceDraftFields {
    return {
        name: d.name ?? '',
        ledBright: d.led_override_color_brightness != null ? String(d.led_override_color_brightness) : '',
        ledColor: d.led_override_color ?? '',
        country: String(d.regulatory_country_code ?? 0),
        keysText: (d.ssh_public_keys ?? []).join('\n'),
    };
}

/** The SSH password is intentionally never copied from the wire. */
export function draftFrom(d: DeviceView): DeviceDraft {
    return { ...fieldsOf(d), sshPwd: '', base: fieldsOf(d) };
}

/**
 * Fields still holding what was just saved count as untouched again, so the
 * controller's normalised value replaces them. Later typing stays an edit.
 */
export function markSaved(draft: DeviceDraft, sent: DeviceDraftFields, editable = true): void {
    // Off screen fields were not sent, so they stay edits.
    for (const f of editable ? FIELDS : (['name'] as const)) draft.base[f] = String(sent[f]);
}

/** Untouched fields follow the server; edited fields keep the edit. */
export function reconcileDraft(draft: DeviceDraft, d: DeviceView): void {
    const fresh = fieldsOf(d);
    for (const f of FIELDS) {
        if (String(draft[f]) === draft.base[f]) draft[f] = fresh[f];
        draft.base[f] = fresh[f];
    }
}

/** `editable` is false while the device is not online: only its name is on screen. */
export function draftDirty(draft: DeviceDraft, editable = true): boolean {
    const changed = (f: keyof DeviceDraftFields) => String(draft[f]) !== draft.base[f];
    if (!editable) return changed('name');
    return draft.sshPwd !== '' || FIELDS.some(changed);
}

/** Only changed fields are sent; an emptied brightness or password means "keep". */
export function patchFrom(draft: DeviceDraft, editable = true): { error: string } | { patch: DevicePatch } {
    const patch: DevicePatch = {};
    const changed = (f: keyof DeviceDraftFields) => String(draft[f]) !== draft.base[f];
    if (changed('name')) patch.name = String(draft.name).trim();
    if (!editable) return { patch };
    if (changed('ledColor')) patch.led_override_color = String(draft.ledColor).trim();
    const bright = String(draft.ledBright).trim();
    if (changed('ledBright') && bright !== '') {
        if (!/^\d+$/.test(bright) || Number(bright) > 100) return { error: 'LED brightness must be 0..100' };
        patch.led_override_color_brightness = Number(bright);
    }
    if (changed('country')) {
        const raw = String(draft.country).trim() || '0';
        if (!/^\d+$/.test(raw) || Number(raw) > 999) return { error: 'Regulatory country must be 0..999' };
        patch.regulatory_country_code = Number(raw);
    }
    if (changed('keysText')) {
        patch.ssh_public_keys = draft.keysText
            .split('\n')
            .map((s) => s.trim())
            .filter((s) => s !== '');
    }
    if (draft.sshPwd !== '') patch.ssh_password = draft.sshPwd;
    return { patch };
}
