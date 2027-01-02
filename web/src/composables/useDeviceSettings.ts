// Per-device settings drafts: polls refresh untouched fields, saves send
// only what changed.
import { ref, type Ref } from 'vue';
import { request } from '../api';
import { draftDirty, draftFrom, markSaved, patchFrom, reconcileDraft } from '../devices';
import type { DeviceDraft, DevicePatch, DeviceView } from '../types';
import { devicePath, sectionError } from './shared';

export function useDeviceSettings(devices: Ref<DeviceView[]>, refreshAll: () => Promise<void>) {
    const drafts = ref<Record<string, DeviceDraft>>({});
    // By MAC, so one AP's save or failure never shows on another's panel.
    const saving = ref<Record<string, boolean>>({});
    const saveErrors = ref<Record<string, string>>({});

    function ensureDraft(device: DeviceView): void {
        if (!drafts.value[device.mac]) drafts.value[device.mac] = draftFrom(device);
    }
    function dropDraft(mac: string): void {
        delete drafts.value[mac];
        delete saveErrors.value[mac];
    }
    function hasDeviceDraft(): boolean {
        return Object.values(drafts.value).some((draft) => draftDirty(draft));
    }

    function syncDrafts(list: DeviceView[]): void {
        const byMac = new Map(list.map((d) => [d.mac, d]));
        for (const mac of Object.keys(drafts.value)) {
            const device = byMac.get(mac);
            if (device) reconcileDraft(drafts.value[mac], device);
            else delete drafts.value[mac];
        }
    }

    async function patchDevice(mac: string, body: DevicePatch, failure: string, saved: () => void): Promise<void> {
        delete saveErrors.value[mac];
        saving.value[mac] = true;
        try {
            await request(devicePath(mac), { method: 'PATCH', body });
            saved();
            await refreshAll();
        } catch (e) {
            saveErrors.value[mac] = sectionError(e, failure);
        } finally {
            delete saving.value[mac];
        }
    }

    async function saveSettings(mac: string): Promise<void> {
        const draft = drafts.value[mac];
        if (!draft) return;
        delete saveErrors.value[mac];
        const editable = devices.value.find((d) => d.mac === mac)?.state === 3;
        const result = patchFrom(draft, editable);
        if ('error' in result) {
            saveErrors.value[mac] = result.error;
            return;
        }
        const sent = { ...draft };
        await patchDevice(mac, result.patch, 'Save failed: ', () => {
            markSaved(draft, sent, editable);
            // Typing done while the save was pending stays dirty.
            if (editable && draft.sshPwd === sent.sshPwd) draft.sshPwd = '';
        });
    }

    function discardSettings(mac: string): void {
        const device = devices.value.find((d) => d.mac === mac);
        if (device) drafts.value[mac] = draftFrom(device);
        delete saveErrors.value[mac];
    }

    async function clearKeys(mac: string): Promise<void> {
        if (!window.confirm('Clear managed SSH public keys for this device?')) {
            return;
        }
        await patchDevice(mac, { ssh_public_keys: [] }, 'SSH keys clear failed: ', () => {
            const draft = drafts.value[mac];
            if (draft) draft.keysText = draft.base.keysText = '';
        });
    }

    async function clearSsh(mac: string): Promise<void> {
        if (!window.confirm("Stop managing this device's SSH password? The device will keep its current password.")) {
            return;
        }
        // A password left in the field would switch management back on at the next save.
        await patchDevice(mac, { ssh_password: '' }, 'Stop managing SSH password failed: ', () => {
            const draft = drafts.value[mac];
            if (draft) draft.sshPwd = '';
        });
    }

    return {
        drafts,
        saving,
        saveErrors,
        ensureDraft,
        dropDraft,
        hasDeviceDraft,
        syncDrafts,
        saveSettings,
        discardSettings,
        clearKeys,
        clearSsh,
    };
}
