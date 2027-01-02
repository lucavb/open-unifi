// Client sessions of the access points whose list is on screen.
import { ref, type Ref } from 'vue';
import { api, is401 } from '../api';
import type { ClientView, ClientsEnvelope } from '../types';
import { devicePath, message } from './shared';

export function useDeviceSessions(knownDeviceMacs: Ref<string[]>, halted: () => boolean) {
    const openClients = ref<Record<string, boolean>>({}); // mac -> list on screen
    const clientData = ref<Record<string, ClientView[]>>({}); // mac -> /clients
    const clientLoading = ref<Record<string, boolean>>({});
    const clientRowErrors = ref<Record<string, string>>({});
    const clientGenerations: Record<string, number> = {};
    async function loadDeviceClients(mac: string, force = false): Promise<void> {
        if (halted() || !openClients.value[mac] || !knownDeviceMacs.value.includes(mac)) {
            return;
        }
        if (clientLoading.value[mac] && !force) {
            return;
        }
        const generation = (clientGenerations[mac] ?? 0) + 1;
        clientGenerations[mac] = generation;
        clientLoading.value[mac] = true;
        clientRowErrors.value[mac] = '';
        try {
            const env = await api<ClientsEnvelope>(devicePath(mac) + '/clients');
            if (
                clientGenerations[mac] === generation &&
                openClients.value[mac] &&
                knownDeviceMacs.value.includes(mac)
            ) {
                clientData.value[mac] = env.clients ?? [];
            }
        } catch (e) {
            if (
                clientGenerations[mac] === generation &&
                openClients.value[mac] &&
                knownDeviceMacs.value.includes(mac) &&
                !is401(e)
            ) {
                clientRowErrors.value[mac] = message(e);
            } else if (clientGenerations[mac] === generation) {
                clientRowErrors.value[mac] = '';
            }
        } finally {
            if (clientGenerations[mac] === generation) {
                clientLoading.value[mac] = false;
            }
        }
    }

    // Prune forgotten devices and refresh only lists on screen. A response
    // for a closed list or removed AP is invalidated before it can repopulate state.
    function updateOpenClients(macList: string[] = knownDeviceMacs.value): void {
        const present = new Set(macList);
        for (const mac of Object.keys(openClients.value)) {
            if (!present.has(mac)) {
                clientGenerations[mac] = (clientGenerations[mac] ?? 0) + 1;
                delete openClients.value[mac];
                delete clientData.value[mac];
                delete clientLoading.value[mac];
                delete clientRowErrors.value[mac];
            }
        }
        for (const mac of Object.keys(openClients.value)) {
            void loadDeviceClients(mac);
        }
    }

    function refreshDeviceClients(mac: string): void {
        void loadDeviceClients(mac, true);
    }

    function showDeviceClients(mac: string): void {
        openClients.value[mac] = true;
        void loadDeviceClients(mac, true);
    }

    function hideDeviceClients(mac: string): void {
        clientGenerations[mac] = (clientGenerations[mac] ?? 0) + 1;
        delete openClients.value[mac];
        delete clientData.value[mac];
        delete clientLoading.value[mac];
        delete clientRowErrors.value[mac];
    }

    return {
        openClients,
        clientData,
        clientLoading,
        clientRowErrors,
        updateOpenClients,
        showDeviceClients,
        hideDeviceClients,
        refreshDeviceClients,
    };
}
