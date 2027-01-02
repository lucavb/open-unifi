// Site-wide clients, one client's AP history, and the client event log.
import { computed, ref } from 'vue';
import { api, is401 } from '../api';
import type { ClientHistoryView, EventView, EventsEnvelope, SiteClientsEnvelope, SiteClientView } from '../types';
import { message } from './shared';

const EVENTS_LIMIT = 1000;

/** Time ranges of the event log filter (the official System Log's 1D/3D/1W/1M). */
export const DEFAULT_EVENT_RANGE = '1W';
export const EVENT_RANGES: Record<string, number> = {
    '1D': 86400,
    '3D': 3 * 86400,
    '1W': 7 * 86400,
    '1M': 30 * 86400,
};

export function useClientLog(halted: () => boolean) {
    // Site-wide clients + client event log (opt-in --client-history).
    const clientsError = ref('');
    const siteClients = ref<SiteClientView[]>([]);
    const clientSearch = ref('');
    const selectedClient = ref(''); // MAC whose AP history is open
    const clientHistory = ref<ClientHistoryView | null>(null);
    const clientHistoryError = ref('');
    let clientHistoryGeneration = 0;
    const eventsError = ref('');
    const eventsEnabled = ref<boolean | null>(null); // null until first fetch
    const events = ref<EventView[]>([]);
    let eventsRequestGeneration = 0;
    const evSearch = ref('');
    const evKey = ref('');
    const evRange = ref(DEFAULT_EVENT_RANGE);

    // ---- site-wide clients + client event log -----------------------------------

    async function loadClients(): Promise<void> {
        if (halted()) return;
        try {
            const env = await api<SiteClientsEnvelope>('/api/v1/clients');
            siteClients.value = env.clients ?? [];
            clientsError.value = '';
        } catch (e) {
            if (!is401(e)) {
                clientsError.value = 'clients: ' + message(e);
            } else {
                clientsError.value = '';
            }
        }
        if (selectedClient.value && !halted()) {
            await loadClientHistory();
        }
    }

    async function loadClientHistory(): Promise<void> {
        const mac = selectedClient.value;
        const generation = ++clientHistoryGeneration;
        if (halted()) return;
        if (!mac) {
            clientHistory.value = null;
            clientHistoryError.value = '';
            return;
        }
        clientHistoryError.value = '';
        try {
            const h = await api<ClientHistoryView>('/api/v1/clients/' + encodeURIComponent(mac) + '/history');
            if (selectedClient.value === mac && generation === clientHistoryGeneration) {
                clientHistory.value = h;
            }
        } catch (e) {
            if (selectedClient.value === mac && generation === clientHistoryGeneration && !is401(e)) {
                clientHistoryError.value = 'client history: ' + message(e);
            } else if (selectedClient.value === mac && generation === clientHistoryGeneration) {
                clientHistoryError.value = '';
            }
        }
    }

    function selectClient(mac: string): void {
        selectedClient.value = selectedClient.value === mac ? '' : mac;
        clientHistory.value = null;
        clientHistoryError.value = '';
        void loadClientHistory();
    }

    function refreshClientHistory(): void {
        void loadClientHistory();
    }

    async function loadEvents(): Promise<void> {
        if (halted()) return;
        const generation = ++eventsRequestGeneration;
        const range = evRange.value;
        const key = evKey.value;
        const since = Math.floor(Date.now() / 1000) - (EVENT_RANGES[range] ?? EVENT_RANGES['1W']);
        const q = new URLSearchParams({ since: String(since), limit: String(EVENTS_LIMIT) });
        if (key) {
            q.set('key', key);
        }
        const isCurrent = () =>
            generation === eventsRequestGeneration && key === evKey.value && range === evRange.value;
        try {
            const env = await api<EventsEnvelope>('/api/v1/events?' + q.toString());
            if (!isCurrent()) return;
            eventsEnabled.value = env.enabled;
            events.value = env.events ?? [];
            eventsError.value = '';
        } catch (e) {
            if (!isCurrent()) return;
            if (!is401(e)) {
                eventsError.value = 'events: ' + message(e);
            } else {
                eventsError.value = '';
            }
        }
    }

    /** Re-query when a server-side filter (event type, range) changes. */
    function onEventFilterChange(ev?: Event): void {
        const target = ev?.target;
        if (target instanceof HTMLSelectElement) {
            if (target.name === 'event_key') evKey.value = target.value;
            if (target.name === 'event_range') evRange.value = target.value;
        }
        void loadEvents();
    }

    const filteredClients = computed(() => {
        const needle = clientSearch.value.trim().toLowerCase();
        if (!needle) {
            return siteClients.value;
        }
        return siteClients.value.filter((cl) =>
            [cl.mac, cl.hostname, cl.ap, cl.ap_name, cl.ssid].some((v) => (v ?? '').toLowerCase().includes(needle)),
        );
    });

    const filteredEvents = computed(() => {
        const needle = evSearch.value.trim().toLowerCase();
        if (!needle) {
            return events.value;
        }
        return events.value.filter((ev) =>
            [
                ev.client,
                ev.hostname,
                ev.ap,
                ev.ap_name,
                ev.ap_from,
                ev.ap_from_name,
                ev.ap_to,
                ev.ap_to_name,
                ev.ssid,
                ev.msg,
            ].some((v) => (v ?? '').toLowerCase().includes(needle)),
        );
    });

    return {
        clientsError,
        siteClients,
        clientSearch,
        filteredClients,
        selectedClient,
        clientHistory,
        clientHistoryError,
        selectClient,
        refreshClientHistory,
        eventsError,
        eventsEnabled,
        events,
        filteredEvents,
        evSearch,
        evKey,
        evRange,
        onEventFilterChange,
        loadClients,
        loadEvents,
    };
}
