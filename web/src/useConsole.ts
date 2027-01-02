// The console's composition root: the 5s polling loop (whoami → devices →
// wireless → pending → clients → events) with the auth gate (halted()
// zero-request guard), navigation and the device panel. Section state lives in
// composables/. App calls useConsole() exactly once and provides the store
// down; components read it through useConsoleStore().
import { computed, inject, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue';
import type { InjectionKey } from 'vue';
import { api, request, setAuthToken, is401 } from './api';
import { DEFAULT_EVENT_RANGE, EVENT_RANGES, useClientLog } from './composables/useClientLog';
import { useDeviceSessions } from './composables/useDeviceSessions';
import { useDeviceSettings } from './composables/useDeviceSettings';
import { useWlanEditor } from './composables/useWlanEditor';
import { devicePath, message, sectionError } from './composables/shared';
import { lastSeenText, normMac } from './devices';
import { buildNetwork } from './network';
import { useAuth } from './useAuth';
import type { DevicesEnvelope, DeviceUpsert, DeviceView, PendingEnvelope, PendingView, WhoAmI } from './types';
import { RADIUS_MODES, SECS } from './wireless';

const POLL_MS = 5000;

export const VIEWS = ['map', 'devices', 'clients', 'events', 'adopt'] as const;
export type View = (typeof VIEWS)[number];
export type PanelTab = 'overview' | 'settings' | 'wifi' | 'clients';

function viewFromHash(): View {
    const name = window.location.hash.replace(/^#\/?/, '');
    return (VIEWS as readonly string[]).includes(name) ? (name as View) : 'map';
}

export function useConsole() {
    const auth = useAuth();

    // ---- section state -------------------------------------------------------
    const globalError = ref('');
    const devError = ref(''); // a device action that failed
    const devicesError = ref(''); // the device list itself could not be loaded
    const devicesLoaded = ref(false);
    const pendingError = ref('');
    const addError = ref('');

    const devices = ref<DeviceView[]>([]);
    const view = ref<View>(viewFromHash());
    const panelMac = ref(''); // device whose side panel is open
    const panelTab = ref<PanelTab>('overview');
    const knownDeviceMacs = ref<string[]>([]);
    const pending = ref<PendingView[]>([]); // raw pending candidates
    const addMac = ref('');
    const addName = ref('');

    // ---- polling, auth-gated -------------------------------------------------

    const halted = () => auth.halted();
    const wlan = useWlanEditor(knownDeviceMacs, devices, halted);
    const log = useClientLog(halted);
    const sessions = useDeviceSessions(knownDeviceMacs, halted);
    const settings = useDeviceSettings(devices, refreshAll);
    const { loadClients, loadEvents } = log;

    async function refreshRound(): Promise<void> {
        // Zero-request guard: parked on the token box with no token saved.
        if (auth.halted()) {
            return;
        }
        try {
            const me = await api<WhoAmI>('/api/v1/whoami');
            globalError.value = '';
            auth.whoami.value =
                'server: ' +
                me.server +
                ' ' +
                me.version +
                (me.authConfigured ? ' \u00b7 auth enabled' : ' \u00b7 no auth');
            // The probe settles the auth state: auth configured without a token
            // parks the console (the data chain would just 401); no-auth servers
            // and a present token clear the park.
            if (me.authConfigured && !window.sessionStorage.getItem('ou_token')) {
                auth.needToken.value = true;
                auth.showToken('');
            } else {
                auth.needToken.value = false;
            }
        } catch (e) {
            // 401s are surfaced by the auth flow (showToken) only — they are not
            // data errors, so no section shows a red pill for them. api() has
            // already cleared the token and parked the console, so the guard
            // below halts this round instead of firing 401-after-401.
            if (!is401(e)) {
                globalError.value = message(e);
            } else {
                globalError.value = '';
            }
        }
        if (auth.halted()) {
            return;
        }
        try {
            const env = await api<DevicesEnvelope>('/api/v1/devices');
            const list = env.devices ?? [];
            knownDeviceMacs.value = list.map((device) => device.mac);
            devices.value = list;
            settings.syncDrafts(list);
            sessions.updateOpenClients(knownDeviceMacs.value);
            wlan.syncWlDevice(list);
            syncPanel();
            devError.value = '';
            devicesError.value = '';
            devicesLoaded.value = true;
            // WiFi settings hold secrets: fetch them only while they are on screen.
            if (panelMac.value && panelTab.value === 'wifi') await wlan.loadDeviceWireless();
        } catch (e) {
            devicesError.value = sectionError(e, 'devices: ');
        }
        if (auth.halted()) {
            return;
        }
        try {
            const env = await api<PendingEnvelope>('/api/v1/pending');
            pending.value = env.pending ?? [];
            pendingError.value = '';
        } catch (e) {
            if (!is401(e)) {
                pendingError.value = 'pending: ' + message(e);
            } else {
                pendingError.value = '';
            }
        }
        if (auth.halted()) {
            return;
        }
        await loadClients();
        await loadEvents();
    }

    // A timer tick and user action can arrive while a round is still running.
    // Share one promise and request at most one follow-up round in that case.
    let refreshPromise: Promise<void> | null = null;
    let refreshRequested = false;
    let disposed = false;
    async function refreshAll(): Promise<void> {
        if (refreshPromise) {
            refreshRequested = true;
            return refreshPromise;
        }
        refreshPromise = (async () => {
            do {
                refreshRequested = false;
                await refreshRound();
            } while (refreshRequested && !disposed);
        })();
        try {
            await refreshPromise;
        } finally {
            refreshPromise = null;
        }
    }

    // ---- devices: per-row actions ---------------------------------------------

    async function forget(mac: string): Promise<void> {
        if (!window.confirm('Forget this device? It is removed from the controller.')) {
            return;
        }
        devError.value = '';
        try {
            await request(devicePath(mac), { method: 'DELETE' });
            settings.dropDraft(mac);
            if (panelMac.value === mac) closePanel();
            await refreshAll();
        } catch (e) {
            devError.value = sectionError(e, 'Forget failed: ');
        }
    }

    // ---- navigation -------------------------------------------------------------

    function go(next: View): void {
        view.value = next;
        window.location.hash = '#/' + next;
    }

    function openDevice(mac: string, tab: PanelTab = 'overview'): void {
        const device = devices.value.find((d) => normMac(d.mac) === normMac(mac));
        const key = device?.mac ?? mac;
        panelMac.value = key;
        panelTab.value = tab;
        devError.value = '';
        if (device) settings.ensureDraft(device);
        if (tab === 'wifi') wlan.selectWlDevice(key);
    }

    function closePanel(): void {
        panelMac.value = '';
        devError.value = '';
    }

    // The panel of a removed device stays only while it holds a WiFi draft.
    function syncPanel(): void {
        const mac = panelMac.value;
        if (!mac || knownDeviceMacs.value.includes(mac)) return;
        if (!wlan.hasDirtyEditor(mac)) return closePanel();
        // The editor may last have shown another AP; it must match the header.
        wlan.selectWlDevice(mac);
        panelTab.value = 'wifi';
    }

    // The event filter belongs to the events page; elsewhere "recent" means all.
    watch(view, (next, previous) => {
        if (previous !== 'events' || next === 'events') return;
        if (!log.evKey.value && log.evRange.value === DEFAULT_EVENT_RANGE) return;
        log.evKey.value = '';
        log.evRange.value = DEFAULT_EVENT_RANGE;
        log.onEventFilterChange();
    });

    // ---- pending candidates ----------------------------------------------------

    async function adopt(p: PendingView): Promise<void> {
        pendingError.value = '';
        try {
            await request('/api/v1/pending/' + encodeURIComponent(p.mac) + '/adopt', { method: 'POST' });
            await refreshAll();
        } catch (e) {
            pendingError.value = sectionError(e, 'Adopt failed: ');
        }
    }

    // ---- add manually ------------------------------------------------------------

    async function addDevice(): Promise<void> {
        addError.value = '';
        try {
            const body: DeviceUpsert = { mac: addMac.value, name: addName.value };
            await request('/api/v1/devices', { method: 'POST', body });
            addMac.value = '';
            addName.value = '';
            await refreshAll();
        } catch (e) {
            addError.value = sectionError(e, 'Add failed: ');
        }
    }

    // ---- token -------------------------------------------------------------------

    function saveToken(): void {
        const t = auth.tokenInput.value.replace(/^Bearer\s+/i, '');
        setAuthToken(t);
        // The saved token passes the halted() guard, so this refresh is the
        // immediate full chain; an invalid token re-parks via the 401 path.
        void refreshAll();
    }

    // ---- lifecycle ------------------------------------------------------------------

    let timer: number | undefined;
    function onHashChange(): void {
        view.value = viewFromHash();
        closePanel();
    }
    function warnBeforeUnload(event: BeforeUnloadEvent): void {
        const hasDraft = wlan.hasWlanDraft() || settings.hasDeviceDraft();
        if (hasDraft) {
            event.preventDefault();
            event.returnValue = '';
        }
    }
    function schedulePoll(): void {
        if (disposed) return;
        timer = window.setTimeout(() => {
            timer = undefined;
            void refreshAll().finally(schedulePoll);
        }, POLL_MS);
    }
    onMounted(() => {
        window.addEventListener('beforeunload', warnBeforeUnload);
        window.addEventListener('hashchange', onHashChange);
        void refreshAll().finally(schedulePoll);
    });
    onBeforeUnmount(() => {
        disposed = true;
        window.removeEventListener('beforeunload', warnBeforeUnload);
        window.removeEventListener('hashchange', onHashChange);
        if (timer !== undefined) {
            window.clearTimeout(timer);
        }
    });

    // ---- the store (App provides it; templates see unwrapped ref values) ----------
    const network = computed(() => buildNetwork(devices.value, log.siteClients.value, pending.value));
    const candidates = computed(() => {
        const known = new Set(devices.value.map((d) => normMac(d.mac)));
        return pending.value.filter((p) => !known.has(normMac(p.mac)));
    });

    return reactive({
        ...wlan,
        ...log,
        ...sessions,
        ...settings,
        whoami: auth.whoami,
        showTokenBox: auth.showTokenBox,
        tokenInput: auth.tokenInput,
        needToken: auth.needToken,
        registerTokenFocus: auth.registerTokenFocus,
        saveToken,
        refreshAll,
        globalError,
        devError,
        devicesError,
        devicesLoaded,
        pendingError,
        addError,
        devices,
        view,
        go,
        panelMac,
        panelTab,
        openDevice,
        closePanel,
        network,
        forget,
        lastSeenText,
        clientHistoryId: (mac: string) => 'client-history-' + mac.replace(/[^A-Za-z0-9_-]/g, '-'),
        eventRanges: Object.keys(EVENT_RANGES),
        pending,
        candidates,
        isRegistered: (mac: string) => devices.value.some((d) => normMac(d.mac) === normMac(mac)),
        adopt,
        addMac,
        addName,
        addDevice,
        securitys: SECS,
        radiusModes: RADIUS_MODES,
    });
}

/** The store's type (reactive wrapper unwrapped for the injection key). */
export type ConsoleStore = ReturnType<typeof useConsole>;

export const CONSOLE_KEY: InjectionKey<ConsoleStore> = Symbol('open-unifi console store');

/** Component-side accessor: inject the store App provides. Throws rather
 *  than returning a nullable — a console component outside the root is a
 *  wiring bug, not a runtime state. */
export function useConsoleStore(): ConsoleStore {
    const store = inject(CONSOLE_KEY, null);
    if (store === null) {
        throw new Error('console component used outside the App root that provides CONSOLE_KEY');
    }
    return store;
}
