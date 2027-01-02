// WiFi editor of one access point at a time: per-device drafts kept in page
// memory (they hold secrets), conflict detection against polls, and saves
// that keep edits typed while the request was pending.
import { computed, ref, type Ref } from 'vue';
import { api, is401 } from '../api';
import type { DeviceView, WlansEnvelope, WlanRowState } from '../types';
import { collectWlans, defaultWlanRow, rowFromWlan } from '../wireless';
import { deviceWirelessPath, message } from './shared';

const WL_MAC_KEY = 'ou_wl_mac';

interface WlanEditor {
    rows: WlanRowState[];
    baseline: WlanRowState[];
    latestServer: WlanRowState[];
    hasServer: boolean;
    conflict: boolean;
    loading: boolean;
    saving: boolean;
    error: string;
    loadGeneration: number;
    saveGeneration: number;
}

function cloneWlanRows(rows: WlanRowState[]): WlanRowState[] {
    return rows.map((row) => ({
        ...row,
        acct: row.acct
            ? {
                  ...row.acct,
                  ...(row.acct.acct_servers !== undefined
                      ? { acct_servers: row.acct.acct_servers.map((server) => ({ ...server })) }
                      : {}),
              }
            : null,
        preserved: { ...row.preserved },
    }));
}

function sameWlanRows(a: WlanRowState[], b: WlanRowState[]): boolean {
    return JSON.stringify(a) === JSON.stringify(b);
}

function reconcileSubmittedRows(
    currentRows: WlanRowState[],
    submittedRows: WlanRowState[],
    savedRows: WlanRowState[],
): void {
    const savedByClientId = new Map(savedRows.map((row) => [row.clientId, row]));
    for (const submitted of submittedRows) {
        const saved = savedByClientId.get(submitted.clientId);
        const current = currentRows.find((row) => row.clientId === submitted.clientId);
        if (!saved || !current) continue;

        // Reconcile server-owned identity/band/DAS without replacing editable
        // values typed since the request started. A removed row has no live match;
        // a newly added row has no submitted identity and cannot be confused for it.
        current.preserved = { ...saved.preserved };
        if (current.security === submitted.security && saved.security === submitted.security) {
            const savedCopy = cloneWlanRows([saved])[0];
            current.acct = savedCopy.acct;
        }
    }
}

function editorFromEnv(
    env: WlansEnvelope,
    previousRows: WlanRowState[] = [],
    alignToSubmittedOrder = false,
): WlanRowState[] {
    const wireRows = env.wlans ?? [];
    if (wireRows.length === 0) {
        const empty = defaultWlanRow();
        if (previousRows.length === 1) empty.clientId = previousRows[0].clientId;
        return [empty];
    }
    return wireRows.map((wireRow, index) => {
        const row = rowFromWlan(wireRow);
        const identityById =
            wireRow.id === undefined
                ? undefined
                : previousRows.find((previous) => previous.preserved.id === wireRow.id);
        const previousAtIndex = previousRows[index];
        // GET snapshots prefer server identity; for rows that have never had an
        // ID, preserve their prior client key by position. A PUT response is
        // correlated to the exact submitted snapshot's order, then reconciliation
        // back into the live editor uses clientId (never its current index).
        const identityByPosition = alignToSubmittedOrder
            ? previousAtIndex
            : wireRow.id === undefined && previousAtIndex?.preserved.id === undefined
              ? previousAtIndex
              : undefined;
        const identity = identityById ?? identityByPosition;
        if (identity) row.clientId = identity.clientId;
        return row;
    });
}

function emptyEditor(): WlanEditor {
    const rows = [defaultWlanRow()];
    return {
        rows: cloneWlanRows(rows),
        baseline: cloneWlanRows(rows),
        latestServer: cloneWlanRows(rows),
        hasServer: false,
        conflict: false,
        loading: false,
        saving: false,
        error: '',
        loadGeneration: 0,
        saveGeneration: 0,
    };
}

export function useWlanEditor(knownDeviceMacs: Ref<string[]>, devices: Ref<DeviceView[]>, halted: () => boolean) {
    const globalWlError = ref('');
    const wlMac = ref(window.sessionStorage.getItem(WL_MAC_KEY) || '');
    // WLAN row state includes secrets, so drafts live only in this page's
    // memory and are never written to sessionStorage/localStorage.
    const wlanEditors = ref<Record<string, WlanEditor>>({});
    const wlanDraftRevision = ref(0);
    const wlans = ref<WlanRowState[]>([]);
    const wlDirty = computed(() => {
        void wlanDraftRevision.value;
        const editor = getCurrentWlanEditor();
        return !!editor && !sameWlanRows(wlans.value, editor.baseline);
    });
    const wlConflict = computed(() => !!getCurrentWlanEditor()?.conflict);
    const wlLoading = computed(() => !!getCurrentWlanEditor()?.loading);
    const wlSaving = computed(() => !!getCurrentWlanEditor()?.saving);
    const wlLoadError = computed(
        () => !!getCurrentWlanEditor()?.error.startsWith('Wireless settings could not be loaded:'),
    );
    const wlUnavailable = computed(() => !!wlMac.value && !knownDeviceMacs.value.includes(wlMac.value));
    const wlUnavailableDrafts = computed(() => {
        void wlanDraftRevision.value;
        return Object.keys(wlanEditors.value).filter(
            (mac) =>
                !knownDeviceMacs.value.includes(mac) &&
                !devices.value.some((device) => device.mac === mac) &&
                !sameWlanRows(wlanEditors.value[mac].rows, wlanEditors.value[mac].baseline),
        );
    });
    const wlError = computed(() => getCurrentWlanEditor()?.error || globalWlError.value);

    function getCurrentWlanEditor(): WlanEditor | undefined {
        return wlMac.value ? wlanEditors.value[wlMac.value] : undefined;
    }
    function getOrCreateWlanEditor(mac: string): WlanEditor {
        if (!wlanEditors.value[mac]) {
            wlanEditors.value[mac] = emptyEditor();
        }
        // Read back through the reactive ref: returning the assignment expression
        // above would expose the raw object on first creation.
        return wlanEditors.value[mac];
    }
    function setEditorRows(mac: string, editor: WlanEditor, rows: WlanRowState[]): void {
        editor.rows = rows;
        if (wlMac.value === mac) {
            wlans.value = rows;
            // Keep the row array used by v-model and the per-device draft identical.
            editor.rows = wlans.value;
        }
    }
    function activateWlanEditor(mac: string): WlanEditor | undefined {
        if (!mac) {
            wlans.value = [];
            return undefined;
        }
        const editor = getOrCreateWlanEditor(mac);
        wlans.value = editor.rows;
        editor.rows = wlans.value;
        return editor;
    }

    // ---- wireless / VLAN -----------------------------------------------------------

    // Keep a dirty editor selected if its device was removed. Drafts are
    // retained in memory and shown as unavailable until explicitly discarded.
    function syncWlDevice(list: DeviceView[]): void {
        const current = wlMac.value;
        const editor = current ? wlanEditors.value[current] : undefined;
        if (current && list.some((d) => d.mac === current)) {
            return;
        }
        if (current && editor && !sameWlanRows(editor.rows, editor.baseline)) {
            return;
        }
        setWlDevice('');
    }

    function setWlDevice(mac: string): void {
        wlMac.value = mac;
        if (mac) {
            window.sessionStorage.setItem(WL_MAC_KEY, mac);
            activateWlanEditor(mac);
        } else {
            window.sessionStorage.removeItem(WL_MAC_KEY);
            activateWlanEditor('');
        }
    }

    async function loadDeviceWireless(mac = wlMac.value): Promise<void> {
        if (!mac || halted()) {
            return;
        }
        const editor = getOrCreateWlanEditor(mac);
        if (wlMac.value === mac) activateWlanEditor(mac);
        if (editor.saving || !knownDeviceMacs.value.includes(mac)) return;
        const generation = ++editor.loadGeneration;
        editor.loading = true;
        try {
            const env = await api<WlansEnvelope>(deviceWirelessPath(mac));
            if (wlMac.value !== mac || editor.loadGeneration !== generation || editor.saving) return;
            const remoteRows = editorFromEnv(env, editor.baseline);
            editor.latestServer = cloneWlanRows(remoteRows);
            if (!editor.hasServer) {
                const untouched = sameWlanRows(editor.rows, editor.baseline);
                editor.baseline = cloneWlanRows(remoteRows);
                if (untouched) {
                    setEditorRows(mac, editor, cloneWlanRows(remoteRows));
                }
                editor.conflict = !sameWlanRows(wlMac.value === mac ? wlans.value : editor.rows, remoteRows);
            } else if (sameWlanRows(wlMac.value === mac ? wlans.value : editor.rows, editor.baseline)) {
                setEditorRows(mac, editor, cloneWlanRows(remoteRows));
                editor.baseline = cloneWlanRows(remoteRows);
                editor.conflict = false;
            } else {
                // Polls never replace an unsaved draft. Surface only a change that
                // differs from the version on which that draft was based.
                editor.conflict = !sameWlanRows(remoteRows, editor.baseline);
            }
            editor.hasServer = true;
            editor.error = '';
        } catch (e) {
            if (wlMac.value === mac && editor.loadGeneration === generation && !is401(e)) {
                editor.error = 'Wireless settings could not be loaded: ' + message(e);
            } else if (wlMac.value === mac && editor.loadGeneration === generation) {
                editor.error = '';
            }
        } finally {
            if (editor.loadGeneration === generation) editor.loading = false;
        }
    }

    function selectWlDevice(mac: string): void {
        if (mac !== wlMac.value) setWlDevice(mac);
        void loadDeviceWireless(mac);
    }

    function addWlanRow(): void {
        wlans.value.push(defaultWlanRow());
        markWlanDraftChanged();
    }

    function removeWlan(i: number): void {
        wlans.value.splice(i, 1);
        markWlanDraftChanged();
    }

    function markWlanDraftChanged(): void {
        wlanDraftRevision.value += 1;
    }

    function discardWlanChanges(): void {
        const editor = getCurrentWlanEditor();
        if (!editor) return;
        const restore = editor.hasServer ? editor.latestServer : editor.baseline;
        setEditorRows(wlMac.value, editor, cloneWlanRows(restore));
        editor.baseline = cloneWlanRows(restore);
        editor.conflict = false;
        editor.error = '';
    }

    function reloadWirelessVersion(): void {
        const editor = getCurrentWlanEditor();
        if (!editor?.hasServer) {
            void loadDeviceWireless();
            return;
        }
        setEditorRows(wlMac.value, editor, cloneWlanRows(editor.latestServer));
        editor.baseline = cloneWlanRows(editor.latestServer);
        editor.conflict = false;
        editor.error = '';
    }

    function retryWirelessLoad(): void {
        void loadDeviceWireless();
    }

    async function saveWlans(overwrite = false): Promise<void> {
        if (halted()) return;
        const mac = wlMac.value;
        const editor = mac ? wlanEditors.value[mac] : undefined;
        if (!mac || !editor) {
            globalWlError.value = 'Select a device first.';
            return;
        }
        globalWlError.value = '';
        if (!knownDeviceMacs.value.includes(mac)) {
            editor.error = 'This device is no longer managed. Its draft is kept, but it cannot be saved.';
            return;
        }
        if (!editor.hasServer) {
            editor.error = "Wait until the device's wireless settings have loaded before saving.";
            return;
        }
        if (editor.saving) return;
        if (editor.conflict && !overwrite) {
            editor.error =
                'The server settings changed while you were editing. Review the latest version before saving.';
            return;
        }
        const sentRows = cloneWlanRows(wlans.value);
        const collected = collectWlans(sentRows);
        if ('error' in collected) {
            editor.error = collected.error;
            return;
        }
        const generation = ++editor.saveGeneration;
        ++editor.loadGeneration; // invalidate any GET started before this save
        editor.loading = false;
        editor.saving = true;
        editor.error = '';
        try {
            const saved = await api<WlansEnvelope>(deviceWirelessPath(mac), {
                method: 'PUT',
                body: collected,
            });
            if (editor.saveGeneration !== generation) return;
            const savedRows = editorFromEnv(saved, sentRows, true);
            editor.latestServer = cloneWlanRows(savedRows);
            editor.baseline = cloneWlanRows(savedRows);
            if (sameWlanRows(editor.rows, sentRows)) {
                setEditorRows(mac, editor, cloneWlanRows(savedRows));
            } else {
                reconcileSubmittedRows(editor.rows, sentRows, savedRows);
            }
            wlanDraftRevision.value += 1;
            // Any typing performed while PUT was pending remains in rows and is
            // now dirty against the returned server snapshot.
            editor.conflict = false;
            editor.hasServer = true;
        } catch (e) {
            if (editor.saveGeneration === generation && !is401(e)) {
                editor.error = 'Save failed: ' + message(e);
            } else if (editor.saveGeneration === generation) {
                editor.error = '';
            }
        } finally {
            if (editor.saveGeneration === generation) editor.saving = false;
        }
    }

    /** Unsaved or in-flight edits that leaving the page would lose. */
    function hasWlanDraft(): boolean {
        return Object.values(wlanEditors.value).some(
            (editor) => editor.saving || !sameWlanRows(editor.rows, editor.baseline),
        );
    }
    /** True while a removed device still holds edits. */
    function hasDirtyEditor(mac: string): boolean {
        const editor = wlanEditors.value[mac];
        return !!editor && !sameWlanRows(editor.rows, editor.baseline);
    }

    const wlCanSave = computed(() => {
        void wlanDraftRevision.value;
        const editor = getCurrentWlanEditor();
        return (
            !!editor &&
            editor.hasServer &&
            !editor.saving &&
            !editor.conflict &&
            !wlUnavailable.value &&
            !sameWlanRows(wlans.value, editor.baseline)
        );
    });
    const wlCanOverwrite = computed(() => {
        void wlanDraftRevision.value;
        const editor = getCurrentWlanEditor();
        return (
            !!editor &&
            editor.hasServer &&
            editor.conflict &&
            !editor.saving &&
            !wlUnavailable.value &&
            !sameWlanRows(wlans.value, editor.baseline)
        );
    });

    return {
        wlMac,
        wlans,
        wlDirty,
        wlConflict,
        wlLoading,
        wlSaving,
        wlLoadError,
        wlUnavailable,
        wlUnavailableDrafts,
        wlError,
        wlCanSave,
        wlCanOverwrite,
        syncWlDevice,
        selectWlDevice,
        loadDeviceWireless,
        addWlanRow,
        removeWlan,
        markWlanDraftChanged,
        saveWlans,
        discardWlanChanges,
        reloadWirelessVersion,
        retryWirelessLoad,
        hasWlanDraft,
        hasDirtyEditor,
    };
}
