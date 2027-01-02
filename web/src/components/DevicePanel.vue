<script setup lang="ts">
import { useMapActions } from '../composables/useMapActions';
import { computed } from 'vue';
import { agoText, draftDirty, normMac, stateOf, wifiStateText } from '../devices';
import { useConsoleStore, type PanelTab } from '../useConsole';
import ClientsPanel from './ClientsPanel.vue';
import NetworkMap from './NetworkMap.vue';
import WirelessCard from './WirelessCard.vue';

const c = useConsoleStore();
const device = computed(() => c.devices.find((d) => d.mac === c.panelMac));
const draft = computed(() => c.drafts[c.panelMac]);
const adopted = computed(() => device.value?.state === 3);
const dirty = computed(() => !!draft.value && draftDirty(draft.value, adopted.value));
// Edits made while online to fields that are now off screen.
const hiddenEdits = computed(
    () => !adopted.value && !!draft.value && draftDirty({ ...draft.value, name: draft.value.base.name }),
);
const saving = computed(() => !!c.saving[c.panelMac]);
const error = computed(() => [c.saveErrors[c.panelMac], c.devError || c.devicesError].filter(Boolean).join(' \u00b7 '));
const tabs: { id: PanelTab; label: string }[] = [
    { id: 'overview', label: 'Overview' },
    { id: 'settings', label: 'Settings' },
    { id: 'wifi', label: 'WiFi' },
    { id: 'clients', label: 'Clients' },
];
const clientCount = computed(() => c.network.find((a) => normMac(a.mac) === normMac(c.panelMac))?.clients.length ?? 0);
const { openClient } = useMapActions();
</script>

<template>
    <aside class="panel" id="devicePanel" aria-label="Device details">
        <header class="panel-head">
            <div>
                <h2>{{ device?.name || c.panelMac }}</h2>
                <span v-if="device" class="chip" :class="'tone-' + stateOf(device.state).tone">{{
                    stateOf(device.state).label
                }}</span>
                <span v-else class="chip tone-off">No longer managed</span>
            </div>
            <button type="button" class="icon-btn" aria-label="Close panel" @click="c.closePanel">&times;</button>
        </header>

        <div class="tabs" role="tablist" aria-label="Device sections">
            <button
                v-for="t in tabs"
                :key="t.id"
                type="button"
                role="tab"
                :aria-selected="c.panelTab === t.id"
                @click="c.openDevice(c.panelMac, t.id)"
            >
                {{ t.label }}
            </button>
        </div>

        <div v-if="c.panelTab === 'overview' && device" class="stack" role="tabpanel">
            <NetworkMap
                variant="focus"
                :selected-ap="device.mac"
                label="This access point and its clients"
                @client="openClient"
            />
            <dl class="facts">
                <dt>Model</dt>
                <dd>{{ device.model || '\u2014' }}</dd>
                <dt>Firmware</dt>
                <dd>{{ device.firmware || '\u2014' }}</dd>
                <dt>IP address</dt>
                <dd class="mono">{{ device.ip || '\u2014' }}</dd>
                <dt>MAC</dt>
                <dd class="mono">{{ device.mac }}</dd>
                <dt>Last seen</dt>
                <dd>{{ agoText(device.last_seen) }}</dd>
                <dt>WiFi config</dt>
                <dd>{{ wifiStateText(device) }}</dd>
                <dt>Clients</dt>
                <dd>{{ clientCount }}</dd>
                <template v-if="device.pending_command"
                    ><dt>Queued command</dt>
                    <dd>{{ device.pending_command }}</dd></template
                >
            </dl>
            <button type="button" class="btn danger" @click="c.forget(device.mac)">Forget device</button>
        </div>

        <div v-else-if="c.panelTab === 'settings' && device && draft" role="tabpanel">
            <form class="stack" id="settingsForm" @submit.prevent="c.saveSettings(device.mac)">
                <label class="field"
                    >Name<input v-model="draft.name" name="name" placeholder="e.g. Office ceiling"
                /></label>
                <template v-if="adopted">
                    <div class="pair">
                        <label class="field"
                            >LED brightness (0–100)<input
                                v-model="draft.ledBright"
                                name="led_bright"
                                type="number"
                                min="0"
                                max="100"
                                placeholder="100"
                        /></label>
                        <label class="field"
                            >LED colour<input v-model="draft.ledColor" name="led_color" placeholder="#0000ff"
                        /></label>
                    </div>
                    <label class="field"
                        >Regulatory country (ISO numeric, 0 = default)<input
                            v-model="draft.country"
                            name="regulatory_country_code"
                            type="number"
                            min="0"
                            max="999"
                    /></label>
                    <label class="field"
                        >SSH public keys<textarea
                            v-model="draft.keysText"
                            name="ssh_public_keys"
                            rows="3"
                            placeholder="One authorized_keys line per row"
                        ></textarea>
                    </label>
                    <button type="button" class="btn quiet small" @click="c.clearKeys(device.mac)">Clear keys</button>
                    <label class="field"
                        >SSH password ({{ device.ssh_password ? 'set' : 'not managed' }})<input
                            v-model="draft.sshPwd"
                            name="ssh_password"
                            type="password"
                            placeholder="Leave empty to keep"
                            autocomplete="new-password"
                    /></label>
                    <button type="button" class="btn quiet small" @click="c.clearSsh(device.mac)">
                        Stop managing password
                    </button>
                </template>
                <p v-else class="muted">More settings appear once the device is online.</p>
                <div class="actions">
                    <button type="submit" class="btn primary" id="settingsSave" :disabled="!dirty || saving">
                        {{ saving ? 'Saving\u2026' : 'Save changes' }}
                    </button>
                    <button
                        type="button"
                        class="btn"
                        :disabled="!dirty && !hiddenEdits"
                        @click="c.discardSettings(device.mac)"
                    >
                        Discard
                    </button>
                    <span v-if="dirty" class="muted">Unsaved changes</span>
                    <span v-if="hiddenEdits" class="muted"
                        >Unsaved changes to settings that are hidden while the device is offline</span
                    >
                </div>
            </form>
        </div>

        <div v-else-if="c.panelTab === 'wifi'" role="tabpanel"><WirelessCard /></div>

        <div v-else-if="c.panelTab === 'clients' && device" role="tabpanel">
            <ClientsPanel :key="device.mac" :mac="device.mac" />
        </div>

        <p v-if="error" class="alert" id="devError" role="alert">{{ error }}</p>
    </aside>
</template>
