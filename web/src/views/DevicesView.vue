<script setup lang="ts">
import { computed, ref } from 'vue';
import NetworkMap from '../components/NetworkMap.vue';
import { useMapActions } from '../composables/useMapActions';
import { agoText, deviceName, normMac, stateOf, wifiStateText } from '../devices';
import { useConsoleStore } from '../useConsole';

const c = useConsoleStore();
const search = ref('');
const rows = computed(() => {
    const needle = search.value.trim().toLowerCase();
    return c.devices.filter(
        (d) => !needle || [d.name, d.mac, d.ip, d.model].some((v) => (v ?? '').toLowerCase().includes(needle)),
    );
});
const count = (mac: string) => c.network.find((a) => normMac(a.mac) === normMac(mac))?.clients.length ?? 0;
const { openAp, openClient } = useMapActions();
</script>

<template>
    <section class="view" id="devSection">
        <header class="view-head">
            <h1>Devices</h1>
            <input v-model="search" type="search" placeholder="Search name, MAC or IP" aria-label="Search devices" />
        </header>
        <div class="card">
            <NetworkMap
                variant="strip"
                :selected-ap="c.panelMac"
                label="Devices on the map"
                @ap="openAp"
                @client="openClient"
            />
        </div>
        <p v-for="mac in c.wlUnavailableDrafts" :key="mac" class="notice">
            An unsaved WiFi draft is kept for {{ mac }}, which is no longer managed.
            <button type="button" class="btn small" @click="c.openDevice(mac, 'wifi')">Open draft</button>
        </p>
        <div class="card scroll" tabindex="0" role="region" aria-label="Devices table">
            <table aria-label="Devices" id="devTable">
                <thead>
                    <tr>
                        <th scope="col">Device</th>
                        <th scope="col">Status</th>
                        <th scope="col">IP address</th>
                        <th scope="col">Clients</th>
                        <th scope="col">WiFi config</th>
                        <th scope="col">Last seen</th>
                    </tr>
                </thead>
                <tbody id="devRows">
                    <tr
                        v-for="d in rows"
                        :key="d.mac"
                        :class="{ selected: c.panelMac === d.mac }"
                        @click="c.openDevice(d.mac)"
                    >
                        <td>
                            <button type="button" class="link-btn" @click.stop="c.openDevice(d.mac)">
                                {{ deviceName(d) }}
                            </button>
                            <span class="sub mono">{{ d.model }} {{ d.mac }}</span>
                        </td>
                        <td>
                            <span class="chip" :class="'tone-' + stateOf(d.state).tone">{{
                                stateOf(d.state).label
                            }}</span>
                        </td>
                        <td class="mono">{{ d.ip || '\u2014' }}</td>
                        <td>{{ count(d.mac) }}</td>
                        <td>{{ d.state === 3 ? wifiStateText(d) : '\u2014' }}</td>
                        <td>{{ agoText(d.last_seen) }}</td>
                    </tr>
                    <tr v-if="!rows.length">
                        <td colspan="6" class="muted">
                            {{ c.devices.length ? 'no devices match' : 'no devices registered' }}
                        </td>
                    </tr>
                </tbody>
            </table>
        </div>
        <p v-if="(c.devError || c.devicesError) && !c.panelMac" class="alert" role="alert">
            {{ c.devError || c.devicesError }}
        </p>
    </section>
</template>
