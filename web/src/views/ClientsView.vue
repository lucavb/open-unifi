<script setup lang="ts">
import { useMapActions } from '../composables/useMapActions';
import { computed } from 'vue';
import NetworkMap from '../components/NetworkMap.vue';
import { apText, clientName, dateTimeText, intervalAp, sinceText, spanText } from '../clients';
import { normMac } from '../devices';
import { useConsoleStore } from '../useConsole';
import type { AssignmentView } from '../types';

const c = useConsoleStore();
const selected = computed(() => c.siteClients.find((cl) => cl.mac === c.selectedClient));
const intervals = computed<AssignmentView[]>(() => c.clientHistory?.intervals ?? []);
const trail = computed(() => {
    const now = normMac(selected.value?.ap);
    return [...new Set(intervals.value.map((iv) => iv.ap))].filter((ap) => normMac(ap) !== now);
});

// The history as one proportional bar, colored by access point.
const segments = computed(() => {
    const list = intervals.value;
    if (!list.length) return [];
    const end = (iv: AssignmentView) => iv.to || Date.now();
    const total = list.reduce((sum, iv) => sum + Math.max(end(iv) - iv.from, 1), 0);
    const order = [...new Set(list.map((iv) => iv.ap))];
    let x = 0;
    return list.map((iv) => {
        const width = (Math.max(end(iv) - iv.from, 1) / total) * 100;
        const segment = {
            x,
            width,
            slot: (order.indexOf(iv.ap) % 4) + 1,
            title: intervalAp(iv) + ' \u00b7 ' + spanText(iv.from, iv.to),
        };
        x += width;
        return segment;
    });
});
const slotOf = (ap: string) => ([...new Set(intervals.value.map((iv) => iv.ap))].indexOf(ap) % 4) + 1;
const { openAp } = useMapActions();
</script>

<template>
    <section class="view" id="clientsSection">
        <header class="view-head">
            <h1>Clients</h1>
            <input
                v-model="c.clientSearch"
                type="search"
                placeholder="Search name, MAC, AP, SSID"
                aria-label="Search clients"
            />
        </header>
        <div class="card">
            <NetworkMap
                variant="strip"
                :selected-ap="selected?.ap"
                :selected-client="c.selectedClient"
                :trail="trail"
                label="Clients on the map"
                @ap="openAp"
                @client="c.selectClient"
            />
        </div>
        <div class="split">
            <div class="card scroll" tabindex="0" role="region" aria-label="Clients table">
                <table aria-label="Clients" id="clientRows">
                    <thead>
                        <tr>
                            <th scope="col">Client</th>
                            <th scope="col">State</th>
                            <th scope="col">AP</th>
                            <th scope="col">SSID</th>
                            <th scope="col">Channel</th>
                            <th scope="col">Connected</th>
                            <th scope="col">Last seen</th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr
                            v-for="cl in c.filteredClients"
                            :key="cl.mac"
                            class="client-line"
                            :class="{ selected: c.selectedClient === cl.mac }"
                        >
                            <td>
                                <button
                                    type="button"
                                    class="link-btn client-history-toggle"
                                    :aria-expanded="c.selectedClient === cl.mac"
                                    :aria-controls="c.selectedClient === cl.mac ? c.clientHistoryId(cl.mac) : undefined"
                                    :aria-label="
                                        (c.selectedClient === cl.mac
                                            ? 'Hide AP history for '
                                            : 'Show AP history for ') + clientName(cl.hostname, cl.mac)
                                    "
                                    @click="c.selectClient(cl.mac)"
                                >
                                    {{ clientName(cl.hostname, cl.mac) }}
                                </button>
                                <span v-if="cl.hostname" class="sub mono">{{ cl.mac }}</span>
                            </td>
                            <td>
                                <span class="chip" :class="cl.connected ? 'tone-ok' : 'tone-off'">{{
                                    cl.connected ? 'connected' : 'disconnected'
                                }}</span>
                            </td>
                            <td>{{ apText(cl.ap_name, cl.ap) }}</td>
                            <td>{{ cl.ssid || '\u2014' }}</td>
                            <td>{{ cl.channel ? cl.channel + (cl.radio ? ' (' + cl.radio + ')' : '') : '\u2014' }}</td>
                            <td>{{ cl.connected ? sinceText(cl.since) : '\u2014' }}</td>
                            <td class="mono">
                                {{ cl.last_seen ? new Date(cl.last_seen * 1000).toLocaleTimeString() : '\u2014' }}
                            </td>
                        </tr>
                        <tr v-if="!c.filteredClients.length">
                            <td colspan="7" class="muted">no clients recorded</td>
                        </tr>
                    </tbody>
                </table>
            </div>

            <aside
                v-if="c.selectedClient"
                :id="c.clientHistoryId(c.selectedClient)"
                class="card side"
                aria-label="Client history"
            >
                <h2>{{ clientName(selected?.hostname, c.selectedClient) }}</h2>
                <h3>Where it has been</h3>
                <div v-if="c.clientHistoryError" class="alert" role="alert">
                    {{ c.clientHistoryError }}
                    <button type="button" class="btn small" @click="c.refreshClientHistory">Try again</button>
                </div>
                <div v-else-if="!c.clientHistory" class="muted" role="status">Loading history&hellip;</div>
                <div v-else-if="!c.clientHistory.enabled" class="muted">
                    AP history is off. Start the controller with <code>--client-history</code> (or set
                    <code>OPEN_UNIFI_CLIENT_HISTORY=true</code>) to record which AP this client used over time.
                </div>
                <div v-else-if="!intervals.length" class="muted">no AP history recorded for this client yet</div>
                <template v-else>
                    <svg
                        class="timeline-bar"
                        viewBox="0 0 100 10"
                        preserveAspectRatio="none"
                        role="img"
                        aria-label="Time spent per access point, details in the list below"
                    >
                        <rect
                            v-for="(s, i) in segments"
                            :key="i"
                            :class="'slot-' + s.slot"
                            :x="s.x"
                            y="0"
                            :width="s.width"
                            height="10"
                        >
                            <title>{{ s.title }}</title>
                        </rect>
                    </svg>
                    <ol class="history">
                        <li v-for="(iv, i) in [...intervals].reverse()" :key="i" :class="'slot-' + slotOf(iv.ap)">
                            <b>{{ intervalAp(iv) }}</b>
                            <span>{{ dateTimeText(iv.from) }} – {{ iv.to ? dateTimeText(iv.to) : 'now' }}</span>
                            <span class="muted"
                                >{{ spanText(iv.from, iv.to) }}<template v-if="iv.ssid"> · {{ iv.ssid }}</template
                                ><template v-if="iv.channel"> · channel {{ iv.channel }}</template></span
                            >
                        </li>
                    </ol>
                </template>
            </aside>
        </div>
        <p class="alert" id="clientsError" v-show="c.clientsError">{{ c.clientsError }}</p>
    </section>
</template>
