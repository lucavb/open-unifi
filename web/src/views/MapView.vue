<script setup lang="ts">
import { computed, ref } from 'vue';
import NetworkMap from '../components/NetworkMap.vue';
import { useMapActions } from '../composables/useMapActions';
import { eventDescription, dateTimeText } from '../clients';
import { agoText, deviceName, normMac } from '../devices';
import { useConsoleStore } from '../useConsole';

const c = useConsoleStore();
const online = computed(() => c.devices.filter((d) => d.state === 3).length);
const connected = computed(() => c.siteClients.filter((cl) => cl.connected));
const bands = computed(() => {
    const clients = c.network.flatMap((a) => a.clients);
    const five = clients.filter((x) => x.band === '5g').length;
    const two = clients.filter((x) => x.band === '2g').length;
    const total = five + two;
    return { five, two, total, share: total ? (five / total) * 100 : 0 };
});
const lost = computed(() => c.devices.filter((d) => d.state === 4));
const unhealthy = computed(() => c.devices.filter((d) => d.state === 3 && d.vaps_not_running?.length));

const find = ref('');
const matches = computed(() => {
    const needle = find.value.trim().toLowerCase();
    if (!needle) return [];
    return c.siteClients
        .filter((cl) => [cl.hostname, cl.mac].some((v) => (v ?? '').toLowerCase().includes(needle)))
        .slice(0, 5);
});
const picked = ref('');
const pickedClient = computed(() => c.siteClients.find((cl) => normMac(cl.mac) === normMac(picked.value)));

// "All fine" and "none yet" are only true of a list that just loaded.
const current = computed(() => c.devicesLoaded && !c.devicesError && !c.pendingError);
const { openAp, openClient } = useMapActions();
function pick(mac: string): void {
    picked.value = mac;
    find.value = '';
}
</script>

<template>
    <div class="view">
        <header class="view-head">
            <h1>Network map</h1>
            <div class="search">
                <input v-model="find" type="search" placeholder="Find a client" aria-label="Find a client on the map" />
                <ul v-if="matches.length" class="matches">
                    <li v-for="m in matches" :key="m.mac">
                        <button type="button" @click="pick(m.mac)">{{ m.hostname || m.mac }}</button>
                    </li>
                </ul>
            </div>
        </header>

        <p v-if="c.devicesError" class="alert" role="alert">
            {{ c.devicesError }}<template v-if="c.devicesLoaded">. Showing what was last loaded.</template>
        </p>
        <p v-if="c.pendingError" class="alert" role="alert">{{ c.pendingError }}</p>
        <p v-if="c.clientsError" class="alert" role="alert">{{ c.clientsError }}</p>

        <div class="tiles">
            <div class="tile">
                <strong>{{ c.devicesLoaded ? `${online} / ${c.devices.length}` : '\u2014' }}</strong><span
                    >access points online</span
                >
            </div>
            <div class="tile">
                <strong>{{ connected.length }}</strong><span>clients connected</span>
            </div>
            <div class="tile">
                <strong>{{ bands.five }} <small>·</small> {{ bands.two }}</strong>
                <span>on 5 GHz · on 2.4 GHz</span>
                <svg
                    v-if="bands.total"
                    class="meter"
                    viewBox="0 0 100 6"
                    preserveAspectRatio="none"
                    role="img"
                    :aria-label="`${bands.five} clients on 5 GHz, ${bands.two} on 2.4 GHz`"
                >
                    <rect class="fill-2g" x="0" y="0" width="100" height="6" />
                    <rect class="fill-5g" x="0" y="0" :width="bands.share" height="6" />
                </svg>
            </div>
            <div class="tile" :class="{ attention: c.candidates.length }">
                <strong>{{ c.candidates.length }}</strong><span>waiting to be adopted</span>
            </div>
        </div>

        <div class="split">
            <div class="card hero">
                <div v-if="pickedClient" class="found" role="status">
                    {{ pickedClient.hostname || pickedClient.mac }} is
                    {{ pickedClient.connected ? 'on' : 'no longer connected; last on' }}
                    {{ pickedClient.ap_name || pickedClient.ap }}
                    <button type="button" class="btn small" @click="openClient(pickedClient.mac)">Details</button>
                    <button type="button" class="btn small quiet" @click="picked = ''">Clear</button>
                </div>
                <NetworkMap
                    :selected-ap="pickedClient?.ap || c.panelMac"
                    :selected-client="picked"
                    @ap="openAp"
                    @client="openClient"
                />
            </div>

            <div class="side">
                <section class="card" aria-label="Needs attention">
                    <h2>Needs attention</h2>
                    <p v-if="current && !lost.length && !unhealthy.length && !c.candidates.length" class="all-good">
                        Everything looks fine.
                    </p>
                    <div v-for="d in lost" :key="d.mac" class="need tone-bad">
                        <b>{{ deviceName(d) }} is not responding</b>
                        <span>Last seen {{ agoText(d.last_seen) }}. Check power and cable.</span>
                        <button type="button" class="btn small" @click="c.openDevice(d.mac)">View device</button>
                    </div>
                    <div v-for="d in unhealthy" :key="d.mac" class="need tone-warn">
                        <b>{{ deviceName(d) }}: WiFi not fully running</b>
                        <span>A restart of the access point may be needed.</span>
                        <button type="button" class="btn small" @click="c.openDevice(d.mac)">View device</button>
                    </div>
                    <div v-if="c.candidates.length" class="need tone-warn">
                        <b>{{
                            c.candidates.length === 1
                                ? 'A new device was found'
                                : c.candidates.length + ' new devices were found'
                        }}</b>
                        <span class="mono">{{ c.candidates[0].mac }}</span>
                        <button type="button" class="btn small primary" @click="c.go('adopt')">Review</button>
                    </div>
                </section>

                <section class="card" aria-label="Recent activity">
                    <h2>Recent activity</h2>
                    <p v-if="c.eventsError" class="alert">{{ c.eventsError }}</p>
                    <p v-else-if="c.eventsEnabled === false" class="muted">Client history is off.</p>
                    <p v-else-if="!c.events.length" class="muted">Nothing yet.</p>
                    <ol v-else class="feed">
                        <li v-for="(ev, i) in c.events.slice(0, 6)" :key="ev.time + ev.client + i">
                            <span>{{ eventDescription(ev) }}</span><time>{{ dateTimeText(ev.time) }}</time>
                        </li>
                    </ol>
                </section>
            </div>
        </div>
    </div>
</template>
