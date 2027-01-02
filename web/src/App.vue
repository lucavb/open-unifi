<script setup lang="ts">
import { provide } from 'vue';
import DevicePanel from './components/DevicePanel.vue';
import TokenGate from './components/TokenGate.vue';
import { CONSOLE_KEY, VIEWS, useConsole, type View } from './useConsole';
import AdoptView from './views/AdoptView.vue';
import ClientsView from './views/ClientsView.vue';
import DevicesView from './views/DevicesView.vue';
import EventsView from './views/EventsView.vue';
import MapView from './views/MapView.vue';

// The single composition root: exactly one store for the lifetime of the
// page, provided down to the section components.
const store = useConsole();
provide(CONSOLE_KEY, store);
const labels = { map: 'Map', devices: 'Devices', clients: 'Clients', events: 'Events', adopt: 'Adopt' };
function visit(view: View): void {
    store.closePanel();
    store.go(view);
}
const screens = { map: MapView, devices: DevicesView, clients: ClientsView, events: EventsView, adopt: AdoptView };
</script>

<template>
    <div class="shell" :class="{ 'with-panel': store.panelMac }">
        <nav class="nav" aria-label="Sections">
            <strong class="brand">open-unifi controller</strong>
            <a
                v-for="v in VIEWS"
                :key="v"
                :href="'#/' + v"
                :aria-current="store.view === v ? 'page' : undefined"
                @click.prevent="visit(v)"
                >{{ labels[v]
                }}<span v-if="v === 'adopt' && store.candidates.length" class="badge">{{
                    store.candidates.length
                }}</span></a
            >
            <div class="nav-foot">
                <span id="whoami">{{ store.whoami }}</span>
                <span><a href="/metrics">metrics</a> · <a href="/healthz">health</a></span>
            </div>
        </nav>
        <main>
            <TokenGate />
            <p class="alert" id="globalError" role="alert" v-show="store.globalError">{{ store.globalError }}</p>
            <component :is="screens[store.view]" />
        </main>
        <DevicePanel v-if="store.panelMac && !store.needToken" />
    </div>
</template>
