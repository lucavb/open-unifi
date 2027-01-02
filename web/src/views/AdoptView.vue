<script setup lang="ts">
import { useMapActions } from '../composables/useMapActions';
import NetworkMap from '../components/NetworkMap.vue';
import { useConsoleStore } from '../useConsole';

const c = useConsoleStore();
const { openAp } = useMapActions();
</script>

<template>
    <div class="view">
        <header class="view-head"><h1>Adopt</h1></header>
        <div class="card"><NetworkMap variant="strip" label="New devices on the map" @ap="openAp" /></div>
        <section class="card" id="pendingSection">
            <h2>Found on your network</h2>
            <div id="pendingRows">
                <p v-if="!c.pending.length" class="muted">no candidates on the discovery channel</p>
                <div v-for="(p, i) in c.pending" :key="p.mac + ':' + i" class="candidate">
                    <div>
                        <b>{{ p.name || 'New device' }}</b><span class="sub mono">{{ p.mac }} {{ p.source }}</span>
                    </div>
                    <span v-if="c.isRegistered(p.mac)" class="actions">
                        <span class="muted" role="status"
                            >Added, not yet seen. Adopt again if it does not check in.</span
                        >
                        <button type="button" class="btn small" @click="c.adopt(p)">Adopt again</button>
                    </span>
                    <button v-else type="button" class="btn primary" @click="c.adopt(p)">Adopt</button>
                </div>
            </div>
            <p class="alert" id="pendingError" v-show="c.pendingError">{{ c.pendingError }}</p>
        </section>
        <section class="card" id="addSection">
            <h2>Not showing up?</h2>
            <p class="muted">Register a device by MAC address, even before it announces itself.</p>
            <form class="filters" id="addForm" @submit.prevent="c.addDevice">
                <input
                    id="addMac"
                    v-model="c.addMac"
                    name="mac"
                    placeholder="MAC, e.g. F0-9F-C2-84-8F-2A"
                    aria-label="MAC address"
                    required
                />
                <input
                    id="addName"
                    v-model="c.addName"
                    name="name"
                    placeholder="Optional name"
                    aria-label="Device name"
                />
                <button type="submit" class="btn">Add device</button>
            </form>
            <p class="alert" id="addError" v-show="c.addError">{{ c.addError }}</p>
        </section>
    </div>
</template>
