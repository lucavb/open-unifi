<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted } from 'vue';
import { useConsoleStore } from '../useConsole';

const c = useConsoleStore();
const props = defineProps<{ mac: string }>();
onMounted(() => c.showDeviceClients(props.mac));
onBeforeUnmount(() => c.hideDeviceClients(props.mac));
const clients = computed(() => c.clientData[props.mac]);
const loading = computed(() => c.clientLoading[props.mac] ?? false);
const error = computed(() => c.clientRowErrors[props.mac] ?? '');
</script>

<template>
    <div class="stack">
        <div v-if="error" class="alert" role="alert">
            Could not load client sessions: {{ error }}
            <button type="button" class="btn small" @click="c.refreshDeviceClients(mac)">Try again</button>
        </div>
        <div v-if="loading && !clients" class="muted" role="status">Loading client sessions&hellip;</div>
        <div v-else-if="clients && !clients.length" class="muted">no client sessions recorded</div>
        <table v-if="clients && clients.length">
            <thead>
                <tr>
                    <th scope="col">Client</th>
                    <th scope="col">State</th>
                    <th scope="col">Last seen</th>
                </tr>
            </thead>
            <tbody>
                <tr v-for="cl in clients" :key="cl.mac">
                    <td class="mono">{{ cl.mac }}</td>
                    <td>
                        <span class="chip" :class="cl.connected ? 'tone-ok' : 'tone-off'">{{
                            cl.connected ? 'connected' : 'disconnected'
                        }}</span>
                    </td>
                    <td class="mono">{{ c.lastSeenText(cl.last_seen) }}</td>
                </tr>
            </tbody>
        </table>
    </div>
</template>
