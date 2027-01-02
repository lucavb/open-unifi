<script setup lang="ts">
import { computed } from 'vue';
import { useMediaQuery } from '../composables/useMediaQuery';
import { normMac } from '../devices';
import { layoutMap, type MapVariant } from '../mapLayout';
import { useConsoleStore } from '../useConsole';
import MapAccessPoint from './map/MapAccessPoint.vue';
import MapClientNode from './map/MapClientNode.vue';
import MapController from './map/MapController.vue';

// Above this many clients the names would collide; they show on hover.
const NAMED_CLIENTS = 14;

const {
    variant = 'orbit',
    selectedAp = '',
    selectedClient = '',
    trail = [],
    label = 'Network map',
} = defineProps<{
    variant?: MapVariant;
    selectedAp?: string;
    selectedClient?: string;
    /** APs the selected client was on before. */
    trail?: string[];
    label?: string;
}>();
const emit = defineEmits<{ ap: [mac: string, candidate: boolean]; client: [mac: string] }>();
const c = useConsoleStore();
const narrow = useMediaQuery('(max-width: 760px)');

const map = computed(() =>
    layoutMap(c.network, narrow.value && variant !== 'focus' ? 'stack' : variant, selectedAp, selectedClient),
);
const selAp = computed(() => normMac(selectedAp));
const selClient = computed(() => normMac(selectedClient));
const trailSet = computed(() => new Set(trail.map(normMac)));
const showNames = computed(() => {
    if (variant === 'focus' || narrow.value) return true;
    const placed = map.value.nodes.reduce((sum, n) => sum + n.clients.length, 0);
    return variant === 'orbit' && map.value.nodes.length <= 6 && placed <= NAMED_CLIENTS;
});
const nameMax = computed(() => (map.value.nodes.length > 6 ? (variant === 'strip' ? 12 : 16) : 22));
const dimmed = (mac: string) => !!selAp.value && selAp.value !== normMac(mac) && !trailSet.value.has(normMac(mac));
</script>

<template>
    <div class="map" :class="['map-' + variant, { 'map-grid': map.grid }]">
        <svg
            :viewBox="`0 0 ${map.width} ${map.height}`"
            role="group"
            :aria-label="label"
            preserveAspectRatio="xMidYMid meet"
        >
            <g aria-hidden="true">
                <path
                    v-for="n in map.nodes"
                    :key="'link-' + n.ap.mac"
                    class="link"
                    :class="['tone-' + n.ap.tone, { dim: dimmed(n.ap.mac) }]"
                    :d="n.link"
                    fill="none"
                />
                <!-- The strip stacks dots under their AP; spokes would cross the labels. -->
                <template v-for="n in variant === 'strip' ? [] : map.nodes" :key="'spokes-' + n.ap.mac">
                    <line
                        v-for="p in n.clients"
                        :key="p.client.mac"
                        class="spoke"
                        :class="{ active: selClient === normMac(p.client.mac) }"
                        :x1="n.x"
                        :y1="n.y"
                        :x2="p.x"
                        :y2="p.y"
                    />
                </template>
            </g>

            <MapController v-bind="map.controller" />

            <MapAccessPoint
                v-for="n in map.nodes"
                :key="n.ap.mac"
                :node="n"
                :name-max="nameMax"
                :selected="selAp === normMac(n.ap.mac)"
                :trail="trailSet.has(normMac(n.ap.mac))"
                :dim="dimmed(n.ap.mac)"
                @activate="emit('ap', n.ap.mac, n.ap.candidate)"
            />

            <template v-for="n in map.nodes" :key="'clients-' + n.ap.mac">
                <MapClientNode
                    v-for="p in n.clients"
                    :key="p.client.mac"
                    :node="p"
                    :ap-name="n.ap.name"
                    :selected="selClient === normMac(p.client.mac)"
                    :named="showNames"
                    :dim="!!selClient && selClient !== normMac(p.client.mac)"
                    :labelled="variant !== 'strip'"
                    @activate="emit('client', p.client.mac)"
                />
            </template>
        </svg>
        <p v-if="!map.nodes.length && c.devicesLoaded" class="map-empty">
            No access points yet. Adopt one and it appears here.
        </p>
        <ul v-else-if="map.nodes.length" class="legend" aria-label="Legend">
            <li><span class="key band-5g"></span>5 GHz</li>
            <li><span class="key band-2g"></span>2.4 GHz</li>
            <li v-if="trail.length"><span class="key key-trail"></span>Was here before</li>
        </ul>
    </div>
</template>
