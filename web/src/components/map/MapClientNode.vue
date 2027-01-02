<script setup lang="ts">
import type { PlacedClient } from '../../mapLayout';
import { clip } from './text';

defineProps<{
    node: PlacedClient;
    apName: string;
    selected: boolean;
    named: boolean;
    dim: boolean;
    labelled: boolean;
}>();
const emit = defineEmits<{ activate: [] }>();
</script>

<template>
    <g
        class="client"
        :class="['band-' + node.client.band, { selected, named, dim }]"
        role="button"
        tabindex="0"
        :aria-label="`Client ${node.client.name} on ${apName}`"
        @click="emit('activate')"
        @keydown.enter.prevent="emit('activate')"
        @keydown.space.prevent="emit('activate')"
    >
        <title>{{ node.client.name }}{{ node.client.ssid ? ' \u00b7 ' + node.client.ssid : '' }}</title>
        <circle class="hit" :cx="node.x" :cy="node.y" r="13" />
        <circle class="dot" :cx="node.x" :cy="node.y" r="7" />
        <text v-if="labelled" class="client-name" :x="node.labelX" :y="node.labelY" :text-anchor="node.anchor">{{
            clip(node.client.name, 20)
        }}</text>
    </g>
</template>
