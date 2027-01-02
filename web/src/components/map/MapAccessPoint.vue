<script setup lang="ts">
// The spaces between the SVG labels keep the visible words separate, so the
// accessible name contains what is on screen.
import type { PlacedAp } from '../../mapLayout';
import { clip } from './text';

defineProps<{ node: PlacedAp; selected: boolean; trail: boolean; dim: boolean; nameMax: number }>();
const emit = defineEmits<{ activate: [] }>();
</script>

<template>
    <g
        class="ap"
        :class="['tone-' + node.ap.tone, { selected, trail, dim, candidate: node.ap.candidate }]"
        role="button"
        tabindex="0"
        :data-mac="node.ap.mac"
        :aria-label="`Access point ${node.ap.name}, ${node.ap.status}, ${node.ap.clients.length} clients`"
        :aria-pressed="selected"
        @click="emit('activate')"
        @keydown.enter.prevent="emit('activate')"
        @keydown.space.prevent="emit('activate')"
    >
        <g :transform="`translate(${node.x} ${node.y})`">
            <circle v-if="node.ap.tone === 'ok'" class="pulse" r="32" />
            <circle class="halo" r="42" />
            <circle class="core" r="30" />
            <g class="glyph" fill="none">
                <path d="M-15 -4a21 21 0 0 1 30 0M-9 3a13 13 0 0 1 18 0" />
                <circle cx="0" cy="10" r="2.5" />
            </g>
        </g>
        <text class="name" :x="node.x" :y="node.labelY" text-anchor="middle">{{ clip(node.ap.name, nameMax) }}</text>
        {{ ' ' }}
        <text class="status" :x="node.x" :y="node.labelY + 19" text-anchor="middle"
            >{{
                clip(node.ap.status, nameMax + 6)
            }}<!-- Only where some clients are drawn; elsewhere the badge has the count. --><tspan
                v-if="node.hidden && node.clients.length"
                class="hidden-count"
            >
                &middot; +{{ node.hidden }} more</tspan
            ></text
        >
        {{ ' ' }}
        <g v-if="node.ap.clients.length" :transform="`translate(${node.x + 25} ${node.y - 25})`">
            <circle class="count" r="14" />
            <text class="count-text" y="5" text-anchor="middle">{{ node.ap.clients.length }}</text>
        </g>
    </g>
</template>
