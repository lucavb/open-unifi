<script setup lang="ts">
defineProps<{ x: number; y: number; captionBeside?: boolean }>();
</script>

<template>
    <g class="controller" :transform="`translate(${x} ${y})`" aria-hidden="true">
        <circle class="halo" r="44" />
        <circle class="core" r="28" />
        <g class="glyph" fill="none">
            <rect x="-13" y="-10" width="26" height="8" rx="2" />
            <rect x="-13" y="2" width="26" height="8" rx="2" />
            <path d="M-8 -6h.5M-8 6h.5" />
        </g>
        <text v-if="captionBeside" class="caption" x="52" y="5">Controller</text>
        <text v-else class="caption" y="48" text-anchor="middle">Controller</text>
    </g>
</template>
