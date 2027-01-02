<script setup lang="ts">
import { useMapActions } from '../composables/useMapActions';
import { computed, ref } from 'vue';
import NetworkMap from '../components/NetworkMap.vue';
import { EVENT_KINDS, clientName, dateTimeText, eventDescription, eventLabel } from '../clients';
import { EVENT_RANGES } from '../composables/useClientLog';
import { useConsoleStore } from '../useConsole';
import type { EventView } from '../types';

const c = useConsoleStore();
const keyOf = (ev: EventView) => ev.time + ':' + ev.client + ':' + ev.key;
const picked = ref('');
const event = computed(() => c.filteredEvents.find((ev) => keyOf(ev) === picked.value));

const BUCKETS = 48;
const histogram = computed(() => {
    const span = (EVENT_RANGES[c.evRange] ?? EVENT_RANGES['1W']) * 1000;
    const start = Date.now() - span;
    const counts = new Array<number>(BUCKETS).fill(0);
    for (const ev of c.filteredEvents) {
        const i = Math.min(BUCKETS - 1, Math.floor(((ev.time - start) / span) * BUCKETS));
        if (i >= 0) counts[i] += 1;
    }
    const max = Math.max(1, ...counts);
    return counts.map((n, i) => ({
        n,
        x: i * 10 + 1,
        h: (n / max) * 56,
        from: dateTimeText(start + (i * span) / BUCKETS),
    }));
});
const { openAp } = useMapActions();
</script>

<template>
    <section class="view" id="eventsSection">
        <header class="view-head"><h1>Events</h1></header>
        <div v-if="c.eventsEnabled === false" class="card empty-state" id="eventsOff">
            <h2>Client history is off</h2>
            <p>It records who connected where and when. That is personal data, so you have to switch it on.</p>
            <p>
                Start the controller with <code>--client-history</code> (or set
                <code>OPEN_UNIFI_CLIENT_HISTORY=true</code>; kept for <code>--client-history-retention</code>, default
                30d). Events are always written to the controller log.
            </p>
        </div>
        <template v-else>
            <div class="filters">
                <input
                    v-model="c.evSearch"
                    type="search"
                    placeholder="Search client, AP, SSID"
                    aria-label="Search events"
                />
                <select
                    v-model="c.evKey"
                    name="event_key"
                    aria-label="Event type"
                    @change="c.onEventFilterChange($event)"
                >
                    <option value="">All client events</option>
                    <option v-for="k in EVENT_KINDS" :key="k.key" :value="k.key">{{ k.label }}</option>
                </select>
                <select
                    v-model="c.evRange"
                    name="event_range"
                    aria-label="Time range"
                    @change="c.onEventFilterChange($event)"
                >
                    <option v-for="r in c.eventRanges" :key="r" :value="r">{{ r }}</option>
                </select>
            </div>
            <div class="split even">
                <div class="card">
                    <h2>
                        {{
                            event
                                ? clientName(event.hostname, event.client) + ' \u00b7 ' + eventLabel(event.key)
                                : 'Select an event to see it on the map'
                        }}
                    </h2>
                    <NetworkMap
                        variant="strip"
                        :selected-ap="event?.ap_to || event?.ap"
                        :selected-client="event?.client"
                        :trail="event?.ap_from ? [event.ap_from] : []"
                        label="Event on the map"
                        @ap="openAp"
                    />
                </div>
                <div class="card">
                    <h2>Activity over {{ c.evRange }}</h2>
                    <svg
                        class="histogram"
                        viewBox="0 0 480 60"
                        preserveAspectRatio="none"
                        role="img"
                        :aria-label="`${c.filteredEvents.length} events over ${c.evRange}; each one is listed below`"
                    >
                        <line class="axis" x1="0" y1="59.5" x2="480" y2="59.5" />
                        <rect
                            v-for="(b, i) in histogram"
                            :key="i"
                            :x="b.x"
                            :y="59 - b.h"
                            width="8"
                            :height="b.h"
                            rx="1"
                        >
                            <title>{{ b.n }} from {{ b.from }}</title>
                        </rect>
                    </svg>
                    <p class="muted">{{ c.filteredEvents.length }} events</p>
                </div>
            </div>
            <div class="card scroll" tabindex="0" role="region" aria-label="Client events table">
                <table aria-label="Client events" id="eventRows">
                    <thead>
                        <tr>
                            <th scope="col">Event</th>
                            <th scope="col">Description</th>
                            <th scope="col">Date/Time</th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr
                            v-for="(ev, i) in c.filteredEvents"
                            :key="keyOf(ev) + ':' + i"
                            :class="{ selected: picked === keyOf(ev) }"
                            @click="picked = keyOf(ev)"
                        >
                            <td>
                                <button
                                    type="button"
                                    class="link-btn"
                                    :class="'kind-' + ev.key"
                                    :aria-pressed="picked === keyOf(ev)"
                                    @click.stop="picked = keyOf(ev)"
                                >
                                    {{ eventLabel(ev.key) }}
                                </button>
                            </td>
                            <td>{{ eventDescription(ev) }}</td>
                            <td class="mono">{{ dateTimeText(ev.time) }}</td>
                        </tr>
                        <tr v-if="!c.filteredEvents.length">
                            <td colspan="3" class="muted">no client events in this range</td>
                        </tr>
                    </tbody>
                </table>
            </div>
        </template>
        <p class="alert" id="eventsError" v-show="c.eventsError">{{ c.eventsError }}</p>
    </section>
</template>
