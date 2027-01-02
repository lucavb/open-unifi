<script setup lang="ts">
import { useConsoleStore } from '../useConsole';
import type { WlanRowState } from '../types';

const c = useConsoleStore();
defineProps<{ row: WlanRowState; index: number }>();
</script>

<template>
    <fieldset class="wlan">
        <legend class="sr-only">WiFi network {{ index + 1 }}</legend>
        <div class="wlan-head">
            <label class="switch"
                ><input
                    v-model="row.enabled"
                    name="enabled"
                    type="checkbox"
                    :aria-label="'Enable WLAN, row ' + (index + 1)"
                    @change="c.markWlanDraftChanged"
                />
                {{ row.enabled ? 'Broadcasting' : 'Off' }}</label
            >
            <button
                type="button"
                class="icon-btn"
                :aria-label="'Remove WLAN row ' + (index + 1) + (row.ssid ? ': ' + row.ssid : '')"
                @click="c.removeWlan(index)"
            >
                &times;
            </button>
        </div>
        <div class="pair">
            <label class="field"
                >SSID<input
                    v-model="row.ssid"
                    name="ssid"
                    :aria-label="'SSID, row ' + (index + 1)"
                    @input="c.markWlanDraftChanged"
            /></label>
            <label class="field"
                >Name<input
                    v-model="row.name"
                    name="name"
                    placeholder="Same as SSID"
                    :aria-label="'Name, row ' + (index + 1)"
                    @input="c.markWlanDraftChanged"
            /></label>
            <label class="field"
                >Security
                <select
                    v-model="row.security"
                    name="security"
                    :aria-label="'Security, row ' + (index + 1)"
                    @change="c.markWlanDraftChanged"
                >
                    <option v-for="s in c.securitys" :key="s" :value="s">{{ s }}</option>
                </select>
            </label>
            <label class="field"
                >VLAN<input
                    v-model="row.vlan"
                    name="vlan"
                    type="number"
                    min="1"
                    max="4094"
                    step="1"
                    :aria-label="'VLAN, row ' + (index + 1)"
                    @input="c.markWlanDraftChanged"
            /></label>
        </div>
        <label class="field"
            >Passphrase<input
                v-model="row.passphrase"
                name="passphrase"
                type="password"
                :aria-label="'Passphrase, row ' + (index + 1)"
                @input="c.markWlanDraftChanged"
        /></label>
        <template v-if="row.security === 'wpa-eap'">
            <label class="field"
                >RADIUS servers<input
                    v-model="row.radiusServers"
                    name="radius_servers"
                    placeholder="10.0.0.5:1812, 10.0.0.6"
                    :aria-label="'RADIUS servers, row ' + (index + 1)"
                    @input="c.markWlanDraftChanged"
            /></label>
            <label class="field"
                >RADIUS shared secret<input
                    v-model="row.radiusSecret"
                    name="radius_secret"
                    type="password"
                    :aria-label="'RADIUS shared secret, row ' + (index + 1)"
                    @input="c.markWlanDraftChanged"
            /></label>
            <label class="field"
                >Dynamic VLAN
                <select
                    v-model="row.radiusVlanMode"
                    name="radius_vlan_mode"
                    :aria-label="'Dynamic VLAN mode, row ' + (index + 1)"
                    @change="c.markWlanDraftChanged"
                >
                    <option v-for="m in c.radiusModes" :key="m" :value="m">{{ m === '' ? 'off' : m }}</option>
                </select>
            </label>
        </template>
    </fieldset>
</template>
