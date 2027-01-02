<script setup lang="ts">
import WlanRow from './WlanRow.vue';
import { useConsoleStore } from '../useConsole';

const c = useConsoleStore();
</script>

<template>
    <section class="stack" id="wlSection" aria-label="WiFi networks of this access point">
        <div v-if="c.wlMac" class="muted" aria-live="polite">
            <span v-if="c.wlUnavailable"
                >This device is no longer managed. Its draft is kept here, but it cannot be saved.</span
            >
            <span v-else-if="c.wlLoading">Loading wireless settings…</span>
            <span v-else-if="c.wlSaving">Saving wireless settings…</span>
            <span v-else-if="c.wlDirty">Unsaved changes. Switching devices keeps this draft.</span>
            <span v-else>No unsaved changes.</span>
            <button
                v-if="c.wlDirty"
                id="wlDiscard"
                type="button"
                class="btn small"
                :disabled="c.wlSaving"
                @click="c.discardWlanChanges"
            >
                Discard changes
            </button>
        </div>
        <div v-if="c.wlConflict" class="notice" role="alert">
            The server settings changed while you were editing. Your draft is safe. Reload the server version or
            explicitly save your draft over it.
            <div class="actions">
                <button type="button" class="btn small" :disabled="c.wlSaving" @click="c.reloadWirelessVersion">
                    Reload server version
                </button>
                <button
                    id="wlSaveAnyway"
                    type="button"
                    class="btn primary small"
                    :disabled="!c.wlCanOverwrite"
                    @click="() => c.saveWlans(true)"
                >
                    Save draft anyway
                </button>
            </div>
        </div>
        <div id="wlRows" class="stack">
            <WlanRow v-for="(row, i) in c.wlans" :key="row.clientId" :row="row" :index="i" />
        </div>
        <div class="actions">
            <button
                type="button"
                class="btn"
                id="wlAddRow"
                :disabled="!c.wlMac || c.wlUnavailable"
                @click="c.addWlanRow"
            >
                Add network
            </button>
            <button type="button" class="btn primary" id="wlSave" :disabled="!c.wlCanSave" @click="() => c.saveWlans()">
                Save
            </button>
        </div>
        <p class="muted">Saved to this access point only. Passphrases need 8 characters or more.</p>
        <p class="alert" id="wlError" role="alert" v-show="c.wlError">
            {{ c.wlError }}
            <button
                v-if="c.wlLoadError && !c.wlUnavailable"
                type="button"
                class="btn small"
                :disabled="c.wlLoading"
                @click="c.retryWirelessLoad"
            >
                Try again
            </button>
        </p>
    </section>
</template>
