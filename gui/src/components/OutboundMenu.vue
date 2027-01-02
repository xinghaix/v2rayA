<script setup lang="ts">
// The outbound groups: a button naming the active one, a menu to
// switch (persisted and applied by the backend), add (a prompt), open
// a group's settings and delete (a confirmation).
import { defineAsyncComponent, ref } from "vue";
import { useI18n } from "vue-i18n";
import {
  mdiCheck,
  mdiChevronDown,
  mdiCogOutline,
  mdiDeleteOutline,
  mdiPlus,
  mdiSitemapOutline,
} from "@mdi/js";
import { getOutbounds, putOutboundActive } from "@/api";
import { ApiError } from "@/api/client";
import { errorText } from "@/api/errors";
import { useDialog, useNotify, useOutboundGroups } from "@/composables";
import { useAppStore } from "@/stores/app";

const OutboundGroupDialog = defineAsyncComponent(
  () => import("@/dialogs/OutboundGroup.vue"),
);

defineProps<{
  /** a list item in the drawer, an icon button in the rail, else a chip */
  variant?: "chip" | "list" | "icon";
}>();
const emit = defineEmits<{ changed: [] }>();
const { t } = useI18n();
const store = useAppStore();
const notify = useNotify();
const { open: openDialog } = useDialog();
const open = ref(false);
const switching = ref<string | null>(null);

async function select(outbound: string) {
  if (switching.value) return;
  if (outbound === store.activeOutbound && outbound === store.outboundName) {
    open.value = false;
    return;
  }
  switching.value = outbound;
  try {
    const res = await putOutboundActive({ outbound });
    store.syncOutboundState(res);
    open.value = false;
    emit("changed");
  } catch (err) {
    // Transparent proxy / TUN reloads can reset the local TCP connection
    // carrying the response after the backend committed the switch.
    if (
      err instanceof ApiError &&
      (err.kind === "network" || err.kind === "timeout")
    ) {
      await new Promise((r) => setTimeout(r, 600));
      try {
        const latest = await getOutbounds();
        if (latest.activeOutbound === outbound) {
          store.syncOutboundState(latest);
          open.value = false;
          emit("changed");
          return;
        }
      } catch {
        // Fall through and report the original error.
      }
    }
    notify.warning(t("outbound.switchFailed", { message: errorText(err) }));
  } finally {
    switching.value = null;
  }
}

async function settings(outbound: string) {
  open.value = false;
  const saved = await openDialog<boolean>(
    OutboundGroupDialog,
    { outbound },
    { width: 440 },
  ).result;
  if (saved) emit("changed");
}

const groups = useOutboundGroups();
async function add() {
  if (await groups.add()) emit("changed");
}
async function remove(outbound: string) {
  if (await groups.remove(outbound)) emit("changed");
}
</script>

<template>
  <v-menu v-model="open" :close-on-content-click="false">
    <template #activator="{ props: menu }">
      <v-list-item
        v-if="variant === 'list'"
        v-bind="menu"
        :prepend-icon="mdiSitemapOutline"
        :title="t('common.proxyGroups')"
        :subtitle="store.outboundName.toUpperCase()"
        rounded="xl"
      />
      <v-tooltip
        v-else-if="variant === 'icon'"
        :text="`${t('common.proxyGroups')}: ${store.outboundName.toUpperCase()}`"
        location="end"
      >
        <template #activator="{ props: tip }">
          <v-btn
            v-bind="{ ...menu, ...tip }"
            :icon="mdiSitemapOutline"
            variant="text"
            :aria-label="t('common.proxyGroups')"
          />
        </template>
      </v-tooltip>
      <v-btn
        v-else
        v-bind="menu"
        :prepend-icon="mdiSitemapOutline"
        :append-icon="mdiChevronDown"
        :loading="!!switching"
        color="primary"
        variant="tonal"
        class="text-none"
      >
        {{ store.outboundName.toUpperCase() }}
      </v-btn>
    </template>
    <v-list density="compact" min-width="260">
      <v-list-subheader>{{ t("common.proxyGroups") }}</v-list-subheader>
      <v-list-item
        v-for="outbound in store.outbounds"
        :key="outbound"
        :active="outbound === store.outboundName"
        :disabled="!!switching && switching !== outbound"
        :title="outbound.toUpperCase()"
        @click="select(outbound)"
      >
        <template #prepend>
          <v-progress-circular
            v-if="switching === outbound"
            indeterminate
            size="16"
            width="2"
            class="me-3"
          />
          <v-icon
            v-else
            :icon="mdiCheck"
            :class="{ invisible: outbound !== store.outboundName }"
          />
        </template>
        <template #append>
          <v-chip
            v-if="
              store.running === 'running' && outbound === store.activeOutbound
            "
            size="x-small"
            variant="tonal"
            :color="
              store.effectiveOutbound &&
              store.effectiveOutbound !== store.activeOutbound
                ? 'tertiary'
                : 'primary'
            "
            class="me-1"
          >
            {{
              store.effectiveOutbound &&
              store.effectiveOutbound !== store.activeOutbound
                ? t("outbound.fallbackShort")
                : t("proxies.inUse")
            }}
          </v-chip>
          <v-btn
            :icon="mdiCogOutline"
            variant="text"
            size="small"
            :aria-label="t('common.setting')"
            @click.stop="settings(outbound)"
          />
          <v-btn
            v-if="outbound !== 'proxy'"
            :icon="mdiDeleteOutline"
            variant="text"
            size="small"
            :aria-label="t('operations.delete')"
            @click.stop="remove(outbound)"
          />
        </template>
      </v-list-item>
      <v-divider class="my-1" />
      <v-list-item
        :prepend-icon="mdiPlus"
        :title="t('operations.create')"
        :disabled="!!switching"
        @click="add"
      />
    </v-list>
  </v-menu>
</template>

<style scoped>
.invisible {
  visibility: hidden;
}
</style>
