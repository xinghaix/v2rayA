<script setup lang="ts">
import { computed, toRef } from "vue";
import { useI18n } from "vue-i18n";
import { mdiEarth, mdiEyeOffOutline, mdiEyeOutline, mdiRefresh } from "@mdi/js";
import type { EgressEndpoint } from "@/api/types";
import { useNotify } from "@/composables";
import { copyText } from "@/lib/clipboard";
import { useAppStore } from "@/stores/app";
import { formatEgressIp, formatRegionName, useEgress } from "./egress";

defineOptions({ name: "EgressCard" });

const props = defineProps<{
  nodeInUseKey: string;
}>();

const { t, locale } = useI18n();
const store = useAppStore();
const notify = useNotify();
const { data, loading, masked, toggleMasked, refresh } = useEgress(
  toRef(props, "nodeInUseKey"),
);

interface DisplayRow {
  stack: "v4" | "v6";
  ip: string;
  displayIp: string;
  region: string;
}

function toRows(ipv4?: EgressEndpoint, ipv6?: EgressEndpoint): DisplayRow[] {
  const rows: DisplayRow[] = [];
  if (ipv4?.ip) {
    rows.push({
      stack: "v4",
      ip: ipv4.ip,
      displayIp: formatEgressIp(ipv4.ip, masked.value),
      region: formatRegionName(ipv4.countryCode, locale.value),
    });
  }
  if (ipv6?.ip) {
    rows.push({
      stack: "v6",
      ip: ipv6.ip,
      displayIp: formatEgressIp(ipv6.ip, masked.value),
      region: formatRegionName(ipv6.countryCode, locale.value),
    });
  }
  return rows;
}

const directRows = computed(() =>
  toRows(data.value?.direct.ipv4, data.value?.direct.ipv6),
);
const proxyRows = computed(() =>
  toRows(data.value?.proxy.ipv4, data.value?.proxy.ipv6),
);
const proxyGroupLabel = computed(() =>
  (
    data.value?.proxy.group ||
    store.effectiveOutbound ||
    store.outboundName ||
    "proxy"
  ).toUpperCase(),
);
const proxyRunning = computed(() => {
  if (store.running === "stopped" || store.running === "paused") return false;
  if (data.value) return data.value.proxy.running;
  return store.running === "running";
});
const proxyStatusText = computed(() => {
  if (
    store.running === "paused" ||
    data.value?.proxy.unavailableReason === "paused"
  ) {
    return t("common.waitingNetwork");
  }
  return t("dashboard.egressNotRunning");
});
const initialLoading = computed(() => loading.value && !data.value);

async function copyIp(ip: string) {
  try {
    await copyText(ip);
    notify.success(t("dashboard.egressIpCopied"));
  } catch {
    // Ignore clipboard rejection in restricted contexts.
  }
}

defineExpose({ refresh });
</script>

<template>
  <v-card
    color="surface-container-low"
    rounded="xl"
    class="dashboard-egress pa-4"
  >
    <div class="d-flex align-center ga-1 mb-3">
      <v-icon :icon="mdiEarth" size="20" color="on-surface-variant" />
      <h2 class="md3-title-small flex-grow-1 ms-1">
        {{ t("dashboard.networkEgress") }}
      </h2>
      <v-tooltip
        :text="t(masked ? 'dashboard.egressShowIp' : 'dashboard.egressHideIp')"
      >
        <template #activator="{ props: tip }">
          <v-btn
            v-bind="tip"
            :icon="masked ? mdiEyeOffOutline : mdiEyeOutline"
            size="28"
            variant="text"
            color="on-surface-variant"
            class="egress-header-btn"
            :aria-label="
              t(masked ? 'dashboard.egressShowIp' : 'dashboard.egressHideIp')
            "
            :aria-pressed="masked"
            @click="toggleMasked"
          />
        </template>
      </v-tooltip>
      <v-tooltip :text="t('dashboard.egressRefresh')">
        <template #activator="{ props: tip }">
          <v-btn
            v-bind="tip"
            :icon="mdiRefresh"
            size="28"
            variant="text"
            color="on-surface-variant"
            class="egress-header-btn"
            :loading="loading"
            :aria-label="t('dashboard.egressRefresh')"
            @click="refresh(true)"
          />
        </template>
      </v-tooltip>
    </div>

    <div class="egress-panels">
      <div class="egress-panel">
        <div class="d-flex align-center ga-2 mb-1">
          <span class="egress-dot egress-dot--direct" aria-hidden="true" />
          <span class="md3-label-medium text-on-surface-variant">
            {{ t("dashboard.egressDirect") }}
          </span>
        </div>
        <v-skeleton-loader
          v-if="initialLoading"
          type="text"
          class="bg-transparent egress-skeleton"
        />
        <div v-else-if="directRows.length" class="egress-rows">
          <button
            v-for="row in directRows"
            :key="`direct-${row.stack}`"
            type="button"
            class="egress-ip-row"
            :title="masked ? t('dashboard.egressCopyIp') : row.ip"
            :aria-label="`${t('dashboard.egressCopyIp')} (${row.stack})`"
            @click="copyIp(row.ip)"
          >
            <span class="egress-stack-tag md3-label-small" dir="ltr">{{
              row.stack
            }}</span>
            <span
              class="egress-ip-text md3-body-small dashboard-figures"
              dir="ltr"
              >{{ row.displayIp }}</span
            >
            <span
              v-if="row.region"
              class="egress-region md3-body-small text-on-surface-variant"
              >{{ row.region }}</span
            >
          </button>
        </div>
        <p v-else class="md3-body-small text-on-surface-variant ma-0">
          {{ t("dashboard.egressUnavailable") }}
        </p>
      </div>

      <div class="egress-panel">
        <div class="d-flex align-center justify-space-between ga-2 mb-1">
          <div class="d-flex align-center ga-2 min-w-0">
            <span
              class="egress-dot"
              :class="proxyRunning ? 'egress-dot--proxy' : 'egress-dot--idle'"
              aria-hidden="true"
            />
            <span class="md3-label-medium text-on-surface-variant">
              {{ t("dashboard.egressProxy") }}
            </span>
          </div>
          <span class="egress-group-pill md3-label-small" dir="ltr">
            {{ proxyGroupLabel }}
          </span>
        </div>
        <v-skeleton-loader
          v-if="initialLoading"
          type="text"
          class="bg-transparent egress-skeleton"
        />
        <p
          v-else-if="!proxyRunning"
          class="md3-body-small text-on-surface-variant ma-0"
        >
          {{ proxyStatusText }}
        </p>
        <div v-else-if="proxyRows.length" class="egress-rows">
          <button
            v-for="row in proxyRows"
            :key="`proxy-${row.stack}`"
            type="button"
            class="egress-ip-row"
            :title="masked ? t('dashboard.egressCopyIp') : row.ip"
            :aria-label="`${t('dashboard.egressCopyIp')} (${row.stack})`"
            @click="copyIp(row.ip)"
          >
            <span class="egress-stack-tag md3-label-small" dir="ltr">{{
              row.stack
            }}</span>
            <span
              class="egress-ip-text md3-body-small dashboard-figures"
              dir="ltr"
              >{{ row.displayIp }}</span
            >
            <span
              v-if="row.region"
              class="egress-region md3-body-small text-on-surface-variant"
              >{{ row.region }}</span
            >
          </button>
        </div>
        <p v-else class="md3-body-small text-on-surface-variant ma-0">
          {{ t("dashboard.egressUnavailable") }}
        </p>
      </div>
    </div>
  </v-card>
</template>

<style scoped>
.egress-header-btn :deep(.v-icon) {
  font-size: 18px;
}
.egress-panels {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-top: auto;
  margin-bottom: auto;
}
.egress-panel {
  background: rgb(var(--v-theme-surface-container));
  border-radius: 14px;
  padding: 9px 12px;
  min-width: 0;
}
.egress-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex-shrink: 0;
}
.egress-dot--direct {
  background: rgb(var(--v-theme-tertiary));
}
.egress-dot--proxy {
  background: rgb(var(--v-theme-primary));
}
.egress-dot--idle {
  background: rgb(var(--v-theme-outline-variant));
}
.egress-group-pill {
  background: rgb(var(--v-theme-surface-container-highest));
  color: rgb(var(--v-theme-on-surface));
  border-radius: 8px;
  padding: 0 6px;
  line-height: 18px;
  max-width: 112px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.egress-rows {
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.egress-ip-row {
  display: flex;
  align-items: center;
  gap: 6px;
  width: calc(100% + 12px);
  margin: 0 -6px;
  padding: 2px 6px;
  border: 0;
  border-radius: 8px;
  background: transparent;
  color: rgb(var(--v-theme-on-surface));
  cursor: pointer;
  text-align: start;
  min-width: 0;
  transition: background-color 0.15s ease;
}
.egress-ip-row:hover {
  background: rgba(var(--v-theme-on-surface), 0.06);
}
.egress-ip-row:focus-visible {
  outline: 2px solid rgb(var(--v-theme-primary));
  outline-offset: -1px;
}
.egress-stack-tag {
  background: rgb(var(--v-theme-surface-container-highest));
  color: rgb(var(--v-theme-on-surface));
  border-radius: 6px;
  padding: 0 5px;
  line-height: 16px;
  flex-shrink: 0;
}
.egress-ip-text {
  flex: 1 1 auto;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.egress-region {
  flex-shrink: 0;
  white-space: nowrap;
}
.egress-skeleton :deep(.v-skeleton-loader__text) {
  margin: 4px 0;
}
.dashboard-figures {
  font-variant-numeric: tabular-nums;
}
</style>
