<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { useDisplay } from "vuetify";
import {
  mdiArrowRight,
  mdiDeleteSweepOutline,
  mdiExportVariant,
  mdiFilterVariant,
  mdiMagnify,
  mdiPause,
  mdiPlay,
  mdiPower,
  mdiRadar,
  mdiTuneVariant,
  mdiViewGridOutline,
  mdiViewListOutline,
} from "@mdi/js";
import type { RequestConfigPatch, RequestRecord } from "@/api/types";
import { focusInput, useHotkeys, useNotify } from "@/composables";
import RequestCard from "./requests/RequestCard.vue";
import RequestDetailDialog from "./requests/RequestDetailDialog.vue";
import RequestExportDialog from "./requests/RequestExportDialog.vue";
import RequestOptionsDialog from "./requests/RequestOptionsDialog.vue";
import {
  formatBytes,
  formatMs,
  formatTime,
  protocolBadge,
  requestSearchText,
  statusOutcomeColor,
  statusOutcomeText,
  targetAddress,
  useRequestStream,
  type RequestSort,
} from "./requests/model";

defineOptions({ name: "RequestsView" });

const { t } = useI18n();
const { width } = useDisplay();
const notify = useNotify();

const isNarrow = computed(() => width.value < 768);
const stream = useRequestStream(1500);
const {
  running,
  state,
  records,
  groups,
  paused,
  loading,
  toggling,
  error,
  sync,
} = stream;

// Desktop defaults to list, mobile (< 768px) defaults to cards until the user
// explicitly toggles a preference.
const userView = ref<"list" | "cards" | null>(null);
const viewMode = computed<"list" | "cards">({
  get: () => userView.value ?? (isNarrow.value ? "cards" : "list"),
  set: (v) => {
    userView.value = v;
  },
});

const query = ref("");
const appliedQuery = ref("");
let queryTimer: ReturnType<typeof setTimeout> | undefined;
onScopeDispose(() => {
  if (queryTimer !== undefined) clearTimeout(queryTimer);
});
watch(
  query,
  (next) => {
    const val = next ?? "";
    if (queryTimer !== undefined) {
      clearTimeout(queryTimer);
      queryTimer = undefined;
    }
    if (!val.trim() || records.value.length <= 200) {
      appliedQuery.value = val;
      return;
    }
    queryTimer = setTimeout(() => {
      queryTimer = undefined;
      appliedQuery.value = val;
    }, 100);
  },
  { flush: "sync" },
);
const statusFilter = ref("all");
const kindFilter = ref("all");
const groupFilter = ref("all");
const sortBy = ref<RequestSort>("time");
const filtersExpanded = ref(false);

const optionsOpen = ref(false);
const exportOpen = ref(false);
const selectedId = ref<number | null>(null);
const detailOpen = ref(false);

const CARD_PAGE = 60;
const cardLimit = ref(CARD_PAGE);
watch([appliedQuery, statusFilter, kindFilter, groupFilter, sortBy, viewMode], () => {
  cardLimit.value = CARD_PAGE;
});
watch(isNarrow, (narrow) => {
  if (!narrow) filtersExpanded.value = false;
});

const activeFilterCount = computed(() => {
  let n = 0;
  if (statusFilter.value !== "all") n++;
  if (kindFilter.value !== "all") n++;
  if (groupFilter.value !== "all") n++;
  if (sortBy.value !== "time") n++;
  return n;
});

const statusItems = computed(() => [
  { value: "all", title: t("requests.filter.allStatus") },
  { value: "active", title: t("requests.status.active") },
  { value: "closed", title: t("requests.status.closed") },
  { value: "blocked", title: t("requests.status.blocked") },
  { value: "error", title: t("requests.status.error") },
]);

const kindItems = computed(() => [
  { value: "all", title: t("requests.filter.allTypes") },
  { value: "tls", title: "TLS" },
  { value: "http", title: "HTTP" },
  { value: "dns", title: "DNS" },
  { value: "quic", title: "QUIC" },
  { value: "tcp", title: "TCP" },
  { value: "udp", title: "UDP" },
]);

const groupItems = computed(() => [
  { value: "all", title: t("requests.filter.allGroups") },
  ...groups.value.map((g) => ({ value: g, title: g })),
]);

const sortItems = computed(() => [
  { value: "time", title: t("requests.sort.time") },
  { value: "latency", title: t("requests.sort.latency") },
  { value: "traffic", title: t("requests.sort.traffic") },
]);

const filtered = computed(() => {
  const q = appliedQuery.value.trim().toLowerCase();
  const st = statusFilter.value;
  const k = kindFilter.value;
  const grp = groupFilter.value;
  const src = records.value;
  let list: RequestRecord[];
  if (!q && st === "all" && k === "all" && grp === "all") {
    list = src;
  } else {
    list = src.filter((r) => {
      if (st !== "all" && r.status !== st) return false;
      if (k !== "all" && r.kind !== k) return false;
      if (grp !== "all" && r.group !== grp) return false;
      if (!q) return true;
      return requestSearchText(r).includes(q);
    });
  }
  if (sortBy.value === "latency") {
    list = list
      .slice()
      .sort(
        (a, b) =>
          (b.ttfbMs ?? b.durationMs ?? 0) - (a.ttfbMs ?? a.durationMs ?? 0),
      );
  } else if (sortBy.value === "traffic") {
    list = list
      .slice()
      .sort((a, b) => b.upBytes + b.downBytes - (a.upBytes + a.downBytes));
  }
  return list;
});

const visibleCards = computed(() => filtered.value.slice(0, cardLimit.value));

const selectedIndex = computed(() => {
  if (selectedId.value === null) return -1;
  return filtered.value.findIndex((r) => r.id === selectedId.value);
});

const selectedRecord = computed<RequestRecord | null>(() => {
  if (selectedId.value === null) return null;
  if (selectedIndex.value >= 0) return filtered.value[selectedIndex.value];
  return records.value.find((r) => r.id === selectedId.value) ?? null;
});

const positionLabel = computed(() => {
  if (selectedIndex.value < 0) return "";
  return `${selectedIndex.value + 1} / ${filtered.value.length}`;
});

function openDetail(rec: RequestRecord) {
  selectedId.value = rec.id;
  detailOpen.value = true;
}

function stepDetail(delta: number) {
  if (selectedIndex.value < 0) return;
  const next = selectedIndex.value + delta;
  if (next >= 0 && next < filtered.value.length) {
    selectedId.value = filtered.value[next].id;
  }
}

function resetFilters() {
  query.value = "";
  statusFilter.value = "all";
  kindFilter.value = "all";
  groupFilter.value = "all";
  sortBy.value = "time";
}

async function onToggleCapture(val: boolean | null) {
  const next = !!val;
  const ok = await stream.updateConfig({ enabled: next });
  if (ok) {
    notify.info(
      next ? t("requests.captureStarted") : t("requests.captureStopped"),
    );
  } else if (error.value) {
    notify.warning(error.value);
  }
}

async function onSaveOptions(patch: RequestConfigPatch) {
  const ok = await stream.updateConfig(patch);
  if (ok) {
    optionsOpen.value = false;
    notify.success(t("requests.options.saved"));
  } else if (error.value) {
    notify.warning(error.value);
  }
}

async function onClear() {
  const ok = await stream.clear();
  if (ok) {
    detailOpen.value = false;
    selectedId.value = null;
  }
}

async function onDisconnect(id: number) {
  try {
    const closed = await stream.closeConnection(id);
    if (closed > 0) notify.info(t("requests.disconnected"));
  } catch (err) {
    notify.warning(err instanceof Error ? err.message : String(err));
  }
}

function relayHopCount(rec: RequestRecord): number {
  const chain = rec.chain;
  if (!chain || !chain.length) return 0;
  let count = 0;
  for (let i = 0; i < chain.length; i++) {
    const role = chain[i].role;
    if (role === "dialerProxy" || role === "proxySettings") count++;
  }
  return count;
}

useHotkeys((event) => {
  if (event.key === "/" && !event.ctrlKey && !event.metaKey && !detailOpen.value) {
    focusInput(".req__search");
    event.preventDefault();
  }
});

defineExpose({ sync });
onMounted(() => {
  void sync();
});
</script>

<template>
  <div class="req">
    <!-- Toolbar & bounded telemetry sheet -->
    <v-sheet color="surface-container-low" rounded="xl" class="pa-4 mb-4">
      <div class="d-flex flex-wrap align-center ga-3">
        <div class="d-flex align-center ga-2">
          <v-switch
            :model-value="state.enabled"
            color="primary"
            density="compact"
            hide-details
            :disabled="!running || toggling"
            :loading="toggling"
            :label="
              state.enabled
                ? t('requests.captureOn')
                : t('requests.captureOff')
            "
            class="req__switch"
            @update:model-value="onToggleCapture"
          />
          <span
            v-if="state.enabled"
            class="req__rec-dot"
            :class="{ 'req__rec-dot--paused': paused }"
          />
        </div>

        <div
          v-if="running && state.enabled"
          class="d-flex flex-wrap align-center ga-2 req__telemetry"
        >
          <v-chip size="x-small" variant="tonal" color="secondary">
            {{ state.totalCount }} / {{ state.capacity }}
          </v-chip>
          <v-chip size="x-small" variant="tonal" color="primary">
            {{ t("requests.telemetry.active", { n: state.activeCount }) }}
          </v-chip>
          <v-chip size="x-small" variant="tonal">
            {{ t("requests.telemetry.ram", { size: formatBytes(state.estMemoryBytes) }) }}
          </v-chip>
          <v-chip
            v-if="state.evictedCount > 0"
            size="x-small"
            variant="tonal"
            color="warning"
          >
            {{ t("requests.telemetry.evicted", { n: state.evictedCount }) }}
          </v-chip>
          <v-chip size="x-small" variant="outlined">
            {{
              state.preciseTraffic
                ? t("requests.telemetry.preciseMode")
                : t("requests.telemetry.lightMode")
            }}
          </v-chip>
        </div>

        <v-spacer />

        <div class="d-flex align-center ga-1">
          <v-btn
            v-if="state.enabled"
            variant="tonal"
            size="small"
            :prepend-icon="paused ? mdiPlay : mdiPause"
            :color="paused ? 'warning' : undefined"
            @click="paused = !paused"
          >
            {{ paused ? t("requests.resume") : t("requests.pause") }}
          </v-btn>
          <v-btn
            variant="text"
            size="small"
            :icon="mdiDeleteSweepOutline"
            :disabled="!state.enabled || !records.length"
            :aria-label="t('requests.clear')"
            :title="t('requests.clear')"
            @click="onClear"
          />
          <v-btn
            variant="text"
            size="small"
            :icon="mdiTuneVariant"
            :disabled="!running"
            :aria-label="t('requests.options.title')"
            :title="t('requests.options.title')"
            @click="optionsOpen = true"
          />
          <v-btn
            variant="tonal"
            size="small"
            :prepend-icon="mdiExportVariant"
            :disabled="!records.length"
            @click="exportOpen = true"
          >
            {{ t("requests.export.action") }}
          </v-btn>
        </div>
      </div>

      <!-- Search + desktop inline filters + view toggle -->
      <div
        class="d-flex align-center ga-2 mt-3 req__filter-row"
        :class="{ 'req__filter-row--narrow': isNarrow }"
      >
        <v-text-field
          v-model="query"
          :placeholder="t('requests.search')"
          :prepend-inner-icon="mdiMagnify"
          variant="solo-filled"
          bg-color="surface-container-high"
          rounded="pill"
          density="compact"
          flat
          hide-details
          clearable
          class="req__search"
          @click:clear="query = ''"
        />

        <template v-if="!isNarrow">
          <v-select
            v-model="statusFilter"
            :items="statusItems"
            variant="outlined"
            density="compact"
            hide-details
            class="req__select"
          />
          <v-select
            v-model="kindFilter"
            :items="kindItems"
            variant="outlined"
            density="compact"
            hide-details
            class="req__select req__select--narrow"
          />
          <v-select
            v-model="groupFilter"
            :items="groupItems"
            variant="outlined"
            density="compact"
            hide-details
            class="req__select"
          />
          <v-select
            v-model="sortBy"
            :items="sortItems"
            variant="outlined"
            density="compact"
            hide-details
            class="req__select req__select--narrow"
          />
          <v-btn-toggle
            v-model="viewMode"
            mandatory
            divided
            variant="outlined"
            rounded="xl"
            density="compact"
            selected-class="bg-secondary-container text-on-secondary-container"
            :aria-label="t('operations.view')"
            class="flex-shrink-0"
          >
            <v-btn value="cards" :aria-label="t('proxies.cards')" width="42">
              <v-icon :icon="mdiViewGridOutline" size="18" />
            </v-btn>
            <v-btn value="list" :aria-label="t('proxies.list')" width="42">
              <v-icon :icon="mdiViewListOutline" size="18" />
            </v-btn>
          </v-btn-toggle>
        </template>

        <div
          v-else
          class="d-flex align-center justify-space-between ga-2 req__mobile-controls"
        >
          <v-btn
            :variant="filtersExpanded || activeFilterCount > 0 ? 'tonal' : 'outlined'"
            :color="activeFilterCount > 0 ? 'primary' : undefined"
            size="small"
            height="38"
            :prepend-icon="mdiFilterVariant"
            class="flex-shrink-0"
            @click="filtersExpanded = !filtersExpanded"
          >
            {{ t("requests.filter.toggle") }}
            <span v-if="activeFilterCount > 0" class="ms-1">
              ({{ activeFilterCount }})
            </span>
          </v-btn>

          <v-btn-toggle
            v-model="viewMode"
            mandatory
            divided
            variant="outlined"
            rounded="xl"
            density="compact"
            selected-class="bg-secondary-container text-on-secondary-container"
            :aria-label="t('operations.view')"
            class="flex-shrink-0"
          >
            <v-btn value="cards" :aria-label="t('proxies.cards')" width="42">
              <v-icon :icon="mdiViewGridOutline" size="18" />
            </v-btn>
            <v-btn value="list" :aria-label="t('proxies.list')" width="42">
              <v-icon :icon="mdiViewListOutline" size="18" />
            </v-btn>
          </v-btn-toggle>
        </div>
      </div>

      <!-- Full-width collapsible mobile filter panel below search -->
      <v-expand-transition>
        <div v-if="isNarrow && filtersExpanded" class="req__mobile-filters mt-3 pt-3">
          <div class="req__mobile-grid">
            <v-select
              v-model="statusFilter"
              :items="statusItems"
              :label="t('requests.filter.status')"
              variant="outlined"
              density="compact"
              hide-details
            />
            <v-select
              v-model="kindFilter"
              :items="kindItems"
              :label="t('requests.filter.type')"
              variant="outlined"
              density="compact"
              hide-details
            />
            <v-select
              v-model="groupFilter"
              :items="groupItems"
              :label="t('requests.filter.group')"
              variant="outlined"
              density="compact"
              hide-details
            />
            <v-select
              v-model="sortBy"
              :items="sortItems"
              :label="t('requests.filter.sort')"
              variant="outlined"
              density="compact"
              hide-details
            />
          </div>
          <div
            v-if="activeFilterCount > 0 || query"
            class="d-flex justify-end mt-2"
          >
            <v-btn variant="text" size="small" @click="resetFilters">
              {{ t("requests.filter.reset") }}
            </v-btn>
          </div>
        </div>
      </v-expand-transition>
    </v-sheet>

    <v-alert
      v-if="error"
      type="warning"
      variant="tonal"
      density="compact"
      class="mb-4"
    >
      {{ error }}
    </v-alert>

    <!-- Main content sheet -->
    <v-sheet color="surface-container-lowest" rounded="xl" class="req__pane">
      <v-skeleton-loader
        v-if="loading && !records.length"
        type="list-item-two-line, list-item-two-line, list-item-two-line"
        class="bg-transparent pa-4"
      />

      <v-empty-state
        v-else-if="!running"
        :icon="mdiPower"
        :title="t('requests.empty.stoppedTitle')"
        :text="t('requests.empty.stoppedText')"
        class="py-10"
      />

      <v-empty-state
        v-else-if="!state.enabled"
        :icon="mdiRadar"
        :title="t('requests.empty.offTitle')"
        :text="t('requests.empty.offText')"
        class="py-10"
      >
        <template #actions>
          <v-btn
            variant="flat"
            color="primary"
            :loading="toggling"
            @click="onToggleCapture(true)"
          >
            {{ t("requests.empty.startCapture") }}
          </v-btn>
        </template>
      </v-empty-state>

      <v-empty-state
        v-else-if="!records.length"
        :icon="mdiRadar"
        :title="t('requests.empty.waitingTitle')"
        :text="t('requests.empty.waitingText')"
        class="py-10"
      />

      <v-empty-state
        v-else-if="!filtered.length"
        :title="t('requests.empty.noMatchTitle')"
        :text="t('requests.empty.noMatchText')"
        class="py-10"
      >
        <template #actions>
          <v-btn variant="tonal" @click="resetFilters">
            {{ t("requests.filter.reset") }}
          </v-btn>
        </template>
      </v-empty-state>

      <!-- Desktop/List virtualized table view -->
      <div v-else-if="viewMode === 'list'" class="req-table-wrap">
        <div class="req-table">
          <div class="req-table__head md3-label-medium text-on-surface-variant">
            <span>{{ t("requests.columns.time") }}</span>
            <span>{{ t("requests.columns.target") }}</span>
            <span>{{ t("requests.columns.type") }}</span>
            <span>{{ t("requests.columns.chain") }}</span>
            <span class="text-end">{{ t("requests.columns.latency") }}</span>
            <span class="text-end">{{ t("requests.columns.traffic") }}</span>
          </div>
          <v-virtual-scroll
            :items="filtered"
            :item-height="58"
            class="req-table__scroll"
          >
            <template #default="{ item }">
              <div
                :key="item.id"
                class="req-table__row"
                role="button"
                tabindex="0"
                @click="openDetail(item)"
                @keydown.enter.prevent="openDetail(item)"
                @keydown.space.prevent="openDetail(item)"
              >
                <div class="d-flex align-center ga-2 req-table__cell-time">
                  <span
                    class="req-table__dot flex-shrink-0"
                    :class="`req-table__dot--${item.status}`"
                  />
                  <span class="md3-body-small text-on-surface-variant">
                    {{ formatTime(item.timestampMs) }}
                  </span>
                </div>

                <div class="req-table__cell-main">
                  <div class="md3-title-small req-table__host text-truncate" dir="auto">
                    {{ targetAddress(item) }}
                  </div>
                  <div
                    class="md3-body-small text-truncate"
                    :class="item.error ? 'text-error' : 'text-on-surface-variant'"
                    dir="auto"
                  >
                    <template v-if="item.error">{{ item.error }}</template>
                    <template v-else-if="item.path">{{ item.path }}</template>
                    <template v-else-if="item.sniffed && item.originalTarget">
                      {{ item.inboundTag }} · {{ item.originalTarget }}
                    </template>
                    <template v-else>
                      {{ item.inboundTag }}
                      <template v-if="item.sourceAddr"> · {{ item.sourceAddr }}</template>
                    </template>
                  </div>
                </div>

                <div class="d-flex align-center ga-1 flex-wrap">
                  <span class="req-table__proto md3-label-small">
                    {{ protocolBadge(item) }}
                  </span>
                  <v-chip
                    v-if="statusOutcomeText(item)"
                    size="x-small"
                    variant="tonal"
                    :color="statusOutcomeColor(item)"
                    class="req-table__num"
                  >
                    {{ statusOutcomeText(item) }}
                  </v-chip>
                  <v-chip
                    v-else-if="item.status === 'blocked'"
                    size="x-small"
                    variant="tonal"
                    color="secondary"
                  >
                    {{ t("requests.status.blocked") }}
                  </v-chip>
                  <v-chip
                    v-else-if="item.status === 'error'"
                    size="x-small"
                    variant="tonal"
                    color="error"
                  >
                    {{ t("requests.status.error") }}
                  </v-chip>
                </div>

                <div class="req-table__cell-main">
                  <div class="d-flex align-center ga-1 req-table__chain-line">
                    <span
                      v-if="item.group"
                      class="req-table__pill md3-label-small text-truncate"
                      :class="{
                        'req-table__pill--direct': item.group === 'direct',
                        'req-table__pill--block': item.group === 'block',
                        'req-table__pill--dns': item.group === 'DNS',
                      }"
                    >
                      {{ item.group }}
                    </span>
                    <v-icon
                      v-if="item.effectiveNode && item.effectiveNode !== item.group"
                      :icon="mdiArrowRight"
                      size="12"
                      class="text-on-surface-variant flex-shrink-0"
                    />
                    <span
                      v-if="item.effectiveNode && item.effectiveNode !== item.group"
                      class="md3-label-small text-truncate"
                    >
                      {{ item.effectiveNode }}
                    </span>
                    <span
                      v-if="relayHopCount(item) > 0"
                      class="req-table__hop md3-label-small flex-shrink-0"
                    >
                      +{{ relayHopCount(item) }}
                    </span>
                  </div>
                  <div class="md3-body-small text-on-surface-variant text-truncate">
                    {{ item.ruleDesc || item.ruleTag || "default" }}
                  </div>
                </div>

                <div class="text-end req-table__num">
                  <div class="md3-body-small">
                    {{ formatMs(item.ttfbMs ?? item.durationMs) }}
                  </div>
                  <div class="md3-label-small text-on-surface-variant">
                    {{ formatMs(item.durationMs) }}
                  </div>
                </div>

                <div class="text-end req-table__num">
                  <div class="md3-body-small">
                    ↓{{ formatBytes(item.downBytes) }}
                  </div>
                  <div class="md3-label-small text-on-surface-variant">
                    ↑{{ formatBytes(item.upBytes) }}
                  </div>
                </div>
              </div>
            </template>
          </v-virtual-scroll>
        </div>
      </div>

      <!-- Mobile/Card grid view -->
      <div v-else class="pa-3">
        <div class="req-cards">
          <RequestCard
            v-for="rec in visibleCards"
            :key="rec.id"
            :record="rec"
            @select="openDetail"
          />
        </div>
        <div
          v-if="visibleCards.length < filtered.length"
          class="d-flex justify-center mt-4"
        >
          <v-btn variant="tonal" @click="cardLimit += CARD_PAGE">
            {{
              t("requests.loadMore", {
                shown: visibleCards.length,
                total: filtered.length,
              })
            }}
          </v-btn>
        </div>
      </div>
    </v-sheet>

    <RequestDetailDialog
      v-model="detailOpen"
      :record="selectedRecord"
      :has-prev="selectedIndex > 0"
      :has-next="selectedIndex >= 0 && selectedIndex < filtered.length - 1"
      :position-label="positionLabel"
      @prev="stepDetail(-1)"
      @next="stepDetail(1)"
      @disconnect="onDisconnect"
    />

    <RequestOptionsDialog
      v-model="optionsOpen"
      :state="state"
      :saving="toggling"
      @save="onSaveOptions"
    />

    <RequestExportDialog
      v-model="exportOpen"
      :filtered-records="filtered"
      :all-records="records"
    />
  </div>
</template>

<style scoped>
.req__switch {
  flex: 0 0 auto;
}
.req__rec-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: rgb(var(--v-theme-primary));
  box-shadow: 0 0 0 3px rgba(var(--v-theme-primary), 0.25);
}
.req__rec-dot--paused {
  background: rgb(var(--v-theme-warning));
  box-shadow: none;
}
.req__telemetry {
  font-variant-numeric: tabular-nums;
}
.req__filter-row {
  flex-wrap: wrap;
}
.req__filter-row--narrow {
  flex-direction: column;
  align-items: stretch !important;
}
.req__search {
  flex: 1 1 220px;
  min-width: 0;
}
.req__filter-row--narrow .req__search {
  flex: 0 0 auto;
  width: 100%;
}
.req__mobile-controls {
  width: 100%;
}
.req__select {
  flex: 0 0 144px;
}
.req__select--narrow {
  flex: 0 0 132px;
}
.req__select :deep(.v-field) {
  --v-field-padding-start: 12px;
  --v-field-padding-end: 6px;
}
.req__mobile-filters {
  border-top: 1px solid rgba(var(--v-theme-outline-variant), 0.5);
  width: 100%;
}
@media (min-width: 768px) {
  .req__mobile-filters {
    display: none;
  }
}
.req__mobile-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
  width: 100%;
}
.req__pane {
  overflow: hidden;
}
.req-table-wrap {
  overflow-x: auto;
}
.req-table {
  min-width: 780px;
}
.req-table__head,
.req-table__row {
  display: grid;
  grid-template-columns: 88px minmax(200px, 2.2fr) 120px minmax(190px, 1.8fr) 104px 112px;
  align-items: center;
  gap: 12px;
  padding: 0 16px;
}
.req-table__head {
  height: 40px;
  border-bottom: 1px solid rgba(var(--v-theme-outline-variant), 0.6);
  background: rgb(var(--v-theme-surface-container-low));
}
.req-table__scroll {
  height: max(360px, calc(100dvh - 330px));
}
.req-table__row {
  height: 58px;
  border-bottom: 1px solid rgba(var(--v-theme-outline-variant), 0.35);
  cursor: pointer;
  transition: background-color 120ms ease;
}
.req-table__row:hover {
  background: rgb(var(--v-theme-surface-container-low));
}
.req-table__row:focus-visible {
  outline: 2px solid rgb(var(--v-theme-primary));
  outline-offset: -2px;
}
.req-table__cell-time {
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}
.req-table__dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: rgb(var(--v-theme-success));
}
.req-table__dot--active {
  background: rgb(var(--v-theme-primary));
  box-shadow: 0 0 0 3px rgba(var(--v-theme-primary), 0.22);
}
.req-table__dot--blocked {
  background: rgb(var(--v-theme-outline));
}
.req-table__dot--error {
  background: rgb(var(--v-theme-error));
}
.req-table__cell-main {
  min-width: 0;
  overflow: hidden;
}
.req-table__host {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
.req-table__proto {
  display: inline-flex;
  align-items: center;
  padding: 1px 6px;
  border-radius: 6px;
  background: rgb(var(--v-theme-surface-container-high));
  color: rgb(var(--v-theme-on-surface-variant));
}
.req-table__chain-line {
  min-width: 0;
  overflow: hidden;
}
.req-table__pill {
  display: inline-flex;
  align-items: center;
  max-width: 112px;
  padding: 1px 7px;
  border-radius: 999px;
  background: rgb(var(--v-theme-secondary-container));
  color: rgb(var(--v-theme-on-secondary-container));
}
.req-table__pill--direct {
  background: rgb(var(--v-theme-surface-container-high));
  color: rgb(var(--v-theme-on-surface-variant));
}
.req-table__pill--block {
  background: rgb(var(--v-theme-error-container));
  color: rgb(var(--v-theme-on-error-container));
}
.req-table__pill--dns {
  background: rgb(var(--v-theme-tertiary-container));
  color: rgb(var(--v-theme-on-tertiary-container));
}
.req-table__hop {
  padding: 1px 5px;
  border-radius: 999px;
  background: rgb(var(--v-theme-primary-container));
  color: rgb(var(--v-theme-on-primary-container));
}
.req-table__num {
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}
.req-cards {
  display: grid;
  grid-template-columns: 1fr;
  gap: 10px;
}
@media (min-width: 600px) {
  .req-cards {
    grid-template-columns: repeat(auto-fill, minmax(310px, 1fr));
  }
}
</style>
