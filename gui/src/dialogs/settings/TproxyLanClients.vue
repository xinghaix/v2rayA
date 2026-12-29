<script setup lang="ts">
// Kernel-level LAN client allowlist / denylist for TPROXY and Redirect modes.
// Bypassed clients skip the core and DNS hijack in PREROUTING while router-local
// traffic stays unaffected.
import { computed, onMounted, ref } from "vue";
import { useI18n } from "vue-i18n";
import {
  mdiCheck,
  mdiDeleteOutline,
  mdiDevices,
  mdiMagnify,
  mdiPlus,
  mdiRefresh,
} from "@mdi/js";
import {
  getTproxyLanClients,
  getTproxyLanNeighbors,
  putTproxyLanClients,
} from "@/api";
import { errorText } from "@/api/errors";
import type {
  LanClientEntry,
  LanClientFilterMode,
  LanClientMatchType,
  LanNeighbor,
} from "@/api/types";
import { useNotify } from "@/composables";
import {
  MAX_LAN_CLIENT_NOTE_LENGTH,
  parseLanClientInput,
} from "./lanClientsModel";

defineOptions({ name: "TproxyLanClientsDialog" });
const emit = defineEmits<{ close: [saved?: boolean] }>();
const { t } = useI18n();
const notify = useNotify();

const loading = ref(true);
const loaded = ref(false);
const loadError = ref("");
const saving = ref(false);
const mode = ref<LanClientFilterMode>("all");
const proxyLocal = ref(true);
const proxyLocalTouched = ref(false);
const entries = ref<LanClientEntry[]>([]);

const manualValue = ref("");
const manualNote = ref("");
const manualError = ref("");

const showNeighbors = ref(false);
const neighborsLoading = ref(false);
const neighborsSupported = ref(true);
const neighbors = ref<LanNeighbor[]>([]);
const neighborSearch = ref("");

const modes = computed(
  () =>
    [
      {
        value: "all" as const,
        title: t("tproxyLanClients.modes.all"),
        desc: t("tproxyLanClients.modes.allDesc"),
      },
      {
        value: "allow" as const,
        title: t("tproxyLanClients.modes.allow"),
        desc: t("tproxyLanClients.modes.allowDesc"),
      },
      {
        value: "deny" as const,
        title: t("tproxyLanClients.modes.deny"),
        desc: t("tproxyLanClients.modes.denyDesc"),
      },
    ] as const,
);

const enabledCount = computed(
  () => entries.value.filter((e) => e.enabled).length,
);

const typeLabels: Record<LanClientMatchType, string> = {
  mac: "MAC",
  ipv4: "IPv4",
  cidr: "CIDR",
  ipv6: "IPv6",
};

const neighborByMac = computed(() => {
  const map = new Map<string, LanNeighbor>();
  for (const n of neighbors.value) {
    if (n.mac) map.set(n.mac.toUpperCase(), n);
  }
  return map;
});

const neighborByIp = computed(() => {
  const map = new Map<string, LanNeighbor>();
  for (const n of neighbors.value) {
    if (n.ip) map.set(n.ip, n);
  }
  return map;
});

const filteredNeighbors = computed(() => {
  const q = neighborSearch.value.trim().toLowerCase();
  if (!q) return neighbors.value;
  return neighbors.value.filter(
    (n) =>
      (n.hostname ?? "").toLowerCase().includes(q) ||
      n.ip.toLowerCase().includes(q) ||
      (n.ipv6 ?? "").toLowerCase().includes(q) ||
      n.mac.toLowerCase().includes(q) ||
      (n.iface ?? "").toLowerCase().includes(q),
  );
});

function onlineMatch(entry: LanClientEntry): LanNeighbor | undefined {
  if (entry.type === "mac") {
    return neighborByMac.value.get(entry.value.toUpperCase());
  }
  if (entry.type === "ipv4") {
    return neighborByIp.value.get(entry.value);
  }
  return undefined;
}

function hasEntryValue(val: string): boolean {
  const target = val.trim().toUpperCase();
  return entries.value.some((e) => e.value.toUpperCase() === target);
}

function neighborStateLabel(state: LanNeighbor["state"]): string {
  switch (state) {
    case "reachable":
      return t("tproxyLanClients.neighbors.stateReachable");
    case "stale":
      return t("tproxyLanClients.neighbors.stateStale");
    default:
      return t("tproxyLanClients.neighbors.stateLease");
  }
}

function neighborStateColor(state: LanNeighbor["state"]): string {
  switch (state) {
    case "reachable":
      return "success";
    case "stale":
      return "warning";
    default:
      return "secondary";
  }
}

async function loadNeighbors(silent = false) {
  neighborsLoading.value = true;
  try {
    const res = await getTproxyLanNeighbors();
    neighborsSupported.value = res.supported;
    neighbors.value = res.neighbors ?? [];
  } catch (err) {
    if (!silent) {
      notify.warning(
        t("tproxyLanClients.loadNeighborsFailed", { message: errorText(err) }),
      );
    }
  } finally {
    neighborsLoading.value = false;
  }
}

async function loadConfig() {
  loading.value = true;
  loadError.value = "";
  try {
    const res = await getTproxyLanClients();
    mode.value = res.mode || "all";
    const defaultLocal = mode.value !== "allow";
    proxyLocal.value =
      mode.value === "all" ? true : (res.proxyLocal ?? defaultLocal);
    proxyLocalTouched.value =
      mode.value !== "all" &&
      res.proxyLocal !== undefined &&
      res.proxyLocal !== defaultLocal;
    entries.value = (res.entries ?? []).map((e) => ({ ...e }));
    loaded.value = true;
  } catch (err) {
    loaded.value = false;
    loadError.value = errorText(err);
    notify.warning(loadError.value);
  } finally {
    loading.value = false;
  }
  if (loaded.value) {
    void loadNeighbors(true);
  }
}

onMounted(() => {
  void loadConfig();
});

function selectMode(next: LanClientFilterMode) {
  if (mode.value === next) return;
  mode.value = next;
  if (next === "all") {
    proxyLocal.value = true;
    proxyLocalTouched.value = false;
  } else if (!proxyLocalTouched.value) {
    proxyLocal.value = next !== "allow";
  }
}

function addEntry(rawVal: string, rawNote = ""): boolean {
  manualError.value = "";
  const parsed = parseLanClientInput(rawVal);
  if (!parsed) {
    manualError.value = t("tproxyLanClients.manualAdd.invalidAddress");
    return false;
  }
  const note = rawNote.trim();
  if (note.length > MAX_LAN_CLIENT_NOTE_LENGTH) {
    manualError.value = t("tproxyLanClients.manualAdd.noteTooLong");
    return false;
  }
  if (hasEntryValue(parsed.value)) {
    manualError.value = t("tproxyLanClients.manualAdd.duplicate");
    return false;
  }
  entries.value = [
    {
      value: parsed.value,
      type: parsed.type,
      note,
      enabled: true,
    },
    ...entries.value,
  ];
  return true;
}

function submitManual() {
  if (addEntry(manualValue.value, manualNote.value)) {
    manualValue.value = "";
    manualNote.value = "";
  }
}

function removeEntry(value: string) {
  entries.value = entries.value.filter((e) => e.value !== value);
}

function clearEntries() {
  entries.value = [];
}

function toggleNeighbors() {
  showNeighbors.value = !showNeighbors.value;
  if (showNeighbors.value && neighbors.value.length === 0) {
    void loadNeighbors();
  }
}

async function save() {
  if (saving.value || !loaded.value) return;
  saving.value = true;
  try {
    await putTproxyLanClients({
      mode: mode.value,
      proxyLocal: mode.value === "all" ? true : proxyLocal.value,
      entries: entries.value.map((e) => ({
        value: e.value,
        type: e.type,
        note: (e.note ?? "").trim(),
        enabled: e.enabled,
      })),
    });
    notify.success(t("tproxyLanClients.saved"));
    emit("close", true);
  } catch (err) {
    notify.warning(
      t("tproxyLanClients.saveFailed", { message: errorText(err) }),
    );
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <v-card class="lan-clients">
    <v-card-item class="px-6 pt-6 pb-2">
      <v-card-title class="md3-headline-small pa-0">
        {{ t("tproxyLanClients.title") }}
      </v-card-title>
    </v-card-item>

    <v-card-text class="px-6 lan-clients__body">
      <v-skeleton-loader
        v-if="loading"
        type="list-item-two-line@4"
        class="bg-transparent"
      />
      <v-alert
        v-else-if="loadError"
        type="warning"
        variant="tonal"
        class="mb-2"
      >
        <div class="d-flex align-center justify-space-between flex-wrap ga-3">
          <span>{{ loadError }}</span>
          <v-btn
            variant="tonal"
            size="small"
            :prepend-icon="mdiRefresh"
            @click="loadConfig"
          >
            {{ t("tproxyLanClients.retryLoad") }}
          </v-btn>
        </div>
      </v-alert>
      <template v-else>
        <p class="md3-body-medium text-medium-emphasis mb-4">
          {{ t("tproxyLanClients.subtitle") }}
        </p>

        <div class="md3-label-large text-medium-emphasis mb-2">
          {{ t("tproxyLanClients.modeLabel") }}
        </div>
        <div
          class="lan-clients__modes mb-4"
          role="radiogroup"
          :aria-label="t('tproxyLanClients.modeLabel')"
        >
          <button
            v-for="item in modes"
            :key="item.value"
            type="button"
            role="radio"
            :aria-checked="mode === item.value"
            class="lan-clients__mode"
            :class="{ 'lan-clients__mode--active': mode === item.value }"
            @click="selectMode(item.value)"
          >
            <span class="md3-title-small d-block">{{ item.title }}</span>
            <span class="md3-body-small text-medium-emphasis d-block mt-1">
              {{ item.desc }}
            </span>
          </button>
        </div>

        <v-alert
          v-if="mode === 'all'"
          type="info"
          variant="tonal"
          density="compact"
          class="md3-body-small mb-4"
        >
          {{ t("tproxyLanClients.alerts.all") }}
        </v-alert>
        <v-alert
          v-else-if="mode === 'allow' && enabledCount === 0"
          type="warning"
          variant="tonal"
          density="compact"
          class="md3-body-small mb-4"
        >
          {{ t("tproxyLanClients.alerts.allowEmpty") }}
        </v-alert>
        <v-alert
          v-else-if="mode === 'allow'"
          type="info"
          variant="tonal"
          density="compact"
          class="md3-body-small mb-4"
        >
          {{ t("tproxyLanClients.alerts.allowActive", { count: enabledCount }) }}
        </v-alert>
        <v-alert
          v-else
          type="info"
          variant="tonal"
          density="compact"
          class="md3-body-small mb-4"
        >
          {{ t("tproxyLanClients.alerts.denyActive", { count: enabledCount }) }}
        </v-alert>

        <template v-if="mode !== 'all'">
          <!-- Router/host local OUTPUT toggle -->
          <div class="lan-clients__panel lan-clients__local mb-4">
            <div class="lan-clients__local-text">
              <div class="md3-title-small">
                {{ t("tproxyLanClients.proxyLocal.title") }}
              </div>
              <div class="md3-body-small text-medium-emphasis mt-1">
                {{ t("tproxyLanClients.proxyLocal.hint") }}
              </div>
            </div>
            <v-switch
              v-model="proxyLocal"
              :aria-label="t('tproxyLanClients.proxyLocal.title')"
              density="compact"
              hide-details
              color="primary"
              class="flex-shrink-0"
              @update:model-value="proxyLocalTouched = true"
            />
          </div>

          <!-- Manual add box -->
          <div class="lan-clients__panel mb-4">
            <div class="d-flex flex-wrap align-center justify-space-between ga-2 mb-2">
              <span class="md3-title-small">
                {{ t("tproxyLanClients.manualAdd.title") }}
              </span>
              <span class="md3-body-small text-medium-emphasis">
                {{ t("tproxyLanClients.manualAdd.hint") }}
              </span>
            </div>
            <div class="lan-clients__add-row">
              <v-text-field
                v-model="manualValue"
                :label="t('tproxyLanClients.manualAdd.addressLabel')"
                :placeholder="t('tproxyLanClients.manualAdd.addressPlaceholder')"
                :error-messages="manualError ? [manualError] : []"
                density="compact"
                hide-details="auto"
                dir="ltr"
                autocomplete="off"
                spellcheck="false"
                @update:model-value="manualError = ''"
                @keydown.enter.prevent="submitManual"
              />
              <v-text-field
                v-model="manualNote"
                :label="t('tproxyLanClients.manualAdd.noteLabel')"
                :placeholder="t('tproxyLanClients.manualAdd.notePlaceholder')"
                density="compact"
                hide-details="auto"
                autocomplete="off"
                @keydown.enter.prevent="submitManual"
              />
              <v-btn
                variant="tonal"
                color="primary"
                :prepend-icon="mdiPlus"
                class="lan-clients__add-btn"
                @click="submitManual"
              >
                {{ t("tproxyLanClients.manualAdd.add") }}
              </v-btn>
            </div>
          </div>

          <!-- Configured entries -->
          <div class="d-flex flex-wrap align-center justify-space-between ga-2 mb-2">
            <div class="d-flex align-center ga-2">
              <span class="md3-title-small">
                {{
                  mode === "allow"
                    ? t("tproxyLanClients.list.allowTitle")
                    : t("tproxyLanClients.list.denyTitle")
                }}
              </span>
              <v-chip size="x-small" variant="tonal" color="primary">
                {{ enabledCount }} / {{ entries.length }}
              </v-chip>
            </div>
            <div class="d-flex align-center ga-1">
              <v-btn
                size="small"
                variant="tonal"
                color="primary"
                :prepend-icon="mdiDevices"
                @click="toggleNeighbors"
              >
                {{
                  showNeighbors
                    ? t("tproxyLanClients.neighbors.hide")
                    : t("tproxyLanClients.neighbors.show")
                }}
              </v-btn>
              <v-btn
                v-if="entries.length > 0"
                size="small"
                variant="text"
                @click="clearEntries"
              >
                {{ t("tproxyLanClients.list.clear") }}
              </v-btn>
            </div>
          </div>

          <div
            v-if="entries.length === 0"
            class="lan-clients__empty md3-body-small text-medium-emphasis mb-4"
          >
            {{ t("tproxyLanClients.list.empty") }}
          </div>
          <div v-else class="lan-clients__entries mb-4">
            <div
              v-for="entry in entries"
              :key="entry.value"
              class="lan-clients__entry"
              :class="{ 'lan-clients__entry--disabled': !entry.enabled }"
            >
              <div class="lan-clients__entry-main">
                <v-chip size="x-small" variant="tonal" color="secondary">
                  {{ typeLabels[entry.type] }}
                </v-chip>
                <span class="lan-clients__mono md3-body-medium" dir="ltr">
                  {{ entry.value }}
                </span>
                <span
                  v-if="entry.note"
                  class="md3-body-small text-medium-emphasis"
                >
                  · {{ entry.note }}
                </span>
                <v-chip
                  v-if="onlineMatch(entry)"
                  size="x-small"
                  variant="tonal"
                  color="success"
                >
                  {{
                    t("tproxyLanClients.list.online", {
                      ip: onlineMatch(entry)?.ip,
                    })
                  }}
                </v-chip>
              </div>
              <div class="d-flex align-center ga-1">
                <v-switch
                  v-model="entry.enabled"
                  :aria-label="
                    t('tproxyLanClients.list.toggleAria', {
                      value: entry.value,
                    })
                  "
                  density="compact"
                  hide-details
                  color="primary"
                />
                <v-btn
                  icon
                  size="small"
                  variant="text"
                  :aria-label="
                    t('tproxyLanClients.list.deleteAria', {
                      value: entry.value,
                    })
                  "
                  @click="removeEntry(entry.value)"
                >
                  <v-icon :icon="mdiDeleteOutline" size="18" />
                </v-btn>
              </div>
            </div>
          </div>

          <!-- LAN Neighbor Picker -->
          <v-expand-transition>
            <div v-if="showNeighbors" class="lan-clients__panel">
              <div
                class="d-flex flex-wrap align-center justify-space-between ga-2 mb-3"
              >
                <span class="md3-title-small">
                  {{ t("tproxyLanClients.neighbors.title") }}
                </span>
                <div class="d-flex align-center ga-2">
                  <v-text-field
                    v-model="neighborSearch"
                    :placeholder="
                      t('tproxyLanClients.neighbors.searchPlaceholder')
                    "
                    :prepend-inner-icon="mdiMagnify"
                    density="compact"
                    hide-details
                    class="lan-clients__search"
                  />
                  <v-btn
                    size="small"
                    variant="tonal"
                    :loading="neighborsLoading"
                    :prepend-icon="mdiRefresh"
                    @click="loadNeighbors()"
                  >
                    {{ t("tproxyLanClients.neighbors.refresh") }}
                  </v-btn>
                </div>
              </div>

              <div
                v-if="!neighborsSupported"
                class="md3-body-small text-medium-emphasis py-2"
              >
                {{ t("tproxyLanClients.neighbors.unsupported") }}
              </div>
              <div
                v-else-if="filteredNeighbors.length === 0"
                class="md3-body-small text-medium-emphasis py-2"
              >
                {{ t("tproxyLanClients.neighbors.empty") }}
              </div>
              <div v-else class="lan-clients__neighbors">
                <div
                  v-for="dev in filteredNeighbors"
                  :key="dev.mac"
                  class="lan-clients__neighbor"
                >
                  <div class="lan-clients__neighbor-info">
                    <div class="d-flex flex-wrap align-center ga-2">
                      <v-chip
                        size="x-small"
                        variant="tonal"
                        :color="neighborStateColor(dev.state)"
                      >
                        {{ neighborStateLabel(dev.state) }}
                      </v-chip>
                      <span v-if="dev.hostname" class="md3-title-small">
                        {{ dev.hostname }}
                      </span>
                      <span
                        class="lan-clients__mono md3-body-small text-medium-emphasis"
                        dir="ltr"
                      >
                        {{ dev.ip }}
                      </span>
                      <v-chip
                        v-if="dev.iface"
                        size="x-small"
                        variant="outlined"
                      >
                        {{ dev.iface }}
                      </v-chip>
                    </div>
                    <div
                      class="lan-clients__mono md3-body-small text-medium-emphasis mt-1"
                      dir="ltr"
                    >
                      {{ dev.mac
                      }}{{ dev.ipv6 && dev.ipv6 !== dev.ip ? ` · ${dev.ipv6}` : "" }}
                    </div>
                  </div>
                  <div class="d-flex align-center ga-1 flex-wrap">
                    <v-btn
                      size="x-small"
                      variant="tonal"
                      color="primary"
                      :disabled="hasEntryValue(dev.mac)"
                      :prepend-icon="hasEntryValue(dev.mac) ? mdiCheck : undefined"
                      @click="addEntry(dev.mac, dev.hostname ?? '')"
                    >
                      {{
                        hasEntryValue(dev.mac)
                          ? t("tproxyLanClients.neighbors.addedMac")
                          : t("tproxyLanClients.neighbors.addMac")
                      }}
                    </v-btn>
                    <v-btn
                      size="x-small"
                      variant="outlined"
                      :disabled="hasEntryValue(dev.ip)"
                      :prepend-icon="hasEntryValue(dev.ip) ? mdiCheck : undefined"
                      @click="addEntry(dev.ip, dev.hostname ?? '')"
                    >
                      {{
                        hasEntryValue(dev.ip)
                          ? t("tproxyLanClients.neighbors.addedIp")
                          : t("tproxyLanClients.neighbors.addIp")
                      }}
                    </v-btn>
                  </div>
                </div>
              </div>

              <p class="md3-body-small text-medium-emphasis mt-3 mb-0">
                {{ t("tproxyLanClients.neighbors.randomizedMacHint") }}
              </p>
            </div>
          </v-expand-transition>
        </template>
      </template>
    </v-card-text>

    <v-card-actions class="px-6 pb-4">
      <v-spacer />
      <v-btn variant="text" @click="emit('close')">
        {{ t("operations.cancel") }}
      </v-btn>
      <v-btn
        variant="flat"
        color="primary"
        :loading="saving"
        :disabled="loading || !loaded"
        @click="save"
      >
        {{ t("operations.save") }}
      </v-btn>
    </v-card-actions>
  </v-card>
</template>

<style scoped>
.lan-clients__body {
  max-height: 70vh;
  overflow-y: auto;
}
.lan-clients__modes {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 8px;
}
.lan-clients__mode {
  text-align: left;
  padding: 12px;
  border-radius: 12px;
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  background: rgb(var(--v-theme-surface));
  color: rgb(var(--v-theme-on-surface));
  cursor: pointer;
  transition:
    background-color 140ms ease,
    border-color 140ms ease;
}
.lan-clients__mode:hover {
  background: rgb(var(--v-theme-surface-container-high));
}
.lan-clients__mode--active {
  border-color: rgb(var(--v-theme-primary));
  background: rgb(var(--v-theme-secondary-container));
  color: rgb(var(--v-theme-on-secondary-container));
}
.lan-clients__panel {
  padding: 14px;
  border-radius: 16px;
  background: rgb(var(--v-theme-surface-container-low));
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
}
.lan-clients__local {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
}
.lan-clients__local-text {
  min-width: 0;
}
.lan-clients__add-row {
  display: grid;
  grid-template-columns: minmax(0, 1.3fr) minmax(0, 1fr) auto;
  gap: 8px;
  align-items: start;
}
.lan-clients__add-btn {
  height: 40px;
}
.lan-clients__empty {
  padding: 16px;
  text-align: center;
  border-radius: 12px;
  border: 1px dashed rgba(var(--v-border-color), var(--v-border-opacity));
}
.lan-clients__entries {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.lan-clients__entry {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 8px 12px;
  border-radius: 12px;
  background: rgb(var(--v-theme-surface-container-low));
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
}
.lan-clients__entry--disabled {
  opacity: 0.6;
}
.lan-clients__entry-main {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  min-width: 0;
}
.lan-clients__neighbors {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.lan-clients__neighbor {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 12px;
  border-radius: 12px;
  background: rgb(var(--v-theme-surface));
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
}
.lan-clients__neighbor-info {
  min-width: 0;
  flex: 1 1 220px;
}
.lan-clients__search {
  width: 210px;
}
.lan-clients__mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
@media (max-width: 600px) {
  .lan-clients__modes {
    grid-template-columns: 1fr;
  }
  .lan-clients__add-row {
    grid-template-columns: 1fr;
  }
  .lan-clients__search {
    width: 100%;
  }
}
</style>
