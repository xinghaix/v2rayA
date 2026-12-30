<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useDisplay } from "vuetify";
import {
  mdiAlertCircleOutline,
  mdiChevronLeft,
  mdiChevronRight,
  mdiClose,
  mdiContentCopy,
  mdiInformationOutline,
  mdiLanDisconnect,
} from "@mdi/js";
import type { RequestRecord } from "@/api/types";
import { useNotify } from "@/composables";
import { copyText as writeClipboard } from "@/lib/clipboard";
import {
  buildRoutingASnippet,
  formatBytes,
  formatFullTime,
  formatMs,
  protocolBadge,
  statusOutcomeColor,
  statusOutcomeText,
  targetAddress,
} from "./model";

defineOptions({ name: "RequestDetailDialog" });

const props = defineProps<{
  modelValue: boolean;
  record: RequestRecord | null;
  hasPrev: boolean;
  hasNext: boolean;
  positionLabel: string;
}>();

const emit = defineEmits<{
  "update:modelValue": [value: boolean];
  prev: [];
  next: [];
  disconnect: [id: number];
}>();

const { t } = useI18n();
const { width } = useDisplay();
const notify = useNotify();
const compact = computed(() => width.value < 600);
const disconnecting = ref(false);

const open = computed({
  get: () => props.modelValue,
  set: (v: boolean) => emit("update:modelValue", v),
});

const address = computed(() => (props.record ? targetAddress(props.record) : ""));
const badge = computed(() => (props.record ? protocolBadge(props.record) : ""));
const outcome = computed(() =>
  props.record ? statusOutcomeText(props.record) : "",
);
const outcomeColor = computed(() =>
  props.record ? statusOutcomeColor(props.record) : "primary",
);

const statusLabel = computed(() => {
  const s = props.record?.status;
  if (s === "active") return t("requests.status.active");
  if (s === "blocked") return t("requests.status.blocked");
  if (s === "error") return t("requests.status.error");
  return t("requests.status.closed");
});

function hopRoleLabel(role: string): string {
  switch (role) {
    case "dialerProxy":
      return t("requests.role.dialerProxy");
    case "proxySettings":
      return t("requests.role.proxySettings");
    case "direct":
      return t("requests.role.direct");
    case "block":
      return t("requests.role.block");
    case "upstream":
      return t("requests.role.upstream");
    case "skipped":
      return t("requests.role.skipped");
    case "cache":
      return t("requests.role.cache");
    default:
      return t("requests.role.outbound");
  }
}

async function copyText(text: string, label: string) {
  if (!text) return;
  try {
    await writeClipboard(text);
    notify.success(t("requests.copied", { item: label }));
  } catch {
    notify.warning(t("requests.copyFailed"));
  }
}

function copyHost() {
  if (!props.record) return;
  void copyText(props.record.host || address.value, t("requests.copyHost"));
}

function copyRuleSnippet() {
  if (!props.record) return;
  const snippet = buildRoutingASnippet(props.record);
  void copyText(snippet, t("requests.copyRule"));
}

function onDisconnect() {
  if (!props.record || disconnecting.value) return;
  disconnecting.value = true;
  emit("disconnect", props.record.id);
  setTimeout(() => {
    disconnecting.value = false;
  }, 400);
}

function onKeydown(e: KeyboardEvent) {
  if (!props.modelValue) return;
  if (e.key === "ArrowLeft" && props.hasPrev) {
    emit("prev");
    e.preventDefault();
  } else if (e.key === "ArrowRight" && props.hasNext) {
    emit("next");
    e.preventDefault();
  }
}

onMounted(() => window.addEventListener("keydown", onKeydown));
onBeforeUnmount(() => window.removeEventListener("keydown", onKeydown));
</script>

<template>
  <v-dialog
    v-model="open"
    :fullscreen="compact"
    max-width="640"
    scrollable
  >
    <v-card v-if="record" :rounded="compact ? '0' : 'xl'" class="req-detail">
      <div class="req-detail__head px-5 pt-4 pb-3">
        <div class="d-flex align-center ga-2">
          <v-chip
            size="small"
            variant="tonal"
            :color="outcomeColor"
            class="flex-shrink-0"
          >
            {{ outcome || statusLabel }}
          </v-chip>
          <span class="req-detail__proto md3-label-medium flex-shrink-0">
            {{ badge }}
          </span>
          <v-spacer />
          <span class="md3-label-small text-on-surface-variant req-detail__pos">
            {{ positionLabel }}
          </span>
          <v-btn
            :icon="mdiChevronLeft"
            variant="text"
            size="small"
            :disabled="!hasPrev"
            :aria-label="t('requests.prev')"
            @click="emit('prev')"
          />
          <v-btn
            :icon="mdiChevronRight"
            variant="text"
            size="small"
            :disabled="!hasNext"
            :aria-label="t('requests.next')"
            @click="emit('next')"
          />
          <v-btn
            :icon="mdiClose"
            variant="text"
            size="small"
            :aria-label="t('operations.cancel')"
            @click="open = false"
          />
        </div>
        <h2 class="req-detail__title md3-title-medium mt-2" dir="auto">
          {{ address }}
        </h2>
        <div class="md3-body-small text-on-surface-variant mt-1">
          {{ formatFullTime(record.timestampMs) }} · {{ record.network }}
          <template v-if="record.sourceAddr">
            · {{ record.sourceAddr }}
          </template>
        </div>
      </div>

      <v-divider />

      <v-card-text class="px-5 py-4">
        <div class="req-detail__metrics mb-4">
          <div class="req-detail__tile">
            <span class="md3-label-small text-on-surface-variant">
              {{ t("requests.metrics.ttfb") }}
            </span>
            <span class="md3-title-small req-detail__num">
              {{ formatMs(record.ttfbMs) }}
            </span>
          </div>
          <div class="req-detail__tile">
            <span class="md3-label-small text-on-surface-variant">
              {{ t("requests.metrics.duration") }}
            </span>
            <span class="md3-title-small req-detail__num">
              {{ formatMs(record.durationMs) }}
            </span>
          </div>
          <div class="req-detail__tile">
            <span class="md3-label-small text-on-surface-variant">
              {{ t("requests.metrics.traffic") }}
            </span>
            <span class="md3-title-small req-detail__num">
              ↑{{ formatBytes(record.upBytes) }} · ↓{{ formatBytes(record.downBytes) }}
            </span>
          </div>
          <div class="req-detail__tile">
            <span class="md3-label-small text-on-surface-variant">
              {{ t("requests.metrics.status") }}
            </span>
            <span class="md3-title-small req-detail__num">
              {{ outcome ? `${outcome} (${statusLabel})` : statusLabel }}
            </span>
          </div>
        </div>

        <v-alert
          v-if="record.error"
          type="error"
          variant="tonal"
          density="compact"
          :icon="mdiAlertCircleOutline"
          class="mb-4"
        >
          <span class="req-detail__mono">{{ record.error }}</span>
        </v-alert>

        <v-alert
          v-if="record.fallbackNote"
          type="warning"
          variant="tonal"
          density="compact"
          :icon="mdiInformationOutline"
          class="mb-4"
        >
          {{ record.fallbackNote }}
        </v-alert>

        <h3 class="md3-label-large text-on-surface-variant mb-3">
          {{ t("requests.chain.title") }}
        </h3>

        <ol class="req-chain">
          <!-- Stage 1: Inbound & target / sniffing -->
          <li class="req-chain__step">
            <span class="req-chain__index md3-label-small">1</span>
            <div class="req-chain__body">
              <div class="md3-label-medium text-on-surface-variant">
                {{ t("requests.chain.stage1") }}
              </div>
              <div class="md3-body-medium mt-1">
                <span class="req-chain__tag">{{ record.inboundTag || "—" }}</span>
                <span
                  v-if="record.inboundProto"
                  class="md3-body-small text-on-surface-variant ms-2"
                >
                  {{ record.inboundProto }}
                </span>
                <span
                  v-if="record.sourceAddr"
                  class="md3-body-small text-on-surface-variant ms-2 req-detail__mono"
                >
                  {{ record.sourceAddr }}
                </span>
              </div>
              <div
                v-if="record.sniffed && record.originalTarget"
                class="md3-body-small text-on-surface-variant mt-1 req-detail__mono"
              >
                {{ record.originalTarget }} → {{ address }}
                ({{ t("requests.chain.sniffed") }})
              </div>
              <div
                v-if="record.path"
                class="md3-body-small text-on-surface-variant mt-1 req-detail__mono req-detail__break"
                dir="auto"
              >
                {{ record.method ? `${record.method} ` : "" }}{{ record.path }}
              </div>
            </div>
          </li>

          <!-- Stage 2: Matched rule -->
          <li class="req-chain__step">
            <span class="req-chain__index md3-label-small">2</span>
            <div class="req-chain__body">
              <div class="md3-label-medium text-on-surface-variant">
                {{ t("requests.chain.stage2") }}
              </div>
              <div class="md3-body-medium mt-1 req-detail__mono req-detail__break">
                {{ record.ruleDesc || record.ruleTag || "default" }}
              </div>
              <div
                v-if="record.ruleTag && record.ruleTag !== record.ruleDesc"
                class="md3-body-small text-on-surface-variant"
              >
                {{ record.ruleTag }}
              </div>
            </div>
          </li>

          <!-- Stage 3: Proxy group & strategy -->
          <li class="req-chain__step">
            <span class="req-chain__index md3-label-small">3</span>
            <div class="req-chain__body">
              <div class="md3-label-medium text-on-surface-variant">
                {{ t("requests.chain.stage3") }}
              </div>
              <div class="d-flex align-center flex-wrap ga-2 mt-1">
                <span class="req-chain__group md3-label-medium">
                  {{ record.group || record.outboundTag || "—" }}
                </span>
                <v-chip
                  v-if="record.strategy"
                  size="x-small"
                  variant="tonal"
                  color="secondary"
                >
                  {{ record.strategy }}
                </v-chip>
              </div>
            </div>
          </li>

          <!-- Stage 4: Relay / Multi-hop chain -->
          <li class="req-chain__step">
            <span class="req-chain__index md3-label-small">4</span>
            <div class="req-chain__body">
              <div class="md3-label-medium text-on-surface-variant">
                {{ t("requests.chain.stage4") }}
              </div>
              <div
                v-if="record.chain && record.chain.length"
                class="d-flex flex-column ga-1 mt-1"
              >
                <div
                  v-for="(hop, idx) in record.chain"
                  :key="`${hop.tag}-${hop.role}-${idx}`"
                  class="d-flex align-center flex-wrap ga-2"
                >
                  <v-chip
                    size="x-small"
                    variant="tonal"
                    :color="
                      hop.role === 'skipped'
                        ? 'warning'
                        : hop.role === 'block'
                          ? 'error'
                          : hop.role === 'cache'
                            ? 'info'
                            : 'primary'
                    "
                  >
                    {{ hopRoleLabel(hop.role) }}
                  </v-chip>
                  <span class="md3-body-medium req-detail__mono">
                    {{ hop.label || hop.tag }}
                  </span>
                  <span
                    v-if="hop.proto"
                    class="md3-body-small text-on-surface-variant"
                  >
                    {{ hop.proto }}
                  </span>
                  <span
                    v-if="hop.inferred"
                    class="md3-label-small text-on-surface-variant"
                  >
                    ({{ t("requests.chain.inferred") }})
                  </span>
                </div>
              </div>
              <div v-else class="md3-body-small text-on-surface-variant mt-1">
                {{ t("requests.chain.noExtraHops") }}
              </div>
            </div>
          </li>

          <!-- Stage 5: Final effective node -->
          <li class="req-chain__step req-chain__step--last">
            <span class="req-chain__index req-chain__index--final md3-label-small">5</span>
            <div class="req-chain__body">
              <div class="md3-label-medium text-on-surface-variant">
                {{ t("requests.chain.stage5") }}
              </div>
              <div class="d-flex align-center flex-wrap ga-2 mt-1">
                <span class="md3-title-small">
                  {{ record.effectiveNode || record.outboundTag || "—" }}
                </span>
                <v-chip
                  v-if="record.effectiveProto"
                  size="x-small"
                  variant="tonal"
                  color="primary"
                >
                  {{ record.effectiveProto }}
                </v-chip>
              </div>
              <div
                v-if="record.resolved"
                class="md3-body-small text-on-surface-variant mt-1 req-detail__mono req-detail__break"
              >
                {{ t("requests.chain.resolved") }}: {{ record.resolved }}
              </div>
            </div>
          </li>
        </ol>
      </v-card-text>

      <v-divider />

      <v-card-actions class="px-5 py-3 d-flex align-center justify-space-between flex-wrap ga-2">
        <div class="d-flex align-center flex-wrap ga-2">
          <v-btn
            variant="tonal"
            size="small"
            :prepend-icon="mdiContentCopy"
            @click="copyHost"
          >
            {{ t("requests.copyHost") }}
          </v-btn>
          <v-btn
            variant="tonal"
            size="small"
            :prepend-icon="mdiContentCopy"
            @click="copyRuleSnippet"
          >
            {{ t("requests.copyRule") }}
          </v-btn>
        </div>
        <v-btn
          v-if="record.status === 'active'"
          variant="tonal"
          color="error"
          size="small"
          :prepend-icon="mdiLanDisconnect"
          :loading="disconnecting"
          @click="onDisconnect"
        >
          {{ t("requests.disconnect") }}
        </v-btn>
      </v-card-actions>
    </v-card>
  </v-dialog>
</template>

<style scoped>
.req-detail__head {
  background: rgb(var(--v-theme-surface-container-low));
}
.req-detail__proto {
  padding: 2px 8px;
  border-radius: 6px;
  background: rgb(var(--v-theme-surface-container-high));
  color: rgb(var(--v-theme-on-surface-variant));
}
.req-detail__pos {
  font-variant-numeric: tabular-nums;
}
.req-detail__title {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  overflow-wrap: anywhere;
}
.req-detail__mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
.req-detail__break {
  overflow-wrap: anywhere;
}
.req-detail__metrics {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
}
@media (min-width: 600px) {
  .req-detail__metrics {
    grid-template-columns: repeat(4, minmax(0, 1fr));
  }
}
.req-detail__tile {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 10px 12px;
  border-radius: 12px;
  background: rgb(var(--v-theme-surface-container-low));
}
.req-detail__num {
  font-variant-numeric: tabular-nums;
  overflow-wrap: anywhere;
}
.req-chain {
  list-style: none;
  padding: 0;
  margin: 0;
}
.req-chain__step {
  position: relative;
  display: flex;
  gap: 12px;
  padding-bottom: 16px;
}
.req-chain__step::before {
  content: "";
  position: absolute;
  left: 11px;
  top: 24px;
  bottom: 2px;
  width: 2px;
  background: rgba(var(--v-theme-outline-variant), 0.7);
}
.req-chain__step--last {
  padding-bottom: 0;
}
.req-chain__step--last::before {
  display: none;
}
.req-chain__index {
  width: 24px;
  height: 24px;
  border-radius: 50%;
  flex-shrink: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  background: rgb(var(--v-theme-secondary-container));
  color: rgb(var(--v-theme-on-secondary-container));
}
.req-chain__index--final {
  background: rgb(var(--v-theme-primary));
  color: rgb(var(--v-theme-on-primary));
}
.req-chain__body {
  min-width: 0;
  flex: 1;
}
.req-chain__tag {
  display: inline-block;
  padding: 1px 8px;
  border-radius: 6px;
  background: rgb(var(--v-theme-surface-container-high));
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
.req-chain__group {
  display: inline-flex;
  align-items: center;
  padding: 2px 10px;
  border-radius: 999px;
  background: rgb(var(--v-theme-secondary-container));
  color: rgb(var(--v-theme-on-secondary-container));
}
</style>
