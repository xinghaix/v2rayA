<script setup lang="ts">
import { computed } from "vue";
import { useI18n } from "vue-i18n";
import { mdiArrowRight } from "@mdi/js";
import type { RequestRecord } from "@/api/types";
import {
  formatBytes,
  formatMs,
  formatTime,
  protocolBadge,
  statusOutcomeColor,
  statusOutcomeText,
  targetAddress,
} from "./model";

defineOptions({ name: "RequestCard" });

const props = defineProps<{
  record: RequestRecord;
}>();

const emit = defineEmits<{
  select: [record: RequestRecord];
}>();

const { t } = useI18n();

const address = computed(() => targetAddress(props.record));
const badge = computed(() => protocolBadge(props.record));
const outcome = computed(() => statusOutcomeText(props.record));
const outcomeColor = computed(() => statusOutcomeColor(props.record));
const totalBytes = computed(
  () => (props.record.upBytes || 0) + (props.record.downBytes || 0),
);
const relayCount = computed(() =>
  (props.record.chain ?? []).filter(
    (h) => h.role === "dialerProxy" || h.role === "proxySettings",
  ).length,
);
const showEffective = computed(
  () =>
    !!props.record.effectiveNode &&
    props.record.effectiveNode !== props.record.group,
);
</script>

<template>
  <v-card
    rounded="lg"
    variant="flat"
    color="surface-container-low"
    class="req-card pa-3"
    role="button"
    tabindex="0"
    @click="emit('select', record)"
    @keydown.enter.prevent="emit('select', record)"
    @keydown.space.prevent="emit('select', record)"
  >
    <div class="d-flex align-center ga-2">
      <span
        class="req-card__dot flex-shrink-0"
        :class="`req-card__dot--${record.status}`"
      />
      <span class="req-card__host md3-title-small text-truncate" dir="auto">
        {{ address }}
      </span>
      <v-spacer />
      <v-chip
        v-if="outcome"
        size="x-small"
        variant="tonal"
        :color="outcomeColor"
        class="req-card__code flex-shrink-0"
      >
        {{ outcome }}
      </v-chip>
      <v-chip
        v-else-if="record.status === 'blocked'"
        size="x-small"
        variant="tonal"
        color="secondary"
        class="flex-shrink-0"
      >
        {{ t("requests.status.blocked") }}
      </v-chip>
      <v-chip
        v-else-if="record.status === 'error'"
        size="x-small"
        variant="tonal"
        color="error"
        class="flex-shrink-0"
      >
        {{ t("requests.status.error") }}
      </v-chip>
      <v-chip
        v-else-if="record.status === 'active'"
        size="x-small"
        variant="tonal"
        color="primary"
        class="flex-shrink-0"
      >
        {{ t("requests.status.active") }}
      </v-chip>
    </div>

    <div class="d-flex align-center flex-wrap ga-1 mt-2">
      <span class="req-card__proto md3-label-small">{{ badge }}</span>
      <span
        v-if="record.inboundTag"
        class="md3-body-small text-on-surface-variant"
      >
        {{ record.inboundTag }}
      </span>
      <span
        v-if="record.ruleDesc"
        class="req-card__rule md3-body-small text-on-surface-variant text-truncate"
      >
        · {{ record.ruleDesc }}
      </span>
    </div>

    <div
      v-if="record.path || record.error"
      class="req-card__sub md3-body-small text-truncate mt-1"
      :class="record.error ? 'text-error' : 'text-on-surface-variant'"
      dir="auto"
    >
      {{ record.error || record.path }}
    </div>

    <div class="d-flex align-center ga-2 mt-2 pt-1 req-card__foot">
      <div class="d-flex align-center ga-1 req-card__chain">
        <span
          v-if="record.group"
          class="req-card__pill md3-label-small text-truncate"
          :class="{
            'req-card__pill--direct': record.group === 'direct',
            'req-card__pill--block': record.group === 'block',
            'req-card__pill--dns': record.group === 'DNS',
          }"
        >
          {{ record.group }}
        </span>
        <v-icon
          v-if="showEffective"
          :icon="mdiArrowRight"
          size="12"
          class="text-on-surface-variant flex-shrink-0"
        />
        <span
          v-if="showEffective"
          class="req-card__node md3-label-small text-truncate"
        >
          {{ record.effectiveNode }}
        </span>
        <span
          v-if="relayCount > 0"
          class="req-card__hop md3-label-small flex-shrink-0"
        >
          +{{ relayCount }}
        </span>
      </div>
      <v-spacer />
      <span class="req-card__metrics md3-label-small text-on-surface-variant">
        {{ formatMs(record.ttfbMs ?? record.durationMs) }}
        <template v-if="totalBytes > 0">
          · {{ formatBytes(totalBytes) }}
        </template>
        · {{ formatTime(record.timestampMs) }}
      </span>
    </div>
  </v-card>
</template>

<style scoped>
.req-card {
  cursor: pointer;
  transition: background-color 140ms ease;
  content-visibility: auto;
  contain-intrinsic-size: auto 128px;
}
.req-card:hover {
  background: rgb(var(--v-theme-surface-container)) !important;
}
.req-card:focus-visible {
  outline: 2px solid rgb(var(--v-theme-primary));
  outline-offset: 1px;
}
.req-card__dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: rgb(var(--v-theme-success));
}
.req-card__dot--active {
  background: rgb(var(--v-theme-primary));
  box-shadow: 0 0 0 3px rgba(var(--v-theme-primary), 0.22);
}
.req-card__dot--blocked {
  background: rgb(var(--v-theme-outline));
}
.req-card__dot--error {
  background: rgb(var(--v-theme-error));
}
.req-card__host {
  min-width: 0;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
.req-card__code {
  font-variant-numeric: tabular-nums;
}
.req-card__proto {
  display: inline-flex;
  align-items: center;
  padding: 1px 6px;
  border-radius: 6px;
  background: rgb(var(--v-theme-surface-container-high));
  color: rgb(var(--v-theme-on-surface-variant));
}
.req-card__rule {
  min-width: 0;
  flex: 1 1 80px;
}
.req-card__sub {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
.req-card__foot {
  border-top: 1px solid rgba(var(--v-theme-outline-variant), 0.45);
}
.req-card__chain {
  min-width: 0;
  overflow: hidden;
}
.req-card__pill {
  display: inline-flex;
  align-items: center;
  max-width: 112px;
  padding: 2px 7px;
  border-radius: 999px;
  background: rgb(var(--v-theme-secondary-container));
  color: rgb(var(--v-theme-on-secondary-container));
}
.req-card__pill--direct {
  background: rgb(var(--v-theme-surface-container-high));
  color: rgb(var(--v-theme-on-surface-variant));
}
.req-card__pill--block {
  background: rgb(var(--v-theme-error-container));
  color: rgb(var(--v-theme-on-error-container));
}
.req-card__pill--dns {
  background: rgb(var(--v-theme-tertiary-container));
  color: rgb(var(--v-theme-on-tertiary-container));
}
.req-card__node {
  max-width: 136px;
  color: rgb(var(--v-theme-on-surface));
}
.req-card__hop {
  padding: 1px 5px;
  border-radius: 999px;
  background: rgb(var(--v-theme-primary-container));
  color: rgb(var(--v-theme-on-primary-container));
}
.req-card__metrics {
  flex-shrink: 0;
  white-space: nowrap;
  font-variant-numeric: tabular-nums;
}
</style>
