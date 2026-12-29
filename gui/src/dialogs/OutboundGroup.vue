<script setup lang="ts">
// One outbound group's settings: the probe URL and interval the load
// balancer uses, its strategy type, and optional sticky / failover
// parameters. Resolves true after a save.
import { computed, nextTick, onMounted, reactive, ref } from "vue";
import { useI18n } from "vue-i18n";
import {
  mdiChevronDown,
  mdiChevronUp,
  mdiRestore,
  mdiTuneVariant,
} from "@mdi/js";
import {
  getOutbound,
  putOutbound,
  type FailoverRecoveryMode,
  type FailoverRecoverySetting,
  type OutboundMemberOption,
  type OutboundSetting,
} from "@/api";
import { errorText } from "@/api/errors";
import { useNotify } from "@/composables";

interface RecoveryDraft {
  mode: FailoverRecoveryMode;
  consecutiveSuccesses: string;
  minDwellMinutes: string;
  latencyAdvantageMs: string;
}

interface StickyLeastPingDraft {
  toleranceMs: string;
  consecutiveWins: string;
  minDwellMinutes: string;
}

interface StickyFailoverDraft {
  preferredNode: string;
  consecutiveFailures: string;
  autoRecovery: RecoveryDraft;
  manualRecovery: RecoveryDraft;
}

const DEFAULT_RECOVERY = (mode: FailoverRecoveryMode): RecoveryDraft => ({
  mode,
  consecutiveSuccesses: "5",
  minDwellMinutes: "10",
  latencyAdvantageMs: "30",
});

const DEFAULT_STICKY_LEAST_PING = (): StickyLeastPingDraft => ({
  toleranceMs: "30",
  consecutiveWins: "3",
  minDwellMinutes: "10",
});

const DEFAULT_STICKY_FAILOVER = (): StickyFailoverDraft => ({
  preferredNode: "",
  consecutiveFailures: "3",
  autoRecovery: DEFAULT_RECOVERY("keep"),
  manualRecovery: DEFAULT_RECOVERY("return"),
});

function toRecoveryDraft(
  src: FailoverRecoverySetting | undefined,
  defaultMode: FailoverRecoveryMode,
): RecoveryDraft {
  const mode =
    src?.mode === "keep" || src?.mode === "return" || src?.mode === "faster"
      ? src.mode
      : defaultMode;
  return {
    mode,
    consecutiveSuccesses: String(src?.consecutiveSuccesses ?? 5),
    minDwellMinutes: String(src?.minDwellMinutes ?? 10),
    latencyAdvantageMs: String(src?.latencyAdvantageMs ?? 30),
  };
}

function parseIntOrDefault(
  raw: string,
  min: number,
  max: number,
  fallback: number,
): number {
  const v = String(raw ?? "").trim();
  if (/^\d+$/.test(v)) {
    const n = Number(v);
    if (n >= min && n <= max) return n;
  }
  return fallback;
}

function toRecoveryPayload(d: RecoveryDraft): FailoverRecoverySetting {
  return {
    mode: d.mode,
    consecutiveSuccesses: parseIntOrDefault(d.consecutiveSuccesses, 1, 30, 5),
    minDwellMinutes: parseIntOrDefault(d.minDwellMinutes, 0, 1440, 10),
    latencyAdvantageMs: parseIntOrDefault(d.latencyAdvantageMs, 1, 2000, 30),
  };
}

defineOptions({ name: "OutboundGroupDialog" });
const props = defineProps<{ outbound: string }>();
const emit = defineEmits<{ close: [saved?: boolean] }>();
const { t } = useI18n();
const notify = useNotify();

const setting = reactive<OutboundSetting>({
  probeURL: "",
  probeInterval: "",
  type: "leastping",
});
const stableDraft = reactive<StickyLeastPingDraft>(DEFAULT_STICKY_LEAST_PING());
const failoverDraft = reactive<StickyFailoverDraft>(DEFAULT_STICKY_FAILOVER());
const members = ref<OutboundMemberOption[]>([]);
const expanded = ref(false);
const form = ref<{ validate(): Promise<{ valid: boolean }> } | null>(null);
const scrollBox = ref<{ $el: HTMLElement } | null>(null);
const panel = ref<HTMLElement | null>(null);
const saving = ref(false);

const isStickyLeastPing = computed(() => setting.type === "stickyleastping");
const isStickyFailover = computed(() => setting.type === "stickyfailover");
const isSticky = computed(
  () => isStickyLeastPing.value || isStickyFailover.value,
);
const isAutoPreferred = computed(() => failoverDraft.preferredNode === "");
const activeRecovery = computed<RecoveryDraft>(() =>
  isAutoPreferred.value
    ? failoverDraft.autoRecovery
    : failoverDraft.manualRecovery,
);

const strategyItems = computed(() => [
  { value: "leastping", title: t("setting.options.leastPing") },
  {
    value: "stickyleastping",
    title: t("outbound.strategies.stickyLeastPingRecommended"),
  },
  {
    value: "stickyfailover",
    title: t("outbound.strategies.stickyFailover"),
  },
  { value: "leastload", title: t("outbound.strategies.leastLoad") },
  { value: "roundrobin", title: t("outbound.strategies.roundRobin") },
  { value: "random", title: t("outbound.strategies.random") },
]);

const preferredNodeItems = computed(() => [
  { value: "", title: t("outbound.sticky.preferredAuto") },
  ...members.value.map((m) => ({
    value: m.link,
    title: m.name || m.address,
  })),
]);

const recoveryItems = computed(() => [
  { value: "keep", title: t("outbound.sticky.recoveryKeep") },
  { value: "return", title: t("outbound.sticky.recoveryReturn") },
  { value: "faster", title: t("outbound.sticky.recoveryFaster") },
]);

function intRangeRule(min: number, max: number) {
  return (value: string) => {
    const v = String(value ?? "").trim();
    if (/^\d+$/.test(v)) {
      const n = Number(v);
      if (n >= min && n <= max) return true;
    }
    return t("outbound.sticky.invalidIntegerRange", { min, max });
  };
}

function probeUrlRule(value: string) {
  try {
    const parsed = new URL(String(value ?? "").trim());
    return /^https?:$/.test(parsed.protocol) && parsed.host !== ""
      ? true
      : t("outbound.sticky.invalidUrl");
  } catch {
    return t("outbound.sticky.invalidUrl");
  }
}

function probeIntervalRule(value: string) {
  const v = String(value ?? "").trim();
  if (!/^(?:\d+(?:\.\d+)?(?:ns|us|µs|ms|s|m|h))+$/.test(v)) {
    return t("outbound.sticky.invalidInterval");
  }
  const units: Record<string, number> = {
    h: 3600,
    m: 60,
    s: 1,
    ms: 0.001,
    us: 1e-6,
    µs: 1e-6,
    ns: 1e-9,
  };
  let totalSec = 0;
  for (const match of v.matchAll(/(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)/g)) {
    totalSec += Number(match[1]) * units[match[2]];
  }
  return totalSec >= 1 && totalSec <= 365 * 24 * 3600
    ? true
    : t("outbound.sticky.invalidInterval");
}

const isCustomized = computed(() => {
  if (isStickyLeastPing.value) {
    return (
      JSON.stringify(stableDraft) !==
      JSON.stringify(DEFAULT_STICKY_LEAST_PING())
    );
  }
  if (isStickyFailover.value) {
    return (
      JSON.stringify(failoverDraft) !==
      JSON.stringify(DEFAULT_STICKY_FAILOVER())
    );
  }
  return false;
});

const strategySummary = computed(() => {
  if (isStickyLeastPing.value) {
    const valid =
      intRangeRule(0, 2000)(stableDraft.toleranceMs) === true &&
      intRangeRule(1, 10)(stableDraft.consecutiveWins) === true &&
      intRangeRule(0, 1440)(stableDraft.minDwellMinutes) === true;
    if (!valid) return t("outbound.sticky.summaryStableInvalid");
    const stay = Number(stableDraft.minDwellMinutes);
    const gap = Number(stableDraft.toleranceMs);
    const wins = Number(stableDraft.consecutiveWins);
    if (stay > 0 && gap > 0) {
      return t("outbound.sticky.summaryStableDwellLead", { stay, gap, wins });
    }
    if (stay > 0) {
      return t("outbound.sticky.summaryStableDwellLower", { stay, wins });
    }
    if (gap > 0) {
      return t("outbound.sticky.summaryStableNoDwellLead", { gap, wins });
    }
    return t("outbound.sticky.summaryStableNoDwellLower", { wins });
  }
  if (isStickyFailover.value) {
    if (intRangeRule(1, 10)(failoverDraft.consecutiveFailures) !== true) {
      return t("outbound.sticky.summaryFailoverInvalid");
    }
    const miss = Number(failoverDraft.consecutiveFailures);
    if (isAutoPreferred.value) {
      return t("outbound.sticky.summaryFailoverAuto", { miss });
    }
    const picked = members.value.find(
      (m) => m.link === failoverDraft.preferredNode,
    );
    const label = picked
      ? picked.name || picked.address
      : failoverDraft.preferredNode;
    return t("outbound.sticky.summaryFailoverManual", { node: label, miss });
  }
  return "";
});

const recoverySummary = computed(() => {
  const rec = activeRecovery.value;
  if (rec.mode === "keep") return t("outbound.sticky.recoveryDescKeep");
  const valid =
    intRangeRule(1, 30)(rec.consecutiveSuccesses) === true &&
    intRangeRule(0, 1440)(rec.minDwellMinutes) === true &&
    (rec.mode !== "faster" ||
      intRangeRule(1, 2000)(rec.latencyAdvantageMs) === true);
  if (!valid) return t("outbound.sticky.recoveryDescInvalid");
  const target = isAutoPreferred.value
    ? t("outbound.sticky.recoveryTargetAuto")
    : t("outbound.sticky.recoveryTargetManual");
  const stay = Number(rec.minDwellMinutes);
  const success = Number(rec.consecutiveSuccesses);
  const gap = Number(rec.latencyAdvantageMs);
  if (rec.mode === "faster") {
    return stay > 0
      ? t("outbound.sticky.recoveryDescFasterDwell", {
          stay,
          target,
          success,
          gap,
        })
      : t("outbound.sticky.recoveryDescFasterNoDwell", {
          target,
          success,
          gap,
        });
  }
  return stay > 0
    ? t("outbound.sticky.recoveryDescReturnDwell", { stay, target, success })
    : t("outbound.sticky.recoveryDescReturnNoDwell", { target, success });
});

function scrollPanelIntoView() {
  if (!expanded.value || !panel.value || !scrollBox.value?.$el) return;
  const box = scrollBox.value.$el;
  const overflow =
    panel.value.getBoundingClientRect().bottom -
    box.getBoundingClientRect().bottom;
  if (overflow > 0) box.scrollTop += overflow + 8;
}

function onTypeChange(nextType: string) {
  expanded.value =
    nextType === "stickyleastping" || nextType === "stickyfailover";
  void nextTick(() => {
    if (scrollBox.value?.$el) scrollBox.value.$el.scrollTop = 0;
  });
}

function resetRecommended() {
  if (isStickyLeastPing.value) {
    Object.assign(stableDraft, DEFAULT_STICKY_LEAST_PING());
  } else if (isStickyFailover.value) {
    const def = DEFAULT_STICKY_FAILOVER();
    failoverDraft.preferredNode = def.preferredNode;
    failoverDraft.consecutiveFailures = def.consecutiveFailures;
    Object.assign(failoverDraft.autoRecovery, def.autoRecovery);
    Object.assign(failoverDraft.manualRecovery, def.manualRecovery);
  }
  void nextTick(() => {
    panel.value?.querySelectorAll("input").forEach((el) => el.blur());
  });
}

onMounted(async () => {
  try {
    const res = await getOutbound(props.outbound);
    members.value = res.members ?? [];
    setting.probeURL = res.setting.probeURL ?? "";
    setting.probeInterval = res.setting.probeInterval ?? "";
    setting.type = res.setting.type ?? "leastping";
    setting.selected = res.setting.selected;

    if (res.setting.stickyLeastPing) {
      stableDraft.toleranceMs = String(
        res.setting.stickyLeastPing.toleranceMs ?? 30,
      );
      stableDraft.consecutiveWins = String(
        res.setting.stickyLeastPing.consecutiveWins ?? 3,
      );
      stableDraft.minDwellMinutes = String(
        res.setting.stickyLeastPing.minDwellMinutes ?? 10,
      );
    }

    if (res.setting.stickyFailover) {
      const savedPref = res.setting.stickyFailover.preferredNode ?? "";
      // Fall back to auto if the previously chosen preferred member is gone.
      const hasMember =
        !savedPref ||
        members.value.length === 0 ||
        members.value.some((m) => m.link === savedPref);
      failoverDraft.preferredNode = hasMember ? savedPref : "";
      failoverDraft.consecutiveFailures = String(
        res.setting.stickyFailover.consecutiveFailures ?? 3,
      );
      Object.assign(
        failoverDraft.autoRecovery,
        toRecoveryDraft(res.setting.stickyFailover.autoRecovery, "keep"),
      );
      Object.assign(
        failoverDraft.manualRecovery,
        toRecoveryDraft(res.setting.stickyFailover.manualRecovery, "return"),
      );
    }

    expanded.value = isSticky.value;
  } catch (err) {
    notify.warning(errorText(err));
  }
});

async function save() {
  const check = await form.value?.validate();
  if (check && !check.valid) {
    if (isSticky.value) expanded.value = true;
    await nextTick();
    scrollBox.value?.$el
      ?.querySelector<HTMLInputElement>(".v-input--error input")
      ?.focus();
    return;
  }

  const payload: OutboundSetting = {
    probeURL: setting.probeURL.trim(),
    probeInterval: setting.probeInterval.trim(),
    type: setting.type,
    ...(setting.selected ? { selected: setting.selected } : {}),
  };

  if (isStickyLeastPing.value) {
    payload.stickyLeastPing = {
      toleranceMs: Number(stableDraft.toleranceMs),
      consecutiveWins: Number(stableDraft.consecutiveWins),
      minDwellMinutes: Number(stableDraft.minDwellMinutes),
    };
  } else if (isStickyFailover.value) {
    payload.stickyFailover = {
      preferredNode: failoverDraft.preferredNode,
      consecutiveFailures: Number(failoverDraft.consecutiveFailures),
      autoRecovery: toRecoveryPayload(failoverDraft.autoRecovery),
      manualRecovery: toRecoveryPayload(failoverDraft.manualRecovery),
    };
  }

  saving.value = true;
  try {
    await putOutbound({ outbound: props.outbound, setting: payload });
    notify.success(t("outbound.settingSaved"));
    emit("close", true);
  } catch (err) {
    notify.warning(
      t("outbound.settingSaveFailed", { message: errorText(err) }),
    );
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <v-card>
    <v-card-item class="px-6 pt-6 pb-2">
      <v-card-title class="md3-headline-small pa-0">
        {{ t("common.proxyGroups") }}
        <span class="text-on-surface-variant ms-2">{{
          outbound.toUpperCase()
        }}</span>
      </v-card-title>
    </v-card-item>
    <v-card-text ref="scrollBox" class="px-6 outbound-dialog-body">
      <v-form ref="form" @submit.prevent="save">
        <v-text-field
          v-model="setting.probeURL"
          :label="t('outbound.probeUrl')"
          :rules="[probeUrlRule]"
          dir="ltr"
        />
        <v-text-field
          v-model="setting.probeInterval"
          :label="t('outbound.probeInterval')"
          :rules="[probeIntervalRule]"
          dir="ltr"
        />
        <v-select
          v-model="setting.type"
          :items="strategyItems"
          :label="t('outbound.type')"
          :hide-details="isSticky ? 'auto' : false"
          @update:model-value="onTypeChange"
        />

        <template v-if="isSticky">
          <p
            class="md3-body-medium text-on-surface-variant mt-3 mb-2 outbound-summary"
            aria-live="polite"
          >
            {{ strategySummary }}
          </p>
          <div class="d-flex align-center outbound-tools">
            <v-btn
              variant="text"
              class="px-1"
              color="primary"
              :prepend-icon="mdiTuneVariant"
              :append-icon="expanded ? mdiChevronUp : mdiChevronDown"
              :aria-expanded="expanded"
              aria-controls="outbound-sticky-parameters"
              @click="expanded = !expanded"
            >
              {{ t("outbound.sticky.customSettings") }}
            </v-btn>
            <v-spacer />
            <span
              v-if="!isCustomized"
              class="md3-label-medium text-on-surface-variant"
            >
              {{ t("outbound.sticky.recommendedBadge") }}
            </span>
            <span v-else-if="!expanded" class="md3-label-medium text-primary">
              {{ t("outbound.sticky.customizedBadge") }}
            </span>
            <v-btn
              v-else
              variant="text"
              size="small"
              class="px-1"
              color="primary"
              :prepend-icon="mdiRestore"
              @click="resetRecommended"
            >
              {{ t("outbound.sticky.resetRecommended") }}
            </v-btn>
          </div>

          <v-expand-transition @after-enter="scrollPanelIntoView">
            <div
              v-show="expanded"
              id="outbound-sticky-parameters"
              ref="panel"
              class="rounded-lg mt-2 pa-3 pt-5 outbound-options"
            >
              <template v-if="isStickyLeastPing">
                <div class="outbound-fields">
                  <v-text-field
                    v-model="stableDraft.toleranceMs"
                    :label="t('outbound.sticky.tolerance')"
                    suffix="ms"
                    inputmode="numeric"
                    :rules="[intRangeRule(0, 2000)]"
                    hide-details="auto"
                    dir="ltr"
                  />
                  <v-text-field
                    v-model="stableDraft.consecutiveWins"
                    :label="t('outbound.sticky.consecutiveWins')"
                    :suffix="t('outbound.sticky.timesSuffix')"
                    inputmode="numeric"
                    :rules="[intRangeRule(1, 10)]"
                    hide-details="auto"
                    dir="ltr"
                  />
                </div>
                <v-text-field
                  v-model="stableDraft.minDwellMinutes"
                  :label="t('outbound.sticky.minDwell')"
                  :suffix="t('outbound.sticky.minutesSuffix')"
                  inputmode="numeric"
                  :rules="[intRangeRule(0, 1440)]"
                  hide-details="auto"
                  class="mt-4"
                  dir="ltr"
                />
                <p class="md3-body-small mt-2 mb-0 text-on-surface-variant">
                  {{ t("outbound.sticky.dwellHint") }}
                </p>
              </template>

              <template v-else-if="isStickyFailover">
                <v-select
                  v-model="failoverDraft.preferredNode"
                  :label="t('outbound.sticky.preferredNode')"
                  :items="preferredNodeItems"
                  hide-details="auto"
                  @update:model-value="() => nextTick(scrollPanelIntoView)"
                />
                <v-text-field
                  v-model="failoverDraft.consecutiveFailures"
                  :label="t('outbound.sticky.consecutiveFailures')"
                  :suffix="t('outbound.sticky.timesSuffix')"
                  class="mt-4"
                  inputmode="numeric"
                  :rules="[intRangeRule(1, 10)]"
                  hide-details="auto"
                  dir="ltr"
                />
                <v-select
                  v-model="activeRecovery.mode"
                  :label="t('outbound.sticky.recoveryPolicy')"
                  :items="recoveryItems"
                  class="mt-4"
                  hide-details="auto"
                  @update:model-value="() => nextTick(scrollPanelIntoView)"
                />
                <p
                  class="md3-body-small mt-2 mb-0 text-on-surface-variant"
                  aria-live="polite"
                >
                  {{ recoverySummary }}
                </p>

                <template v-if="activeRecovery.mode !== 'keep'">
                  <div class="outbound-fields mt-4">
                    <v-text-field
                      v-model="activeRecovery.consecutiveSuccesses"
                      :label="t('outbound.sticky.recoverySuccesses')"
                      :suffix="t('outbound.sticky.timesSuffix')"
                      inputmode="numeric"
                      :rules="[intRangeRule(1, 30)]"
                      hide-details="auto"
                      dir="ltr"
                    />
                    <v-text-field
                      v-model="activeRecovery.minDwellMinutes"
                      :label="t('outbound.sticky.minDwell')"
                      :suffix="t('outbound.sticky.minutesSuffix')"
                      inputmode="numeric"
                      :rules="[intRangeRule(0, 1440)]"
                      hide-details="auto"
                      dir="ltr"
                    />
                  </div>
                  <v-text-field
                    v-if="activeRecovery.mode === 'faster'"
                    v-model="activeRecovery.latencyAdvantageMs"
                    :label="t('outbound.sticky.recoveryAdvantage')"
                    suffix="ms"
                    class="mt-4"
                    inputmode="numeric"
                    :rules="[intRangeRule(1, 2000)]"
                    hide-details="auto"
                    dir="ltr"
                  />
                  <p class="md3-body-small mt-2 mb-0 text-on-surface-variant">
                    {{ t("outbound.sticky.recoveryDwellHint") }}
                  </p>
                </template>
              </template>
            </div>
          </v-expand-transition>
        </template>
      </v-form>
    </v-card-text>
    <v-card-actions class="px-6 pb-4">
      <v-spacer />
      <v-btn variant="text" @click="emit('close')">{{
        t("operations.cancel")
      }}</v-btn>
      <v-btn variant="flat" color="primary" :loading="saving" @click="save">{{
        t("operations.save")
      }}</v-btn>
    </v-card-actions>
  </v-card>
</template>

<style scoped>
.outbound-dialog-body {
  overscroll-behavior: contain;
  scroll-padding: 12px;
}
.outbound-dialog-body :deep(.v-form) {
  padding-top: 4px;
}
.outbound-summary {
  line-height: 1.6;
  text-wrap: pretty;
}
.outbound-tools {
  gap: 4px;
  flex-wrap: wrap;
}
.outbound-tools :deep(.v-btn) {
  letter-spacing: normal;
}
.outbound-options {
  background: rgb(var(--v-theme-surface-container));
  container-type: inline-size;
}
.outbound-options :deep(.v-input),
.outbound-options :deep(.v-field__input) {
  min-width: 0;
}
.outbound-options :deep(.v-select__selection-text) {
  white-space: nowrap;
  text-overflow: ellipsis;
  overflow: hidden;
}
.outbound-fields {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px;
}
@container (max-width: 290px) {
  .outbound-fields {
    grid-template-columns: 1fr;
  }
}
</style>
