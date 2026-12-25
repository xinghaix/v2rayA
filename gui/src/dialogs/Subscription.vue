<script setup lang="ts">
// Subscription refresh policy, UA compatibility, temporary-link protection,
// and the existing PROXY auto-selection option.
import { computed, reactive, ref } from "vue";
import { useI18n } from "vue-i18n";
import { patchSubscription } from "@/api";
import { errorText } from "@/api/errors";
import type { TouchSubscription } from "@/api/types";
import { useNotify } from "@/composables/useNotify";
import { subscriptionName } from "@/views/subscriptions/model";
import {
  resolveUserAgentValue,
  splitUserAgentValue,
  subscriptionAutoPinItems,
  subscriptionUserAgentItems,
} from "@/views/settings/options";

defineOptions({ name: "SubscriptionDialog" });
const props = defineProps<{ subscription: TouchSubscription }>();
const emit = defineEmits<{ close: [saved?: boolean] }>();
const { t } = useI18n();
const notify = useNotify();

const initialUA = splitUserAgentValue(props.subscription.userAgent, true);
const uaPreset = ref(initialUA.preset);
const uaCustom = ref(initialUA.custom);

// the old page sent the row with its servers emptied
const form = reactive({
  updateMode: "disabled" as NonNullable<TouchSubscription["updateMode"]>,
  updateIntervalMinutes: 0,
  failureIntervalMinutes: 1,
  allowDirectRecovery: false,
  temporary: false,
  disabled: false,
  autoPinCert: "" as NonNullable<TouchSubscription["autoPinCert"]>,
  ...props.subscription,
  servers: [],
  nodeDns: props.subscription.nodeDns || "auto",
});
const enabled = computed({
  get: () => !form.disabled,
  set: (value: boolean) => {
    form.disabled = !value;
  },
});

const updateModes = computed(() => [
  { value: "disabled", title: t("subscription.updateModes.disabled") },
  { value: "on_start", title: t("subscription.updateModes.onStart") },
  { value: "at_interval", title: t("subscription.updateModes.interval") },
  {
    value: "interval_failsafe",
    title: t("subscription.updateModes.intervalFailsafe"),
  },
]);
const uaItems = computed(() => subscriptionUserAgentItems(t, true));
const autoPinItems = computed(() => subscriptionAutoPinItems(t));
const isLocalAddress = computed(() =>
  form.address.trim().toLowerCase().startsWith("local://"),
);
const autoUpdatePaused = computed(
  () => form.disabled || form.temporary || isLocalAddress.value,
);
const needsRegularInterval = computed(
  () =>
    form.updateMode === "at_interval" ||
    form.updateMode === "interval_failsafe",
);
const needsFailureInterval = computed(
  () => form.updateMode === "interval_failsafe",
);
const updateModeHelp = computed(() => {
  if (form.disabled) return t("subscription.updateModeHelp.pausedDisabled");
  if (isLocalAddress.value) return t("subscription.updateModeHelp.pausedLocal");
  if (form.temporary) return t("subscription.updateModeHelp.pausedTemporary");
  switch (form.updateMode) {
    case "on_start":
      return t("subscription.updateModeHelp.onStart");
    case "at_interval":
      return t("subscription.updateModeHelp.interval");
    case "interval_failsafe":
      return t("subscription.updateModeHelp.intervalFailsafe");
    default:
      return t("subscription.updateModeHelp.disabled");
  }
});
const saving = ref(false);
const validation = ref<{ validate(): Promise<{ valid: boolean }> } | null>(
  null,
);
const intervalRule = (minimum: number) => (v: unknown) =>
  (v !== "" &&
    v !== null &&
    Number.isInteger(Number(v)) &&
    Number(v) >= minimum &&
    Number(v) <= 525600) ||
  t("subscription.intervalInvalid", { minimum });
const customUARule = (v: unknown) => {
  const s = String(v ?? "").trim();
  if (!s) return t("configureServer.required");
  if (s.length > 256) return t("subscription.ua.tooLong");
  return true;
};

async function save() {
  if (saving.value) return;
  form.nodeDns = form.nodeDns.trim() || "auto";
  if (!(await validation.value?.validate())?.valid) return;
  const resolvedUA = resolveUserAgentValue(uaPreset.value, uaCustom.value);
  const payload = {
    ...form,
    ...(props.subscription.userAgent !== undefined || resolvedUA !== ""
      ? { userAgent: resolvedUA }
      : {}),
    ...(props.subscription.temporary !== undefined || form.temporary
      ? { temporary: form.temporary }
      : {}),
    ...(props.subscription.disabled !== undefined || form.disabled
      ? { disabled: form.disabled }
      : {}),
    ...(props.subscription.autoPinCert !== undefined || form.autoPinCert !== ""
      ? { autoPinCert: form.autoPinCert }
      : {}),
  };
  if (props.subscription.temporary === undefined && !form.temporary) {
    delete (payload as Partial<typeof payload>).temporary;
  }
  if (props.subscription.disabled === undefined && !form.disabled) {
    delete (payload as Partial<typeof payload>).disabled;
  }
  if (props.subscription.autoPinCert === undefined && form.autoPinCert === "") {
    delete (payload as Partial<typeof payload>).autoPinCert;
  }
  saving.value = true;
  try {
    await patchSubscription({ subscription: payload });
    notify.success(t("subscription.saved"));
    emit("close", true);
  } catch (err) {
    notify.warning(t("subscription.saveFailed", { message: errorText(err) }));
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <v-card>
    <v-card-item class="px-6 pt-6 pb-2">
      <v-card-title class="md3-headline-small pa-0">
        {{ t("configureSubscription.title") }}
      </v-card-title>
      <v-card-subtitle class="text-wrap" dir="auto">{{
        subscriptionName(subscription)
      }}</v-card-subtitle>
    </v-card-item>
    <v-card-text class="px-6">
      <v-form ref="validation" @submit.prevent="save">
        <v-sheet
          color="surface-container-high"
          rounded="lg"
          class="px-4 py-3 mb-4"
        >
          <v-switch
            v-model="enabled"
            color="primary"
            inset
            :label="t('subscription.enabled')"
            hide-details
          />
          <p class="md3-body-small text-medium-emphasis ma-0 mt-1">
            {{
              t(
                form.disabled
                  ? "subscription.disabledHint"
                  : "subscription.enabledHint",
              )
            }}
          </p>
        </v-sheet>
        <v-textarea
          v-model="form.address"
          :class="{ 'mb-3': isLocalAddress }"
          :label="t('subscription.subscription')"
          :hint="
            isLocalAddress ? t('subscription.localAddressHint') : undefined
          "
          :persistent-hint="isLocalAddress"
          rows="2"
          auto-grow
          dir="ltr"
          @keydown.enter="
            (e: KeyboardEvent) => (e.ctrlKey || e.metaKey) && save()
          "
        />
        <v-text-field
          v-model="form.remarks"
          :label="t('subscription.remarks')"
        />
        <v-text-field
          v-model="form.nodeDns"
          class="node-dns mb-4"
          :label="t('subscription.nodeDns')"
          :hint="t('subscription.nodeDnsHint')"
          placeholder="auto"
          persistent-hint
          dir="ltr"
        />
        <v-select
          v-model="form.updateMode"
          class="update-mode-select"
          :items="updateModes"
          :label="t('subscription.updateMode')"
          :disabled="autoUpdatePaused"
        />
        <p class="md3-body-large mb-4">
          {{ updateModeHelp }}
        </p>
        <div v-if="needsRegularInterval" style="padding-bottom: 28px">
          <v-text-field
            v-model.number="form.updateIntervalMinutes"
            type="number"
            min="1"
            max="525600"
            step="1"
            :label="t('subscription.updateIntervalMinutes')"
            :rules="[intervalRule(1)]"
            :hint="t('subscription.regularHelp')"
            :disabled="autoUpdatePaused"
            persistent-hint
          />
        </div>
        <div v-if="needsFailureInterval" style="padding-bottom: 16px">
          <v-text-field
            v-model.number="form.failureIntervalMinutes"
            type="number"
            min="1"
            max="525600"
            step="1"
            :label="t('subscription.failureIntervalMinutes')"
            :rules="[intervalRule(1)]"
            :hint="t('subscription.failureHelp')"
            :disabled="autoUpdatePaused"
            persistent-hint
          />
        </div>
        <div v-if="needsFailureInterval">
          <v-switch
            v-model="form.allowDirectRecovery"
            :label="t('subscription.allowDirectRecovery')"
            :disabled="autoUpdatePaused"
            hide-details
          />
          <p class="md3-body-small text-medium-emphasis mb-4">
            {{ t("subscription.recoveryRouteHelp") }}
          </p>
        </div>
        <v-select
          v-model="uaPreset"
          class="ua-select mb-3"
          :items="uaItems"
          :label="t('subscription.ua.label')"
        />
        <v-text-field
          v-if="uaPreset === 'custom'"
          v-model="uaCustom"
          :label="t('subscription.ua.customLabel')"
          :placeholder="t('subscription.ua.customPlaceholder')"
          :rules="[customUARule]"
          dir="ltr"
          class="mb-3"
        />
        <v-select
          v-model="form.autoPinCert"
          class="auto-pin-select mb-1"
          :items="autoPinItems"
          :label="t('subscription.autoPinCert.label')"
          :disabled="form.disabled"
          hide-details
        />
        <p class="md3-body-small text-medium-emphasis mt-1 mb-3">
          {{ t("subscription.autoPinCert.hint") }}
        </p>
        <v-switch
          v-model="form.temporary"
          :label="t('subscription.temporary')"
          :disabled="form.disabled"
          hide-details
        />
        <p class="md3-body-small text-medium-emphasis mb-3">
          {{ t("subscription.temporaryHint") }}
        </p>
        <v-switch
          v-model="form.autoSelect"
          :label="t('subscription.autoSelect')"
          :disabled="form.disabled"
          hide-details
        />
      </v-form>
    </v-card-text>
    <v-card-actions class="px-6 pb-4">
      <v-spacer />
      <v-btn variant="text" @click="emit('close')">{{
        t("operations.cancel")
      }}</v-btn>
      <v-btn variant="flat" color="primary" :loading="saving" @click="save">
        {{ t("operations.saveApply") }}
      </v-btn>
    </v-card-actions>
  </v-card>
</template>
