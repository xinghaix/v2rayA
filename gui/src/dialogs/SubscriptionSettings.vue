<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { useI18n } from "vue-i18n";
import { errorText } from "@/api/errors";
import { useNotify } from "@/composables";
import { useSettings } from "@/views/settings/model";
import {
  resolveUserAgentValue,
  splitUserAgentValue,
  subscriptionUserAgentItems,
  updateProxyModes,
} from "@/views/settings/options";

defineOptions({ name: "SubscriptionSettingsDialog" });
const emit = defineEmits<{ close: [saved?: boolean] }>();
const { t } = useI18n();
const notify = useNotify();
const settings = useSettings();
const { form, ready } = settings;
const validation = ref<{ validate(): Promise<{ valid: boolean }> } | null>(
  null,
);
const saving = ref(false);
const loadError = ref("");
const uaPreset = ref("");
const uaCustom = ref("");

const proxyModes = computed(() =>
  updateProxyModes(t, form.transparent === "close"),
);
const uaItems = computed(() => subscriptionUserAgentItems(t, false));
const customUARule = (v: unknown) => {
  const s = String(v ?? "").trim();
  if (!s) return t("configureServer.required");
  if (s.length > 256) return t("subscription.ua.tooLong");
  return true;
};

async function load() {
  loadError.value = "";
  try {
    await settings.load();
    const split = splitUserAgentValue(form.subscriptionUserAgent, false);
    uaPreset.value = split.preset;
    uaCustom.value = split.custom;
  } catch (err) {
    loadError.value = errorText(err);
    notify.warning(loadError.value);
  }
}
onMounted(load);
async function save() {
  if (!ready.value || saving.value) return;
  if (!(await validation.value?.validate())?.valid) return;
  form.subscriptionUserAgent = resolveUserAgentValue(
    uaPreset.value,
    uaCustom.value,
  );
  saving.value = true;
  try {
    await settings.save();
    notify.success(t("setting.saved"));
    emit("close", true);
  } catch (err) {
    notify.warning(t("setting.saveFailed", { message: errorText(err) }));
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <v-card :loading="!ready && !loadError">
    <v-card-title class="md3-headline-small px-6 pt-6 pb-2 text-wrap">{{
      t("subscription.settingsTitle")
    }}</v-card-title>
    <v-card-text class="px-6">
      <v-alert v-if="loadError" type="error" variant="tonal" class="mb-4">
        {{ loadError }}
        <template #append
          ><v-btn variant="text" @click="load">{{
            t("operations.update")
          }}</v-btn></template
        >
      </v-alert>
      <v-form
        ref="validation"
        :disabled="!ready || saving"
        @submit.prevent="save"
      >
        <v-select
          v-model="form.proxyModeWhenSubscribe"
          :label="t('setting.preferModeWhenUpdate')"
          :items="proxyModes"
          :hint="t('subscription.proxyModeHint')"
          persistent-hint
          class="mb-4"
        />
        <v-select
          v-model="uaPreset"
          :label="t('subscription.ua.label')"
          :items="uaItems"
          :hint="t('subscription.ua.hint')"
          persistent-hint
          class="mb-4"
        />
        <v-expand-transition>
          <div v-if="uaPreset === 'custom'" class="mb-4">
            <v-text-field
              v-model="uaCustom"
              :label="t('subscription.ua.customLabel')"
              :placeholder="t('subscription.ua.customPlaceholder')"
              :rules="[customUARule]"
              dir="ltr"
              autocomplete="off"
              :spellcheck="false"
            />
          </div>
        </v-expand-transition>
        <v-switch
          v-model="form.subscriptionAutoRetryUA"
          :label="t('subscription.ua.autoRetry403')"
          hide-details
        />
        <p class="md3-body-small text-on-surface-variant mt-1 mb-0">
          {{ t("subscription.ua.autoRetry403Hint") }}
        </p>
      </v-form>
    </v-card-text>
    <v-card-actions class="px-6 pb-4">
      <v-spacer />
      <v-btn variant="text" :disabled="saving" @click="emit('close')">{{
        t("operations.cancel")
      }}</v-btn>
      <v-btn
        variant="flat"
        color="primary"
        :disabled="!ready"
        :loading="saving"
        @click="save"
        >{{ t("operations.save") }}</v-btn
      >
    </v-card-actions>
  </v-card>
</template>
