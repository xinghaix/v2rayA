<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import type { RequestConfigPatch, RequestState } from "@/api/types";

defineOptions({ name: "RequestOptionsDialog" });

const props = defineProps<{
  modelValue: boolean;
  state: RequestState;
  saving: boolean;
}>();

const emit = defineEmits<{
  "update:modelValue": [value: boolean];
  save: [patch: RequestConfigPatch];
}>();

const { t } = useI18n();

const open = computed({
  get: () => props.modelValue,
  set: (v: boolean) => emit("update:modelValue", v),
});

const capacity = ref(1000);
const includeDns = ref(true);
const preciseTraffic = ref(true);
const idleTimeoutSec = ref(1800);

const capacityPresets = [500, 1000, 2000, 5000];
const idleItems = computed(() => [
  { value: 0, title: t("requests.options.idleNever") },
  { value: 600, title: t("requests.options.idleMinutes", { n: 10 }) },
  { value: 1800, title: t("requests.options.idleMinutes", { n: 30 }) },
  { value: 3600, title: t("requests.options.idleMinutes", { n: 60 }) },
]);

const estMaxRamText = computed(() => {
  // ~1 KiB per buffered record worst-case estimate.
  const kb = Math.max(100, Math.min(5000, Number(capacity.value) || 1000));
  return kb >= 1024 ? `~${(kb / 1024).toFixed(1)} MiB` : `~${kb} KiB`;
});

watch(
  () => props.modelValue,
  (isOpen) => {
    if (!isOpen) return;
    capacity.value = props.state.capacity || 1000;
    includeDns.value = props.state.includeDns;
    preciseTraffic.value = props.state.preciseTraffic;
    idleTimeoutSec.value = props.state.idleTimeoutSec;
  },
  { immediate: true },
);

function submit() {
  const cap = Math.max(100, Math.min(5000, Math.round(Number(capacity.value) || 1000)));
  emit("save", {
    capacity: cap,
    includeDns: includeDns.value,
    preciseTraffic: preciseTraffic.value,
    idleTimeoutSec: idleTimeoutSec.value,
  });
}
</script>

<template>
  <v-dialog v-model="open" max-width="480">
    <v-card rounded="xl">
      <v-card-item class="px-6 pt-6 pb-2">
        <v-card-title class="md3-headline-small pa-0">
          {{ t("requests.options.title") }}
        </v-card-title>
        <v-card-subtitle class="pa-0 mt-1">
          {{ t("requests.options.subtitle") }}
        </v-card-subtitle>
      </v-card-item>

      <v-card-text class="px-6 pt-3">
        <div class="mb-4">
          <div class="d-flex align-center justify-space-between mb-2">
            <span class="md3-label-large">
              {{ t("requests.options.capacity") }}
            </span>
            <span class="md3-label-small text-on-surface-variant">
              {{ t("requests.options.estPeakRam", { size: estMaxRamText }) }}
            </span>
          </div>
          <div class="d-flex flex-wrap ga-2 mb-2">
            <v-chip
              v-for="preset in capacityPresets"
              :key="preset"
              :color="capacity === preset ? 'primary' : undefined"
              :variant="capacity === preset ? 'tonal' : 'outlined'"
              size="small"
              @click="capacity = preset"
            >
              {{ preset }}
            </v-chip>
          </div>
          <v-text-field
            v-model.number="capacity"
            type="number"
            :min="100"
            :max="5000"
            variant="outlined"
            density="compact"
            hide-details
          />
        </div>

        <v-select
          v-model="idleTimeoutSec"
          :items="idleItems"
          :label="t('requests.options.idleTimeout')"
          :hint="t('requests.options.idleTimeoutHint')"
          persistent-hint
          variant="outlined"
          density="compact"
          class="mb-4"
        />

        <v-switch
          v-model="includeDns"
          color="primary"
          :label="t('requests.options.includeDns')"
          :hint="t('requests.options.includeDnsHint')"
          persistent-hint
          density="compact"
          class="mb-3"
        />

        <v-switch
          v-model="preciseTraffic"
          color="primary"
          :label="t('requests.options.preciseTraffic')"
          :hint="t('requests.options.preciseTrafficHint')"
          persistent-hint
          density="compact"
        />
      </v-card-text>

      <v-card-actions class="px-6 pb-5">
        <v-spacer />
        <v-btn variant="text" @click="open = false">
          {{ t("operations.cancel") }}
        </v-btn>
        <v-btn
          variant="flat"
          color="primary"
          :loading="saving"
          @click="submit"
        >
          {{ t("operations.save") }}
        </v-btn>
      </v-card-actions>
    </v-card>
  </v-dialog>
</template>
