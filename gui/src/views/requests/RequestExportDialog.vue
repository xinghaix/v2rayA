<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { mdiContentCopy, mdiDownload } from "@mdi/js";
import type { RequestRecord } from "@/api/types";
import { useNotify } from "@/composables";
import { copyText } from "@/lib/clipboard";
import { buildExportCsv, buildExportJson } from "./model";

defineOptions({ name: "RequestExportDialog" });

const props = defineProps<{
  modelValue: boolean;
  filteredRecords: RequestRecord[];
  allRecords: RequestRecord[];
}>();

const emit = defineEmits<{
  "update:modelValue": [value: boolean];
}>();

const { t } = useI18n();
const notify = useNotify();

const open = computed({
  get: () => props.modelValue,
  set: (v: boolean) => emit("update:modelValue", v),
});

const format = ref<"json" | "csv">("json");
const scope = ref<"filtered" | "all">("filtered");
const redactQuery = ref(true);
const redactIp = ref(false);

const targetRecords = computed(() =>
  scope.value === "filtered" ? props.filteredRecords : props.allRecords,
);

const content = computed(() => {
  const opts = {
    redactQuery: redactQuery.value,
    redactIp: redactIp.value,
  };
  return format.value === "json"
    ? buildExportJson(targetRecords.value, opts)
    : buildExportCsv(targetRecords.value, opts);
});

const previewText = computed(() => {
  const sample = targetRecords.value.slice(0, 5);
  const opts = {
    redactQuery: redactQuery.value,
    redactIp: redactIp.value,
  };
  const raw =
    format.value === "json"
      ? buildExportJson(sample, opts)
      : buildExportCsv(sample, opts).replace(/^\uFEFF/, "");
  return raw.length > 2400 ? `${raw.slice(0, 2400)}\n...` : raw;
});

async function copyAll() {
  try {
    await copyText(content.value);
    notify.success(t("requests.export.copied"));
  } catch {
    notify.warning(t("requests.copyFailed"));
  }
}

function downloadFile() {
  const stamp = new Date().toISOString().replace(/[:T]/g, "-").slice(0, 19);
  const mime =
    format.value === "json"
      ? "application/json;charset=utf-8"
      : "text/csv;charset=utf-8";
  const url = URL.createObjectURL(new Blob([content.value], { type: mime }));
  const a = document.createElement("a");
  a.href = url;
  a.download = `v2raya-requests-${stamp}.${format.value}`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  open.value = false;
}
</script>

<template>
  <v-dialog v-model="open" max-width="580" scrollable>
    <v-card rounded="xl">
      <v-card-item class="px-6 pt-6 pb-2">
        <v-card-title class="md3-headline-small pa-0">
          {{ t("requests.export.title") }}
        </v-card-title>
        <v-card-subtitle class="pa-0 mt-1">
          {{ t("requests.export.count", { n: targetRecords.length }) }}
        </v-card-subtitle>
      </v-card-item>

      <v-card-text class="px-6 pt-3">
        <div class="d-flex flex-wrap align-center ga-4 mb-4">
          <div>
            <div class="md3-label-medium text-on-surface-variant mb-1">
              {{ t("requests.export.format") }}
            </div>
            <v-btn-toggle
              v-model="format"
              mandatory
              divided
              variant="outlined"
              rounded="xl"
              density="compact"
              selected-class="bg-secondary-container text-on-secondary-container"
            >
              <v-btn value="json">JSON</v-btn>
              <v-btn value="csv">CSV</v-btn>
            </v-btn-toggle>
          </div>
          <div>
            <div class="md3-label-medium text-on-surface-variant mb-1">
              {{ t("requests.export.scope") }}
            </div>
            <v-btn-toggle
              v-model="scope"
              mandatory
              divided
              variant="outlined"
              rounded="xl"
              density="compact"
              selected-class="bg-secondary-container text-on-secondary-container"
            >
              <v-btn value="filtered">
                {{ t("requests.export.filtered", { n: filteredRecords.length }) }}
              </v-btn>
              <v-btn value="all">
                {{ t("requests.export.all", { n: allRecords.length }) }}
              </v-btn>
            </v-btn-toggle>
          </div>
        </div>

        <v-switch
          v-model="redactQuery"
          color="primary"
          :label="t('requests.export.redactQuery')"
          density="compact"
          hide-details
          class="mb-2"
        />
        <v-switch
          v-model="redactIp"
          color="primary"
          :label="t('requests.export.redactIp')"
          density="compact"
          hide-details
          class="mb-4"
        />

        <div class="md3-label-medium text-on-surface-variant mb-1">
          {{ t("requests.export.preview") }}
        </div>
        <pre class="req-export__preview md3-body-small">{{ previewText }}</pre>
      </v-card-text>

      <v-card-actions class="px-6 pb-5 flex-wrap ga-2">
        <v-btn
          variant="tonal"
          :prepend-icon="mdiContentCopy"
          :disabled="!targetRecords.length"
          @click="copyAll"
        >
          {{ t("requests.export.copy") }}
        </v-btn>
        <v-spacer />
        <v-btn variant="text" @click="open = false">
          {{ t("operations.cancel") }}
        </v-btn>
        <v-btn
          variant="flat"
          color="primary"
          :prepend-icon="mdiDownload"
          :disabled="!targetRecords.length"
          @click="downloadFile"
        >
          {{ t("requests.export.download") }}
        </v-btn>
      </v-card-actions>
    </v-card>
  </v-dialog>
</template>

<style scoped>
.req-export__preview {
  max-height: 220px;
  overflow: auto;
  padding: 12px;
  border-radius: 12px;
  background: rgb(var(--v-theme-surface-container-low));
  color: rgb(var(--v-theme-on-surface));
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  white-space: pre-wrap;
  word-break: break-all;
}
</style>
