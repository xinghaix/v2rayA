<script setup lang="ts">
// Manage persistent custom download links, auto-update schedules, and manual
// updates for geoip.dat and geosite.dat.
import { computed, onMounted, reactive, ref } from "vue";
import { useI18n } from "vue-i18n";
import {
  deleteGeoAsset,
  getGeoAssets,
  putGeoAsset,
  type GeoAssetAutoUpdateMode,
  type GeoAssetKind,
  type GeoAssetStatus,
} from "@/api";
import { errorText } from "@/api/errors";
import { useLoading, useNotify } from "@/composables";

defineOptions({ name: "GeoAssetsDialog" });
const emit = defineEmits<{ close: [changed?: boolean] }>();
const { t } = useI18n();
const notify = useNotify();
const loading = useLoading();

const defaultStatus = (): GeoAssetStatus => ({
  url: "",
  autoUpdate: "none",
  intervalHours: 24,
  localVersion: "",
  customInstalled: false,
  hasBuiltin: false,
});

const active = ref<GeoAssetKind>("geoip");
const forms = reactive<Record<GeoAssetKind, GeoAssetStatus>>({
  geoip: defaultStatus(),
  geosite: defaultStatus(),
});
const loadingInitial = ref(true);
const saving = ref(false);
const busy = ref(false);
const resetting = ref(false);
const changed = ref(false);

const current = computed(() => forms[active.value]);
const canReset = computed(
  () => current.value.customInstalled && current.value.hasBuiltin,
);
const activeFileName = computed(() =>
  active.value === "geoip" ? "geoip.dat" : "geosite.dat",
);
const urlPlaceholder = computed(() =>
  active.value === "geoip"
    ? "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat"
    : "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat",
);
const autoUpdateModes = computed<
  { value: GeoAssetAutoUpdateMode; title: string }[]
>(() => [
  { value: "none", title: t("setting.options.off") },
  { value: "auto_update", title: t("geoAssets.updateWhenStart") },
  {
    value: "auto_update_at_intervals",
    title: t("geoAssets.updateAtIntervals"),
  },
]);

function applyStatus(kind: GeoAssetKind, status: GeoAssetStatus) {
  forms[kind] = {
    url: status.url ?? "",
    autoUpdate: status.autoUpdate || "none",
    intervalHours: status.intervalHours > 0 ? status.intervalHours : 24,
    localVersion: status.localVersion ?? "",
    customInstalled: !!status.customInstalled,
    hasBuiltin: !!status.hasBuiltin,
  };
}

onMounted(async () => {
  try {
    const res = await getGeoAssets();
    if (res.geoip) applyStatus("geoip", res.geoip);
    if (res.geosite) applyStatus("geosite", res.geosite);
  } catch (err) {
    notify.warning(errorText(err));
  } finally {
    loadingInitial.value = false;
  }
});

function validateCurrent(): {
  url: string;
  autoUpdate: GeoAssetAutoUpdateMode;
  intervalHours: number;
} | null {
  const url = (current.value.url ?? "").trim();
  if (url) {
    let valid = false;
    try {
      const parsed = new URL(url);
      valid =
        (parsed.protocol === "http:" || parsed.protocol === "https:") &&
        !!parsed.hostname;
    } catch {
      valid = false;
    }
    if (!valid) {
      notify.warning(t("geoAssets.wrongCustomLink"));
      return null;
    }
  }
  const autoUpdate = current.value.autoUpdate || "none";
  const intervalHours = Number(current.value.intervalHours);
  if (
    autoUpdate === "auto_update_at_intervals" &&
    (!Number.isInteger(intervalHours) ||
      intervalHours < 1 ||
      intervalHours > 8760)
  ) {
    notify.warning(t("geoAssets.invalidInterval"));
    return null;
  }
  return {
    url,
    autoUpdate,
    intervalHours:
      Number.isInteger(intervalHours) && intervalHours > 0 ? intervalHours : 24,
  };
}

async function saveConfig() {
  if (loadingInitial.value || saving.value || busy.value || resetting.value)
    return;
  const payload = validateCurrent();
  if (!payload) return;
  const kind = active.value;
  saving.value = true;
  try {
    const res = await putGeoAsset({
      asset: kind,
      ...payload,
      saveOnly: true,
    });
    if (res.status) applyStatus(kind, res.status);
    notify.success(t("geoAssets.saved", { file: activeFileName.value }));
  } catch (err) {
    notify.warning(
      t("geoAssets.saveFailed", {
        file: activeFileName.value,
        message: errorText(err),
      }),
    );
  } finally {
    saving.value = false;
  }
}

async function updateNow() {
  if (loadingInitial.value || saving.value || busy.value || resetting.value)
    return;
  const payload = validateCurrent();
  if (!payload) return;
  const kind = active.value;
  busy.value = true;
  const overlay = loading.open();
  try {
    const res = await putGeoAsset({
      asset: kind,
      ...payload,
    });
    if (res.status) applyStatus(kind, res.status);
    changed.value = true;
    notify.success(t("geoAssets.updated", { file: activeFileName.value }));
  } catch (err) {
    notify.warning(
      t("geoAssets.updateFailed", {
        file: activeFileName.value,
        message: errorText(err),
      }),
    );
  } finally {
    overlay.close();
    busy.value = false;
  }
}

async function reset() {
  if (
    !canReset.value ||
    loadingInitial.value ||
    saving.value ||
    busy.value ||
    resetting.value
  )
    return;
  const kind = active.value;
  resetting.value = true;
  try {
    const res = await deleteGeoAsset(kind);
    if (res.status) applyStatus(kind, res.status);
    changed.value = true;
    notify.success(t("geoAssets.resetDone", { file: activeFileName.value }));
  } catch (err) {
    notify.warning(
      t("geoAssets.resetFailed", {
        file: activeFileName.value,
        message: errorText(err),
      }),
    );
  } finally {
    resetting.value = false;
  }
}
</script>

<template>
  <v-card>
    <v-card-item class="px-6 pt-6 pb-2">
      <v-card-title class="md3-headline-small pa-0">{{
        t("geoAssets.title")
      }}</v-card-title>
    </v-card-item>
    <v-card-text class="px-6">
      <v-progress-linear
        v-if="loadingInitial"
        indeterminate
        color="primary"
        class="mb-4"
      />
      <v-btn-toggle
        v-model="active"
        mandatory
        variant="text"
        selected-class="bg-secondary-container text-on-secondary-container"
        class="mb-4"
        :disabled="busy || saving || resetting"
      >
        <v-btn value="geoip">GeoIP (geoip.dat)</v-btn>
        <v-btn value="geosite">GeoSite (geosite.dat)</v-btn>
      </v-btn-toggle>

      <div class="d-flex flex-wrap align-center ga-2 mb-4">
        <span class="md3-body-medium text-on-surface-variant">
          {{ t("common.local") }}:
          {{ current.localVersion || t("common.none") }}
        </span>
        <v-chip
          size="small"
          :color="current.customInstalled ? 'primary' : undefined"
          variant="tonal"
        >
          {{
            current.customInstalled
              ? t("geoAssets.sourcePersisted")
              : t("geoAssets.sourceBuiltin")
          }}
        </v-chip>
      </div>

      <v-text-field
        v-model="current.url"
        :label="t('geoAssets.urlLabel')"
        :hint="t('geoAssets.urlHint')"
        persistent-hint
        clearable
        :disabled="loadingInitial || busy || saving || resetting"
        :placeholder="urlPlaceholder"
        dir="ltr"
        class="mb-4"
        @click:clear="current.url = ''"
        @keydown.enter="updateNow"
      />

      <v-select
        v-model="current.autoUpdate"
        :label="t('geoAssets.autoUpdate')"
        :items="autoUpdateModes"
        item-title="title"
        item-value="value"
        :disabled="loadingInitial || busy || saving || resetting"
        class="mb-3"
        hide-details="auto"
      />

      <v-expand-transition>
        <v-text-field
          v-if="current.autoUpdate === 'auto_update_at_intervals'"
          v-model.number="current.intervalHours"
          type="number"
          min="1"
          max="8760"
          step="1"
          :label="t('geoAssets.intervalHours')"
          :disabled="loadingInitial || busy || saving || resetting"
          class="mb-3"
          hide-details="auto"
        />
      </v-expand-transition>

      <v-alert
        type="info"
        variant="tonal"
        density="compact"
        class="md3-body-small mt-2"
      >
        {{ t("geoAssets.fallbackNote") }}
      </v-alert>
    </v-card-text>
    <v-card-actions class="px-6 pb-4 flex-wrap ga-2">
      <v-btn
        variant="text"
        color="error"
        :loading="resetting"
        :disabled="!canReset || loadingInitial || busy || saving"
        @click="reset"
      >
        {{ t("geoAssets.resetBuiltin") }}
      </v-btn>
      <v-spacer />
      <v-btn
        variant="text"
        :disabled="busy || saving || resetting"
        @click="emit('close', changed)"
      >
        {{ t("operations.close") }}
      </v-btn>
      <v-btn
        variant="tonal"
        color="primary"
        :loading="saving"
        :disabled="loadingInitial || busy || resetting"
        @click="saveConfig"
      >
        {{ t("geoAssets.saveConfig") }}
      </v-btn>
      <v-btn
        variant="flat"
        color="primary"
        :loading="busy"
        :disabled="loadingInitial || saving || resetting"
        @click="updateNow"
      >
        {{ t("operations.update") }}
      </v-btn>
    </v-card-actions>
  </v-card>
</template>
