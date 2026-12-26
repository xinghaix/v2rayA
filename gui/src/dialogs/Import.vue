<script setup lang="ts">
// Import a node link, several (one per line), a subscription address, or an
// offline subscription file/text (Clash YAML / Base64 / SIP008 / link lines);
// a QR code image can supply the link. Resolves true after an import.
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import {
  mdiChevronDown,
  mdiChevronUp,
  mdiClose,
  mdiFileDocumentOutline,
  mdiFileUploadOutline,
  mdiLinkVariant,
  mdiQrcodeScan,
  mdiTuneVariant,
} from "@mdi/js";
import { postImport } from "@/api";
import { ApiError } from "@/api/client";
import { errorText } from "@/api/errors";
import { useNotify } from "@/composables/useNotify";
import { useSubscriptionBypass } from "@/composables/useSubscriptionBypass";
import { formatSubscriptionFetchMessage } from "@/composables/useSubscriptionUpdate";
import {
  importFetchModes,
  resolveUserAgentValue,
  subscriptionUserAgentItems,
} from "@/views/settings/options";

defineOptions({ name: "ImportDialog" });
const props = defineProps<{
  /** what the dialog opens on; server links unless told otherwise */
  kind?: "server" | "subscription";
}>();
const emit = defineEmits<{ close: [imported?: boolean] }>();
const { t } = useI18n();
const notify = useNotify();
const subscriptionBypass = useSubscriptionBypass();

const kind = ref<"server" | "subscription">(props.kind ?? "server");
const subSource = ref<"url" | "file">("url");
const text = ref("");
const offlineContent = ref("");
const fileName = ref("");
const fileSize = ref(0);
const dragging = ref(false);
const remarks = ref("");
const temporary = ref(false);
const fetchMode = ref("");
const uaPreset = ref("");
const uaCustom = ref("");
const showAdvanced = ref(false);
const importing = ref(false);
const picker = ref<HTMLInputElement | null>(null);
const filePicker = ref<HTMLInputElement | null>(null);

const fetchModeItems = computed(() => importFetchModes(t));
const uaItems = computed(() => subscriptionUserAgentItems(t, true));
const canSubmit = computed(() => {
  if (kind.value === "subscription" && subSource.value === "file") {
    return offlineContent.value.trim().length > 0;
  }
  return text.value.trim().length > 0;
});

function formatFileSize(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${bytes} B`;
}

function stemName(name: string): string {
  return name.replace(/\.[^.]+$/, "").trim();
}

async function loadSubFile(file: File | undefined) {
  if (!file) return;
  if (file.size > 32 * 1024 * 1024) {
    notify.warning(t("import.fileTooLarge"));
    return;
  }
  try {
    const content = await file.text();
    offlineContent.value = content;
    fileName.value = file.name;
    fileSize.value = file.size;
    if (!remarks.value.trim()) {
      remarks.value = stemName(file.name);
    }
  } catch {
    notify.warning(t("import.fileReadFailed"));
  }
}

function onSubFileChange(event: Event) {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  input.value = "";
  void loadSubFile(file);
}

function onDrop(event: DragEvent) {
  dragging.value = false;
  const file = event.dataTransfer?.files?.[0];
  void loadSubFile(file);
}

function clearSubFile() {
  fileName.value = "";
  fileSize.value = 0;
  offlineContent.value = "";
}

async function submit(url = text.value.trim()) {
  if (importing.value) return;
  const isOfflineSub =
    kind.value === "subscription" && subSource.value === "file";
  if (isOfflineSub) {
    if (!offlineContent.value.trim()) return;
  } else if (!url) {
    return;
  }
  importing.value = true;
  try {
    if (isOfflineSub) {
      const res = await postImport({
        kind: "subscription",
        content: offlineContent.value,
        ...(url ? { url } : {}),
        ...(remarks.value.trim() ? { remarks: remarks.value.trim() } : {}),
        ...(temporary.value ? { temporary: true } : {}),
      });
      notify.success(
        t("import.offlineSuccess", {
          count: res?.fetchMeta?.nodeCount ?? 0,
        }),
      );
      emit("close", true);
      return;
    }

    const modeOverride = fetchMode.value;
    const needsBypassCheck =
      kind.value === "subscription" &&
      (modeOverride === "" ||
        modeOverride === "proxy" ||
        modeOverride === "pac");
    const bypassProxy = needsBypassCheck ? await subscriptionBypass() : false;
    if (bypassProxy === null) return;

    const resolvedUA = resolveUserAgentValue(uaPreset.value, uaCustom.value);
    const body: Parameters<typeof postImport>[0] = {
      url,
      kind: kind.value,
      ...(bypassProxy ? { bypassProxy: true } : {}),
    };
    if (kind.value === "subscription") {
      if (modeOverride && !bypassProxy) body.fetchMode = modeOverride;
      if (resolvedUA) body.userAgent = resolvedUA;
      if (remarks.value.trim()) body.remarks = remarks.value.trim();
      if (temporary.value) body.temporary = true;
    }

    const res = await postImport(body);
    notify.success(
      kind.value === "subscription"
        ? formatSubscriptionFetchMessage(t, res?.fetchMeta, "import")
        : t("import.success"),
    );
    emit("close", true);
  } catch (err) {
    if (err instanceof ApiError && err.kind === "timeout")
      notify.warning(t("import.timeout"));
    else notify.warning(t("import.failed", { message: errorText(err) }));
  } finally {
    importing.value = false;
  }
}

function onImage(event: Event) {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  input.value = "";
  if (!file) return;
  if (!file.type.startsWith("image/")) {
    notify.warning(t("import.notImage"));
    return;
  }
  const reader = new FileReader();
  reader.onload = async () => {
    try {
      const { Decoder } = await import("@nuintun/qrcode");
      const result = await new Decoder().scan(reader.result as string);
      text.value = result.data;
      await submit(result.data);
    } catch {
      notify.warning(t("import.qrcodeError"));
    }
  };
  reader.readAsDataURL(file);
}
</script>

<template>
  <v-card>
    <v-card-item class="px-6 pt-6 pb-2">
      <v-card-title class="md3-headline-small pa-0">
        {{ t("operations.import") }}
      </v-card-title>
    </v-card-item>
    <v-card-text class="px-6">
      <v-btn-toggle
        v-model="kind"
        mandatory
        divided
        variant="outlined"
        rounded="xl"
        density="comfortable"
        selected-class="bg-secondary-container text-on-secondary-container"
        class="w-100 mb-4"
      >
        <v-btn value="server" class="flex-grow-1 text-none">{{
          t("import.server")
        }}</v-btn>
        <v-btn value="subscription" class="flex-grow-1 text-none">
          {{ t("import.subscription") }}
        </v-btn>
      </v-btn-toggle>

      <div
        v-if="kind === 'subscription'"
        class="d-flex ga-2 mb-4"
        role="tablist"
      >
        <v-chip
          :variant="subSource === 'url' ? 'tonal' : 'outlined'"
          :color="subSource === 'url' ? 'primary' : undefined"
          :prepend-icon="mdiLinkVariant"
          @click="subSource = 'url'"
        >
          {{ t("import.sourceUrl") }}
        </v-chip>
        <v-chip
          :variant="subSource === 'file' ? 'tonal' : 'outlined'"
          :color="subSource === 'file' ? 'primary' : undefined"
          :prepend-icon="mdiFileDocumentOutline"
          @click="subSource = 'file'"
        >
          {{ t("import.sourceFile") }}
        </v-chip>
      </div>

      <template v-if="kind === 'server' || subSource === 'url'">
        <v-textarea
          v-model="text"
          :label="
            kind === 'server'
              ? t('import.batchMessage')
              : t('import.subscriptionMessage')
          "
          rows="3"
          auto-grow
          autofocus
          dir="ltr"
          :append-inner-icon="mdiQrcodeScan"
          @keydown.enter="
            (e: KeyboardEvent) => (e.ctrlKey || e.metaKey) && submit()
          "
          @click:append-inner="picker?.click()"
          @keydown.ctrl.enter.prevent="submit()"
        />
        <input
          ref="picker"
          type="file"
          accept="image/*"
          class="d-none"
          :aria-label="t('operations.import')"
          @change="onImage"
        />

        <div v-if="kind === 'subscription'" class="mt-1">
          <v-btn
            variant="text"
            size="small"
            density="comfortable"
            class="px-1 text-none"
            :prepend-icon="mdiTuneVariant"
            :append-icon="showAdvanced ? mdiChevronUp : mdiChevronDown"
            @click="showAdvanced = !showAdvanced"
          >
            {{ t("import.advancedOptions") }}
          </v-btn>
          <v-expand-transition>
            <div
              v-if="showAdvanced"
              class="import-advanced mt-3 pa-3 rounded-lg"
            >
              <v-select
                v-model="fetchMode"
                :label="t('subscription.fetchModes.label')"
                :items="fetchModeItems"
                density="comfortable"
                hide-details
                class="mb-3"
              />
              <v-select
                v-model="uaPreset"
                :label="t('subscription.ua.label')"
                :items="uaItems"
                density="comfortable"
                hide-details
                class="mb-3"
              />
              <v-text-field
                v-if="uaPreset === 'custom'"
                v-model="uaCustom"
                :label="t('subscription.ua.customLabel')"
                :placeholder="t('subscription.ua.customPlaceholder')"
                density="comfortable"
                hide-details
                dir="ltr"
                class="mb-3"
              />
              <v-text-field
                v-model="remarks"
                :label="t('subscription.remarks')"
                density="comfortable"
                hide-details
                class="mb-2"
              />
              <v-switch
                v-model="temporary"
                :label="t('subscription.temporary')"
                density="compact"
                hide-details
              />
              <p class="md3-body-small text-on-surface-variant mt-1 mb-0">
                {{ t("subscription.temporaryHint") }}
              </p>
            </div>
          </v-expand-transition>
        </div>
      </template>

      <template v-else>
        <div
          class="import-dropzone rounded-lg pa-4 mb-3 text-center"
          :class="{ 'import-dropzone--active': dragging }"
          @dragover.prevent="dragging = true"
          @dragleave.prevent="dragging = false"
          @drop.prevent="onDrop"
          @click="filePicker?.click()"
        >
          <v-icon
            :icon="mdiFileUploadOutline"
            size="28"
            color="primary"
            class="mb-1"
          />
          <div v-if="fileName" class="d-flex align-center justify-center ga-2">
            <span class="md3-title-small" dir="ltr"
              >{{ fileName }} ({{ formatFileSize(fileSize) }})</span
            >
            <v-btn
              :icon="mdiClose"
              size="x-small"
              variant="text"
              :aria-label="t('operations.cancel')"
              @click.stop="clearSubFile"
            />
          </div>
          <p v-else class="md3-body-medium ma-0">
            {{ t("import.dropFileHint") }}
          </p>
          <p class="md3-body-small text-on-surface-variant mt-1 mb-0">
            {{ t("import.dropFileFormats") }}
          </p>
        </div>
        <input
          ref="filePicker"
          type="file"
          accept=".yaml,.yml,.txt,.json,.conf,text/*"
          class="d-none"
          @change="onSubFileChange"
        />
        <v-textarea
          v-model="offlineContent"
          :label="t('import.pasteContentLabel')"
          rows="4"
          auto-grow
          dir="ltr"
          class="mb-3"
          @keydown.enter="
            (e: KeyboardEvent) => (e.ctrlKey || e.metaKey) && submit()
          "
        />
        <v-text-field
          v-model="remarks"
          :label="t('subscription.remarks')"
          density="comfortable"
          hide-details
          class="mb-3"
        />
        <v-text-field
          v-model="text"
          :label="t('import.optionalUrlLabel')"
          :hint="t('import.optionalUrlHint')"
          persistent-hint
          density="comfortable"
          dir="ltr"
          class="mb-2"
        />
        <v-switch
          v-model="temporary"
          :label="t('subscription.temporary')"
          density="compact"
          hide-details
        />
      </template>
    </v-card-text>
    <v-card-actions class="px-6 pb-4">
      <v-spacer />
      <v-btn variant="text" @click="emit('close')">{{
        t("operations.cancel")
      }}</v-btn>
      <v-btn
        variant="flat"
        color="primary"
        :loading="importing"
        :disabled="!canSubmit"
        @click="submit()"
      >
        {{ t("operations.import") }}
      </v-btn>
    </v-card-actions>
  </v-card>
</template>

<style scoped>
.import-advanced {
  background: rgb(var(--v-theme-surface-container));
}
.import-dropzone {
  border: 1px dashed rgb(var(--v-theme-outline));
  background: rgb(var(--v-theme-surface-container-low));
  cursor: pointer;
  transition:
    background-color 0.15s ease,
    border-color 0.15s ease;
}
.import-dropzone:hover,
.import-dropzone--active {
  border-color: rgb(var(--v-theme-primary));
  background: rgb(var(--v-theme-surface-container));
}
</style>
