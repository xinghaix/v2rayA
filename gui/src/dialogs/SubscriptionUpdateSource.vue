<script setup lang="ts">
// Update an existing subscription in place either by replacing its URL
// atomically (for expiring / rotated token links) or by importing a local
// file/text (Clash YAML / Base64 / SIP008 / link lines) while keeping group
// memberships and previous snapshots intact.
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { mdiClose, mdiFileUploadOutline } from "@mdi/js";
import { errorText } from "@/api/errors";
import type { TouchSubscription } from "@/api/types";
import {
  formatSubscriptionFetchMessage,
  useNotify,
  useSubscriptionBypass,
  useSubscriptionUpdate,
} from "@/composables";
import { whichOf } from "@/views/nodes/model";
import { subscriptionName } from "@/views/subscriptions/model";
import {
  importFetchModes,
  resolveUserAgentValue,
  splitUserAgentValue,
  subscriptionUserAgentItems,
} from "@/views/settings/options";

defineOptions({ name: "SubscriptionUpdateSourceDialog" });
const props = defineProps<{ subscription: TouchSubscription }>();
const emit = defineEmits<{ close: [updated?: boolean] }>();
const { t } = useI18n();
const notify = useNotify();
const subscriptionBypass = useSubscriptionBypass();
const { updateWithGuard } = useSubscriptionUpdate();

const isLocal = computed(() =>
  Boolean(
    props.subscription.isLocal ||
    props.subscription.address.toLowerCase().startsWith("local://"),
  ),
);
const mode = ref<"url" | "file">(isLocal.value ? "file" : "url");
const address = ref(isLocal.value ? "" : props.subscription.address);
const fetchMode = ref("");
const initialUA = splitUserAgentValue(props.subscription.userAgent, true);
const uaPreset = ref(initialUA.preset);
const uaCustom = ref(initialUA.custom);
const content = ref("");
const fileName = ref("");
const fileSize = ref(0);
const dragging = ref(false);
const updating = ref(false);
const filePicker = ref<HTMLInputElement | null>(null);

const fetchModeItems = computed(() => importFetchModes(t));
const uaItems = computed(() => subscriptionUserAgentItems(t, true));
const canSubmit = computed(() =>
  mode.value === "url"
    ? address.value.trim().length > 0
    : content.value.trim().length > 0,
);

function formatFileSize(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${bytes} B`;
}

async function loadFile(file: File | undefined) {
  if (!file) return;
  if (file.size > 32 * 1024 * 1024) {
    notify.warning(t("import.fileTooLarge"));
    return;
  }
  try {
    content.value = await file.text();
    fileName.value = file.name;
    fileSize.value = file.size;
  } catch {
    notify.warning(t("import.fileReadFailed"));
  }
}

function onFileChange(event: Event) {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  input.value = "";
  void loadFile(file);
}

function onDrop(event: DragEvent) {
  dragging.value = false;
  void loadFile(event.dataTransfer?.files?.[0]);
}

function clearFile() {
  fileName.value = "";
  fileSize.value = 0;
  content.value = "";
}

async function submit() {
  if (!canSubmit.value || updating.value) return;
  updating.value = true;
  try {
    if (mode.value === "file") {
      const res = await updateWithGuard(whichOf(props.subscription), {
        content: content.value,
      });
      if (!res) return;
      notify.success(
        t("subscription.offlineUpdated", {
          count: res.fetchMeta?.nodeCount ?? 0,
        }),
      );
      emit("close", true);
      return;
    }

    const modeOverride = fetchMode.value;
    const needsBypass =
      modeOverride === "" || modeOverride === "proxy" || modeOverride === "pac";
    const bypassProxy = needsBypass ? await subscriptionBypass() : false;
    if (bypassProxy === null) return;

    const resolvedUA = resolveUserAgentValue(uaPreset.value, uaCustom.value);
    const res = await updateWithGuard(whichOf(props.subscription), {
      address: address.value.trim(),
      bypassProxy,
      fetchMode: !bypassProxy ? modeOverride : "",
      userAgent: resolvedUA,
    });
    if (!res) return;
    notify.success(formatSubscriptionFetchMessage(t, res.fetchMeta, "update"));
    emit("close", true);
  } catch (err) {
    notify.warning(errorText(err));
  } finally {
    updating.value = false;
  }
}
</script>

<template>
  <v-card>
    <v-card-item class="px-6 pt-6 pb-2">
      <v-card-title class="md3-headline-small pa-0">
        {{ t("subscription.replaceSourceTitle") }}
      </v-card-title>
      <v-card-subtitle class="text-wrap" dir="auto">
        {{ subscriptionName(subscription) }}
      </v-card-subtitle>
    </v-card-item>
    <v-card-text class="px-6">
      <v-btn-toggle
        v-model="mode"
        mandatory
        divided
        variant="outlined"
        rounded="xl"
        density="comfortable"
        selected-class="bg-secondary-container text-on-secondary-container"
        class="w-100 mb-4"
      >
        <v-btn value="url" class="flex-grow-1 text-none">{{
          t("subscription.replaceUrlTab")
        }}</v-btn>
        <v-btn value="file" class="flex-grow-1 text-none">{{
          t("subscription.replaceFileTab")
        }}</v-btn>
      </v-btn-toggle>

      <template v-if="mode === 'url'">
        <v-textarea
          v-model="address"
          :label="t('subscription.newAddressLabel')"
          :hint="t('subscription.replaceUrlHint')"
          persistent-hint
          rows="2"
          auto-grow
          dir="ltr"
          class="mb-4"
        />
        <v-select
          v-model="fetchMode"
          :label="t('subscription.fetchModes.label')"
          :items="fetchModeItems"
          density="comfortable"
          class="mb-3"
        />
        <v-select
          v-model="uaPreset"
          :label="t('subscription.ua.label')"
          :items="uaItems"
          density="comfortable"
          class="mb-3"
        />
        <v-text-field
          v-if="uaPreset === 'custom'"
          v-model="uaCustom"
          :label="t('subscription.ua.customLabel')"
          :placeholder="t('subscription.ua.customPlaceholder')"
          density="comfortable"
          dir="ltr"
        />
      </template>

      <template v-else>
        <div
          class="replace-dropzone rounded-lg pa-4 mb-3 text-center"
          :class="{ 'replace-dropzone--active': dragging }"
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
              @click.stop="clearFile"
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
          @change="onFileChange"
        />
        <v-textarea
          v-model="content"
          :label="t('import.pasteContentLabel')"
          :hint="t('subscription.replaceFileHint')"
          persistent-hint
          rows="4"
          auto-grow
          dir="ltr"
        />
      </template>
    </v-card-text>
    <v-card-actions class="px-6 pb-4">
      <v-spacer />
      <v-btn variant="text" :disabled="updating" @click="emit('close')">{{
        t("operations.cancel")
      }}</v-btn>
      <v-btn
        variant="flat"
        color="primary"
        :loading="updating"
        :disabled="!canSubmit"
        @click="submit"
      >
        {{
          mode === "url"
            ? t("subscription.replaceUrlSubmit")
            : t("subscription.replaceFileSubmit")
        }}
      </v-btn>
    </v-card-actions>
  </v-card>
</template>

<style scoped>
.replace-dropzone {
  border: 1px dashed rgb(var(--v-theme-outline));
  background: rgb(var(--v-theme-surface-container-low));
  cursor: pointer;
  transition:
    background-color 0.15s ease,
    border-color 0.15s ease;
}
.replace-dropzone:hover,
.replace-dropzone--active {
  border-color: rgb(var(--v-theme-primary));
  background: rgb(var(--v-theme-surface-container));
}
</style>
