<script setup lang="ts">
// Update the GFWList (geosite.dat) from GitHub or a custom link, save a
// persistent custom link, or delete the local copy. Resolves true when the
// local file changed.
import { onMounted, ref } from "vue";
import { useI18n } from "vue-i18n";
import { deleteGfwList, getGfwList, putGfwList } from "@/api";
import { errorText } from "@/api/errors";
import { useLoading, useNotify } from "@/composables";

defineOptions({ name: "GfwListDialog" });
const props = defineProps<{ localVersion: string }>();
const emit = defineEmits<{ close: [changed?: boolean] }>();
const { t } = useI18n();
const notify = useNotify();
const loading = useLoading();
const link = ref("");
const loadingLink = ref(true);
const busy = ref(false);
const savingLink = ref(false);

onMounted(async () => {
  try {
    const res = await getGfwList();
    link.value = res.downloadLink ?? "";
  } catch {
    // Older backends without GET /gfwList keep the input empty.
  } finally {
    loadingLink.value = false;
  }
});

function validateLink(value: string): boolean {
  if (!value) return true;
  try {
    const url = new URL(value);
    if ((url.protocol === "http:" || url.protocol === "https:") && url.hostname)
      return true;
  } catch {
    /* invalid URL */
  }
  notify.warning(t("gfwList.wrongCustomLink"));
  return false;
}

async function saveLink() {
  if (busy.value || savingLink.value || loadingLink.value) return;
  const trimmed = (link.value ?? "").trim();
  if (!validateLink(trimmed)) return;
  savingLink.value = true;
  try {
    const res = await putGfwList({ downloadLink: trimmed, saveOnly: true });
    const persisted = res.downloadLink ?? trimmed;
    link.value = persisted;
    notify.success(
      persisted ? t("gfwList.linkSaved") : t("gfwList.linkCleared"),
    );
    emit("close");
  } catch (err) {
    notify.warning(t("gfwList.linkSaveFailed", { message: errorText(err) }));
  } finally {
    savingLink.value = false;
  }
}

async function update() {
  if (busy.value || savingLink.value || loadingLink.value) return;
  const trimmed = (link.value ?? "").trim();
  if (!validateLink(trimmed)) return;
  busy.value = true;
  const overlay = loading.open();
  try {
    const res = await putGfwList({ downloadLink: trimmed });
    // "already the latest" is a result, not a failure
    if (res.alreadyUpToDate)
      notify.info(
        t("gfwList.alreadyUpToDate", {
          version: res.localGFWListVersion ?? "",
        }),
      );
    else notify.success(t("gfwList.updated"));
    emit("close", true);
  } catch (err) {
    notify.warning(t("gfwList.saveFailed", { message: errorText(err) }));
  } finally {
    overlay.close();
    busy.value = false;
  }
}

async function remove() {
  if (busy.value || savingLink.value) return;
  try {
    await deleteGfwList();
    emit("close", true);
  } catch (err) {
    notify.warning(t("delete.failed", { message: errorText(err) }));
  }
}
</script>

<template>
  <v-card>
    <v-card-item class="px-6 pt-6 pb-2">
      <v-card-title class="md3-headline-small pa-0">{{
        t("gfwList.title")
      }}</v-card-title>
    </v-card-item>
    <v-card-text class="px-6">
      <p class="md3-body-medium mb-2">{{ t("gfwList.messages.0") }}</p>
      <p class="md3-body-medium mb-4">{{ t("gfwList.messages.1") }}</p>
      <v-text-field
        v-model="link"
        :label="t('gfwList.formName')"
        :hint="t('gfwList.linkHint')"
        persistent-hint
        clearable
        :loading="loadingLink"
        :disabled="busy || savingLink"
        placeholder="https://example.com/LoyalsoldierSite.dat"
        dir="ltr"
        class="mb-4"
        @click:clear="link = ''"
        @keydown.enter="update"
      />
      <v-alert
        type="warning"
        variant="tonal"
        density="compact"
        class="md3-body-small"
      >
        {{ t("gfwList.messages.2") }}
      </v-alert>
    </v-card-text>
    <v-card-actions class="px-6 pb-4 flex-wrap ga-2">
      <v-btn
        variant="text"
        color="error"
        :disabled="!props.localVersion || busy || savingLink"
        @click="remove"
      >
        {{ t("operations.delete") }}
      </v-btn>
      <v-spacer />
      <v-btn
        variant="text"
        :disabled="busy || savingLink"
        @click="emit('close')"
        >{{ t("operations.cancel") }}</v-btn
      >
      <v-btn
        variant="tonal"
        color="primary"
        :loading="savingLink"
        :disabled="busy || loadingLink"
        @click="saveLink"
        >{{ t("gfwList.saveLink") }}</v-btn
      >
      <v-btn
        variant="flat"
        color="primary"
        :loading="busy"
        :disabled="savingLink || loadingLink"
        @click="update"
        >{{ t("operations.update") }}</v-btn
      >
    </v-card-actions>
  </v-card>
</template>
