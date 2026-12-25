<script setup lang="ts">
// Inspect and restore previous local snapshots of a subscription.
import { onMounted, ref } from "vue";
import { useI18n } from "vue-i18n";
import dayjs from "dayjs";
import { mdiHistory, mdiRestore } from "@mdi/js";
import { getSubscriptionSnapshots, postSubscriptionRollback } from "@/api";
import { errorText } from "@/api/errors";
import type { SubscriptionSnapshotMeta, TouchSubscription } from "@/api/types";
import { useNotify } from "@/composables/useNotify";
import { subscriptionName } from "@/views/subscriptions/model";

defineOptions({ name: "SubscriptionSnapshotsDialog" });
const props = defineProps<{ subscription: TouchSubscription }>();
const emit = defineEmits<{ close: [restored?: boolean] }>();
const { t } = useI18n();
const notify = useNotify();

const loading = ref(true);
const loadError = ref("");
const snapshots = ref<SubscriptionSnapshotMeta[]>([]);
const restoringId = ref<number | null>(null);

async function load() {
  loading.value = true;
  loadError.value = "";
  try {
    const res = await getSubscriptionSnapshots(props.subscription.id);
    snapshots.value = res.snapshots ?? [];
  } catch (err) {
    loadError.value = errorText(err);
  } finally {
    loading.value = false;
  }
}

async function restore(snap: SubscriptionSnapshotMeta) {
  if (restoringId.value !== null) return;
  restoringId.value = snap.id;
  try {
    await postSubscriptionRollback({
      id: props.subscription.id,
      snapshotId: snap.id,
    });
    notify.success(t("subscription.rolledBack", { count: snap.serverCount }));
    emit("close", true);
  } catch (err) {
    notify.warning(errorText(err));
  } finally {
    restoringId.value = null;
  }
}

onMounted(load);
</script>

<template>
  <v-card :loading="loading">
    <v-card-item class="px-6 pt-6 pb-2">
      <template #prepend>
        <v-icon :icon="mdiHistory" color="primary" />
      </template>
      <v-card-title class="md3-headline-small pa-0">
        {{ t("subscription.snapshotsTitle") }}
      </v-card-title>
      <v-card-subtitle class="text-wrap" dir="auto">
        {{ subscriptionName(subscription) }}
      </v-card-subtitle>
    </v-card-item>
    <v-card-text class="px-6">
      <p class="md3-body-medium text-on-surface-variant mb-4">
        {{ t("subscription.snapshotsHint") }}
      </p>
      <v-alert v-if="loadError" type="error" variant="tonal" class="mb-3">
        {{ loadError }}
      </v-alert>
      <v-skeleton-loader
        v-if="loading"
        type="list-item-two-line@2"
        class="bg-transparent"
      />
      <div v-else-if="snapshots.length" class="d-flex flex-column ga-2">
        <v-sheet
          v-for="snap in snapshots"
          :key="snap.id"
          color="surface-container-low"
          rounded="lg"
          class="pa-3 d-flex align-center flex-wrap ga-3"
        >
          <div class="flex-grow-1" style="min-width: 0">
            <div class="d-flex align-center flex-wrap ga-2 mb-1">
              <span class="md3-title-small" dir="ltr">
                {{ dayjs(snap.createdAt).format("YYYY-MM-DD HH:mm:ss") }}
              </span>
              <v-chip size="x-small" variant="tonal" color="primary">
                {{ t("subscription.numberServers") }}: {{ snap.serverCount }}
              </v-chip>
            </div>
            <p
              v-if="snap.info"
              class="md3-body-small text-on-surface-variant ma-0 text-truncate"
            >
              {{ snap.info }}
            </p>
          </div>
          <v-btn
            variant="tonal"
            color="primary"
            size="small"
            :prepend-icon="mdiRestore"
            :loading="restoringId === snap.id"
            :disabled="restoringId !== null"
            @click="restore(snap)"
          >
            {{ t("subscription.restoreSnapshot") }}
          </v-btn>
        </v-sheet>
      </div>
      <p v-else class="md3-body-medium text-on-surface-variant ma-0">
        {{ t("subscription.noSnapshots") }}
      </p>
    </v-card-text>
    <v-card-actions class="px-6 pb-4">
      <v-spacer />
      <v-btn variant="text" @click="emit('close')">{{
        t("operations.cancel")
      }}</v-btn>
    </v-card-actions>
  </v-card>
</template>
