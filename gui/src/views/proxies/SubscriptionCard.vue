<script setup lang="ts">
import { computed, nextTick, ref } from "vue";
import { useI18n } from "vue-i18n";
import dayjs from "dayjs";
import {
  mdiAlertCircleOutline,
  mdiDeleteOutline,
  mdiDotsVertical,
  mdiFileDocumentOutline,
  mdiFileReplaceOutline,
  mdiHistory,
  mdiPauseCircleOutline,
  mdiPencilOutline,
  mdiPlayCircleOutline,
  mdiRefresh,
  mdiShareVariantOutline,
  mdiTimerSand,
} from "@mdi/js";
import type { TouchSubscription } from "@/api/types";
import { parseQuota } from "@/lib/quota";
import { subscriptionName } from "../subscriptions/model";
import type { SubscriptionAction } from "./model";
defineOptions({ name: "SubscriptionCard" });
const props = defineProps<{
  subscription: TouchSubscription;
  disabled: boolean;
  busy?: boolean;
  errorText?: string;
  memberCount?: number;
}>();
const emit = defineEmits<{ action: [action: SubscriptionAction] }>();
const { t } = useI18n();
const title = computed(
  () => subscriptionName(props.subscription) || t("subscription.localBadge"),
);
const usage = computed(() => parseQuota(props.subscription.info));
const isLocal = computed(() =>
  Boolean(
    props.subscription.isLocal ||
    props.subscription.address.toLowerCase().startsWith("local://"),
  ),
);
const isDisabled = computed(() => Boolean(props.subscription.disabled));
const cardBusy = computed(() => Boolean(props.busy));
const controlsDisabled = computed(() => props.disabled || cardBusy.value);
const displayError = computed(() => {
  if (isDisabled.value) return "";
  return props.errorText || props.subscription.lastError || "";
});
const snapshotCount = computed(() => props.subscription.snapshotCount ?? 0);
const formattedStatus = computed(() =>
  props.subscription.status
    ? dayjs(props.subscription.status).format("YYYY-MM-DD HH:mm")
    : "",
);
const switchEpoch = ref(0);
function onToggleSwitch() {
  emit("action", "toggleDisabled");
  // Re-sync native checkbox DOM state if the parent cancels confirmation or rejects.
  void nextTick(() => {
    switchEpoch.value++;
  });
}
</script>
<template>
  <v-card
    :color="isDisabled ? 'surface-container-low' : 'surface-container-high'"
    variant="flat"
    rounded="xl"
    class="subscription-card"
    :class="{ 'subscription-card--disabled': isDisabled }"
    :loading="cardBusy"
  >
    <v-card-item class="pa-4">
      <v-card-title
        class="md3-title-medium text-wrap"
        :class="{ 'subscription-card__muted': isDisabled }"
        dir="auto"
        >{{ title }}</v-card-title
      >
      <v-card-subtitle
        v-if="subscription.host && title !== subscription.host"
        class="md3-body-small text-wrap"
        :class="{ 'subscription-card__muted': isDisabled }"
        dir="ltr"
        >{{ subscription.host }}</v-card-subtitle
      >
      <template #append>
        <div class="d-flex align-center ga-1">
          <v-tooltip
            :text="
              t(
                isDisabled
                  ? 'subscription.enableAction'
                  : 'subscription.disableAction',
              )
            "
            location="top"
          >
            <template #activator="{ props: tip }">
              <div v-bind="tip" class="d-inline-flex align-center">
                <v-switch
                  :key="`${subscription.id}-${isDisabled}-${switchEpoch}`"
                  :model-value="!isDisabled"
                  color="primary"
                  density="compact"
                  hide-details
                  inset
                  class="subscription-card__switch"
                  :disabled="controlsDisabled"
                  :aria-label="
                    t(
                      isDisabled
                        ? 'subscription.enableAction'
                        : 'subscription.disableAction',
                    )
                  "
                  @update:model-value="onToggleSwitch"
                />
              </div>
            </template>
          </v-tooltip>
          <v-menu>
            <template #activator="{ props: menu }">
              <v-btn
                v-bind="menu"
                :icon="mdiDotsVertical"
                variant="text"
                size="40"
                class="subscription-card__menu"
                :aria-label="t('operations.name')"
                :disabled="controlsDisabled"
              >
                <v-icon :icon="mdiDotsVertical" size="18" />
                <v-tooltip activator="parent" location="top">{{
                  t("operations.name")
                }}</v-tooltip>
              </v-btn>
            </template>
            <v-list :disabled="controlsDisabled">
              <v-list-item
                :prepend-icon="
                  isDisabled ? mdiPlayCircleOutline : mdiPauseCircleOutline
                "
                :title="
                  t(
                    isDisabled
                      ? 'subscription.enableAction'
                      : 'subscription.disableAction',
                  )
                "
                @click="emit('action', 'toggleDisabled')"
              />
              <v-list-item
                v-if="!isLocal"
                :prepend-icon="mdiRefresh"
                :title="t('operations.update')"
                :subtitle="
                  isDisabled ? t('subscription.disabledNoUpdate') : undefined
                "
                :disabled="controlsDisabled || isDisabled"
                @click="emit('action', 'update')"
              />
              <v-list-item
                :prepend-icon="mdiFileReplaceOutline"
                :title="t('subscription.replaceSourceAction')"
                :disabled="controlsDisabled || isDisabled"
                @click="emit('action', 'replace')"
              />
              <v-list-item
                v-if="snapshotCount > 0"
                :prepend-icon="mdiHistory"
                :title="
                  t('subscription.snapshotsAction', { count: snapshotCount })
                "
                :disabled="controlsDisabled || isDisabled"
                @click="emit('action', 'rollback')"
              />
              <v-list-item
                :prepend-icon="mdiPencilOutline"
                :title="t('operations.modify')"
                @click="emit('action', 'edit')"
              />
              <v-list-item
                :prepend-icon="mdiShareVariantOutline"
                :title="t('operations.share')"
                @click="emit('action', 'share')"
              />
              <v-list-item
                :prepend-icon="mdiDeleteOutline"
                :title="t('operations.delete')"
                @click="emit('action', 'delete')"
              />
            </v-list>
          </v-menu>
        </div>
      </template>
    </v-card-item>
    <v-card-text class="px-4 pb-4 pt-0">
      <template v-if="usage">
        <div
          class="d-flex flex-wrap justify-space-between ga-2 md3-body-medium mb-2"
          :class="{ 'subscription-card__muted': isDisabled }"
        >
          <span dir="ltr">{{
            usage.used && usage.total
              ? `${usage.used} / ${usage.total}`
              : usage.used || usage.total
          }}</span>
          <span class="text-on-surface-variant" dir="ltr">{{
            usage.expires
          }}</span>
        </div>
        <v-progress-linear
          v-if="usage.percent !== undefined"
          :model-value="usage.percent"
          :color="isDisabled ? 'outline' : 'primary'"
          bg-color="surface-container-highest"
          rounded
          height="6"
          class="mb-4"
        />
      </template>
      <p
        v-else-if="subscription.info"
        class="md3-body-medium mb-4"
        :class="{ 'subscription-card__muted': isDisabled }"
      >
        {{ subscription.info }}
      </p>
      <div
        v-if="displayError"
        class="subscription-card__warn d-flex align-center ga-2 rounded-lg px-3 py-2 mb-3 md3-body-small"
        :title="displayError"
      >
        <v-icon
          :icon="mdiAlertCircleOutline"
          size="16"
          color="warning"
          class="flex-shrink-0"
        />
        <span class="subscription-card__warn-text flex-grow-1">{{
          t("subscription.cachedAfterError")
        }}</span>
        <v-btn
          v-if="!isLocal"
          variant="text"
          size="x-small"
          color="primary"
          class="flex-shrink-0 px-1"
          :disabled="controlsDisabled"
          @click="emit('action', 'update')"
        >
          {{ t("subscription.retryUpdate") }}
        </v-btn>
      </div>
      <div class="d-flex flex-wrap ga-2">
        <v-chip
          v-if="isDisabled"
          size="small"
          variant="tonal"
          :prepend-icon="mdiPauseCircleOutline"
        >
          {{ t("subscription.disabledBadge") }}
        </v-chip>
        <v-chip
          size="small"
          variant="tonal"
          :class="{ 'subscription-card__muted': isDisabled }"
          >{{ t("subscription.numberServers") }}:
          {{ subscription.servers.length }}</v-chip
        >
        <v-chip
          v-if="formattedStatus"
          size="small"
          variant="outlined"
          :class="{ 'subscription-card__muted': isDisabled }"
          ><span dir="ltr">{{ formattedStatus }}</span></v-chip
        >
        <v-chip
          v-if="!isDisabled && (memberCount ?? 0) > 0"
          size="small"
          variant="tonal"
          color="primary"
        >
          {{ t("subscription.inGroupsBadge", { count: memberCount }) }}
        </v-chip>
        <v-chip
          v-if="isLocal"
          size="small"
          variant="tonal"
          color="secondary"
          :prepend-icon="mdiFileDocumentOutline"
        >
          {{ t("subscription.localBadge") }}
        </v-chip>
        <v-chip
          v-if="subscription.temporary"
          size="small"
          variant="tonal"
          color="tertiary"
          :prepend-icon="mdiTimerSand"
        >
          {{ t("subscription.temporaryBadge") }}
        </v-chip>
        <v-chip
          v-if="snapshotCount > 0"
          size="small"
          variant="outlined"
          :prepend-icon="mdiHistory"
          :disabled="controlsDisabled || isDisabled"
          @click="emit('action', 'rollback')"
        >
          {{ t("subscription.snapshotBadge", { count: snapshotCount }) }}
        </v-chip>
      </div>
    </v-card-text>
  </v-card>
</template>
<style scoped>
.subscription-card {
  overflow-wrap: anywhere;
  border: 1px solid transparent;
}
.subscription-card--disabled {
  border-color: rgb(var(--v-theme-outline-variant));
  border-style: dashed;
}
.subscription-card__muted {
  opacity: 0.65;
}
.subscription-card__switch {
  margin-inline-end: 2px;
}
.subscription-card__menu {
  margin: 4px;
}
.subscription-card__menu::after {
  content: "";
  position: absolute;
  inset: -4px;
}
.subscription-card__warn {
  background: rgb(var(--v-theme-surface-container));
  color: rgb(var(--v-theme-on-surface-variant));
}
.subscription-card__warn-text {
  min-width: 0;
}
</style>
