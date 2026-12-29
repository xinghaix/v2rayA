<script setup lang="ts">
// Change the signed-in administrator's password. On success the backend
// rotates the JWT signing secret and drops active sockets, so this dialog
// clears the current session and returns to the login prompt.
import { onBeforeUnmount, ref } from "vue";
import { useI18n } from "vue-i18n";
import { mdiEye, mdiEyeOff } from "@mdi/js";
import { putPassword } from "@/api";
import { ApiError } from "@/api/client";
import { errorText } from "@/api/errors";
import { useNotify } from "@/composables/useNotify";
import {
  beginAuthMutation,
  clearPendingRevocation,
  resetSession,
} from "@/session";
import { useAppStore } from "@/stores/app";

defineOptions({ name: "ChangePasswordDialog" });
const emit = defineEmits<{ close: [changed?: boolean] }>();
const { t } = useI18n();
const notify = useNotify();
const store = useAppStore();

const form = ref<{ validate(): Promise<{ valid: boolean }> } | null>(null);
const currentPassword = ref("");
const newPassword = ref("");
const confirmPassword = ref("");
const showCurrent = ref(false);
const showNew = ref(false);
const showConfirm = ref(false);
const submitting = ref(false);

const encoder = new TextEncoder();
const byteLength = (v: string) => encoder.encode(v).length;

const requiredRule = (v: unknown) =>
  (typeof v === "string" && v.length > 0) || t("configureServer.required");

const newPasswordRules = [
  requiredRule,
  (v: unknown) => {
    const s = typeof v === "string" ? v : "";
    const n = byteLength(s);
    return (n >= 6 && n <= 32) || t("changePassword.lengthRule");
  },
  (v: unknown) =>
    v !== currentPassword.value || t("changePassword.samePassword"),
];

const confirmPasswordRules = [
  requiredRule,
  (v: unknown) => v === newPassword.value || t("changePassword.mismatch"),
];

function clearFields() {
  currentPassword.value = "";
  newPassword.value = "";
  confirmPassword.value = "";
}

onBeforeUnmount(clearFields);

async function submit() {
  if (submitting.value) return;
  const check = await form.value?.validate();
  if (check && !check.valid) return;
  submitting.value = true;
  const endAuthMutation = beginAuthMutation();
  const successMessage = t("changePassword.success");
  try {
    await putPassword({
      currentPassword: currentPassword.value,
      newPassword: newPassword.value,
    });
    clearFields();
    clearPendingRevocation();
    emit("close", true);
    await resetSession({ token: "" });
    notify.success(successMessage);
  } catch (err) {
    if (
      err instanceof ApiError &&
      (err.kind === "cancelled" || err.kind === "stale")
    ) {
      return;
    }
    notify.error(t("changePassword.failed", { message: errorText(err) }));
  } finally {
    submitting.value = false;
    endAuthMutation();
  }
}
</script>

<template>
  <v-card>
    <v-card-item class="px-6 pt-6 pb-2">
      <v-card-title class="md3-headline-small pa-0">
        {{ t("changePassword.title") }}
      </v-card-title>
      <v-card-subtitle v-if="store.username" class="pa-0 mt-1">
        {{ store.username }}
      </v-card-subtitle>
    </v-card-item>
    <v-card-text class="px-6 pt-3">
      <v-form ref="form" @submit.prevent="submit">
        <v-text-field
          v-model="currentPassword"
          :label="t('changePassword.currentPassword')"
          :type="showCurrent ? 'text' : 'password'"
          :append-inner-icon="showCurrent ? mdiEyeOff : mdiEye"
          :rules="[requiredRule]"
          hide-details="auto"
          class="mb-3"
          name="currentPassword"
          autocomplete="current-password"
          dir="ltr"
          autofocus
          @click:append-inner="showCurrent = !showCurrent"
          @keydown.enter.prevent="submit"
        />
        <v-text-field
          v-model="newPassword"
          :label="t('changePassword.newPassword')"
          :type="showNew ? 'text' : 'password'"
          :append-inner-icon="showNew ? mdiEyeOff : mdiEye"
          :rules="newPasswordRules"
          :maxlength="32"
          hide-details="auto"
          class="mb-3"
          name="newPassword"
          autocomplete="new-password"
          dir="ltr"
          @click:append-inner="showNew = !showNew"
          @keydown.enter.prevent="submit"
        />
        <v-text-field
          v-model="confirmPassword"
          :label="t('changePassword.confirmPassword')"
          :type="showConfirm ? 'text' : 'password'"
          :append-inner-icon="showConfirm ? mdiEyeOff : mdiEye"
          :rules="confirmPasswordRules"
          :maxlength="32"
          hide-details="auto"
          class="mb-3"
          name="confirmPassword"
          autocomplete="new-password"
          dir="ltr"
          @click:append-inner="showConfirm = !showConfirm"
          @keydown.enter.prevent="submit"
        />
        <v-alert
          type="info"
          variant="tonal"
          density="compact"
          class="md3-body-small mt-1"
        >
          {{ t("changePassword.hint") }}
        </v-alert>
      </v-form>
    </v-card-text>
    <v-card-actions class="px-6 pb-4">
      <v-spacer />
      <v-btn variant="text" :disabled="submitting" @click="emit('close')">
        {{ t("operations.cancel") }}
      </v-btn>
      <v-btn
        variant="flat"
        color="primary"
        :loading="submitting"
        :disabled="submitting"
        @click="submit"
      >
        {{ t("operations.confirm") }}
      </v-btn>
    </v-card-actions>
  </v-card>
</template>
