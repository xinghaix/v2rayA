<script setup lang="ts">
import { onScopeDispose, watch } from "vue";
import { useI18n } from "vue-i18n";
import { mdiChevronRight } from "@mdi/js";
import type { NodeAction } from "./model";
defineOptions({ name: "NodeMenu" });
const props = defineProps<{
  modelValue: boolean;
  target: HTMLElement | null;
  compact: boolean;
  /** every proxy group the core knows, in the app bar's order */
  groups: string[];
  /** the groups this node is already a member of */
  memberGroups: string[];
  local: boolean;
  skipCertVerify?: boolean;
  disabled: boolean;
  testing: boolean;
}>();
const emit = defineEmits<{
  "update:modelValue": [value: boolean];
  action: [action: NodeAction, group?: string];
}>();
const { t } = useI18n();
function onKeydown(event: KeyboardEvent) {
  if (event.key === "Escape") {
    emit("update:modelValue", false);
  }
}
watch(
  () => props.modelValue,
  (open) => {
    if (open) window.addEventListener("keydown", onKeydown);
    else window.removeEventListener("keydown", onKeydown);
  },
  { immediate: true },
);
onScopeDispose(() => window.removeEventListener("keydown", onKeydown));
/** pick runs the action and closes the menu, submenu included */
function pick(action: NodeAction, group?: string) {
  emit("action", action, group);
  emit("update:modelValue", false);
}
</script>
<template>
  <v-menu
    :model-value="modelValue"
    :target="target ?? undefined"
    @update:model-value="emit('update:modelValue', $event)"
  >
    <v-list :disabled="disabled">
      <v-list-item
        :title="t('proxies.testLatency')"
        :disabled="testing"
        @click="pick('test')"
      />
      <v-list-item
        v-if="skipCertVerify"
        :title="t('proxies.refreshCertPin')"
        @click="pick('refreshCertPin')"
      />
      <template v-if="compact">
        <v-list-subheader>{{ t("proxies.addToGroup") }}</v-list-subheader>
        <v-list-item
          v-for="group in groups"
          :key="'add-' + group"
          :title="group.toUpperCase()"
          :active="memberGroups.includes(group)"
          :disabled="memberGroups.includes(group)"
          class="ps-8"
          @click="pick('addToGroup', group)"
        />
        <template v-if="memberGroups.length">
          <v-list-subheader>{{
            t("proxies.removeFromGroup")
          }}</v-list-subheader>
          <v-list-item
            v-for="group in memberGroups"
            :key="'remove-' + group"
            :title="group.toUpperCase()"
            class="ps-8"
            @click="pick('removeFromGroup', group)"
          />
        </template>
        <v-divider class="my-1" />
      </template>
      <template v-else>
        <v-menu submenu location="end">
          <template #activator="{ props: submenu }">
            <v-list-item
              v-bind="submenu"
              :title="t('proxies.addToGroup')"
              :append-icon="mdiChevronRight"
              :disabled="!groups.length"
            />
          </template>
          <v-list density="compact" min-width="200">
            <v-list-item
              v-for="group in groups"
              :key="group"
              :title="group.toUpperCase()"
              :active="memberGroups.includes(group)"
              :disabled="memberGroups.includes(group)"
              @click="pick('addToGroup', group)"
            />
          </v-list>
        </v-menu>
        <v-menu submenu location="end">
          <template #activator="{ props: submenu }">
            <v-list-item
              v-bind="submenu"
              :title="t('proxies.removeFromGroup')"
              :append-icon="mdiChevronRight"
              :disabled="!memberGroups.length"
            />
          </template>
          <v-list density="compact" min-width="200">
            <v-list-item
              v-for="group in memberGroups"
              :key="group"
              :title="group.toUpperCase()"
              @click="pick('removeFromGroup', group)"
            />
          </v-list>
        </v-menu>
      </template>
      <v-list-item :title="t('operations.modify')" @click="pick('edit')" />
      <v-list-item :title="t('operations.share')" @click="pick('share')" />
      <v-list-item
        v-if="local"
        :title="t('operations.delete')"
        @click="pick('delete')"
      />
    </v-list>
  </v-menu>
</template>
