<script setup lang="ts">
import { computed } from "vue";
import { useI18n } from "vue-i18n";
import { useDisplay } from "vuetify";
import type { Row } from "../nodes/model";
import type { NodeAction } from "./model";
import NodeGroups from "./NodeGroups.vue";
import NodeLatency from "./NodeLatency.vue";
import NodeMenu from "./NodeMenu.vue";
defineOptions({ name: "NodeListItem" });
defineProps<{
  row: Row;
  source: string;
  member: boolean;
  /** every proxy group, and the ones this node is a member of */
  groups: string[];
  memberGroups: string[];
  activeOutbound: string;
  effectiveOutbound: string;
  running: boolean;
  inUse: boolean;
  groupsMaxWidth?: number;
  checked: boolean;
  disabled: boolean;
  testing: boolean;
}>();
const emit = defineEmits<{
  check: [value: boolean];
  action: [action: NodeAction, group?: string];
}>();
const { t } = useI18n();
const { width } = useDisplay();
const compact = computed(() => width.value < 600);
</script>
<template>
  <v-list-item class="node-list-item" :disabled="disabled">
    <template #prepend>
      <v-checkbox-btn
        :model-value="checked"
        :aria-label="row.name"
        @click.stop
        @update:model-value="emit('check', !!$event)"
      />
    </template>
    <v-list-item-title class="md3-title-small" dir="auto">{{
      row.name
    }}</v-list-item-title>
    <v-list-item-subtitle class="md3-body-small"
      >{{ row.net }} {{ source }}</v-list-item-subtitle
    >
    <div
      v-if="compact && (row.isolatedReason || memberGroups.length)"
      class="d-flex align-center flex-wrap ga-1 mt-1"
    >
      <v-chip
        v-if="row.isolatedReason"
        size="x-small"
        variant="tonal"
        color="error"
        :title="row.isolatedReason"
        >{{ t("proxies.isolated") }}</v-chip
      >
      <NodeGroups
        v-if="memberGroups.length"
        :groups="memberGroups"
        :active-outbound="activeOutbound"
        :effective-outbound="effectiveOutbound"
        :running="running"
        :egress="inUse"
        :available-width="groupsMaxWidth"
      />
    </div>
    <template #append>
      <div class="node-list-item__append d-flex align-center ga-2">
        <v-chip
          v-if="!compact && row.isolatedReason"
          size="x-small"
          variant="tonal"
          color="error"
          :title="row.isolatedReason"
          >{{ t("proxies.isolated") }}</v-chip
        >
        <NodeGroups
          v-if="!compact && memberGroups.length"
          :groups="memberGroups"
          :active-outbound="activeOutbound"
          :effective-outbound="effectiveOutbound"
          :running="running"
          :egress="inUse"
          :available-width="groupsMaxWidth"
        />
        <span class="node-list-item__latency">
          <NodeLatency :latency="row.pingLatency" />
        </span>
        <NodeMenu
          :groups="groups"
          :member-groups="memberGroups"
          :local="row._type === 'server'"
          :skip-cert-verify="!!row.skipCertVerify"
          :disabled="disabled"
          :testing="testing"
          @action="(action, group) => emit('action', action, group)"
        />
      </div>
    </template>
  </v-list-item>
</template>
<style scoped>
.node-list-item {
  min-height: 64px;
  content-visibility: auto;
  contain-intrinsic-size: auto 64px;
}
.node-list-item__append {
  flex-shrink: 0;
  white-space: nowrap;
}
.node-list-item__latency {
  display: inline-flex;
  justify-content: flex-end;
  min-width: 60px;
  font-variant-numeric: tabular-nums;
}
.node-list-item :deep(.v-list-item__prepend > .v-list-item__spacer) {
  width: 8px;
}
.node-list-item :deep(.v-list-item__append) {
  padding-inline-start: 8px;
}
</style>
