<script setup lang="ts">
import { useI18n } from "vue-i18n";
import { mdiDotsVertical } from "@mdi/js";
import type { Row } from "../nodes/model";
import NodeGroups from "./NodeGroups.vue";
import NodeLatency from "./NodeLatency.vue";
defineOptions({ name: "NodeListItem" });
const props = defineProps<{
  row: Row;
  source: string;
  latency: string;
  compact: boolean;
  member: boolean;
  /** the groups this node is a member of */
  memberGroups: string[];
  activeOutbound: string;
  effectiveOutbound: string;
  running: boolean;
  inUse: boolean;
  groupsMaxWidth?: number;
  checked: boolean;
  disabled: boolean;
}>();
const emit = defineEmits<{
  check: [row: Row, value: boolean];
  "open-menu": [row: Row, anchor: HTMLElement];
}>();
const { t } = useI18n();
function openMenu(event: MouseEvent) {
  emit("open-menu", props.row, event.currentTarget as HTMLElement);
}
</script>
<template>
  <v-list-item class="node-list-item" :disabled="disabled">
    <template #prepend>
      <v-checkbox-btn
        :model-value="checked"
        :aria-label="row.name"
        @click.stop
        @update:model-value="emit('check', row, !!$event)"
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
          <NodeLatency :latency="latency" />
        </span>
        <v-btn
          :icon="mdiDotsVertical"
          variant="text"
          size="40"
          class="node-menu"
          :title="t('operations.name')"
          :aria-label="t('operations.name')"
          :disabled="disabled"
          @click.stop="openMenu"
          @keydown.enter.stop
          @keydown.space.stop
        >
          <v-icon :icon="mdiDotsVertical" size="18" />
        </v-btn>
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
.node-menu {
  margin: 4px;
}
.node-menu::after {
  content: "";
  position: absolute;
  inset: -4px;
}
.node-list-item :deep(.v-list-item__prepend > .v-list-item__spacer) {
  width: 8px;
}
.node-list-item :deep(.v-list-item__append) {
  padding-inline-start: 8px;
}
</style>
