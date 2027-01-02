<script setup lang="ts">
import { useI18n } from "vue-i18n";
import { mdiDotsVertical } from "@mdi/js";
import type { Row } from "../nodes/model";
import NodeGroups from "./NodeGroups.vue";
import NodeLatency from "./NodeLatency.vue";
defineOptions({ name: "NodeCard" });
const props = defineProps<{
  row: Row;
  source: string;
  latency: string;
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
  <v-card
    rounded="lg"
    :variant="member ? 'tonal' : 'flat'"
    :color="member ? 'primary' : 'surface-container-low'"
    class="node-card ps-2 pe-2 py-2"
  >
    <div class="d-flex align-start">
      <v-checkbox-btn
        :model-value="checked"
        :aria-label="row.name"
        :disabled="disabled"
        class="flex-shrink-0"
        @click.stop
        @update:model-value="emit('check', row, !!$event)"
      />
      <div class="node-card__body flex-grow-1">
        <div class="d-flex align-center ga-2">
          <h3 class="node-card__name md3-title-small" dir="auto">
            {{ row.name }}
          </h3>
          <v-btn
            :icon="mdiDotsVertical"
            variant="text"
            size="40"
            class="node-menu node-card__menu"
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
        <div
          v-if="row.isolatedReason || memberGroups.length"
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
        <div class="d-flex align-center ga-2 mt-1">
          <p
            class="md3-body-small text-on-surface-variant node-card__source ma-0"
          >
            {{ row.net }} {{ source }}
          </p>
          <v-spacer />
          <NodeLatency :latency="latency" />
        </div>
      </div>
    </div>
  </v-card>
</template>
<style scoped>
.node-card {
  content-visibility: auto;
  contain-intrinsic-size: auto 132px;
}
.node-card__body {
  min-width: 0;
}
.node-card__menu {
  margin-inline-start: auto;
}
.node-menu {
  margin: 4px;
}
.node-menu::after {
  content: "";
  position: absolute;
  inset: -4px;
}
.node-card__name {
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
  overflow-wrap: anywhere;
  min-width: 0;
  flex: 1;
}
.node-card__source {
  overflow-wrap: anywhere;
  min-width: 0;
}
</style>
