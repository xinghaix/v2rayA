<script setup lang="ts">
// The group's members chosen from every node: a searchable list with a
// checkbox per node; Save replaces the group's member list at once.
import { computed, ref, shallowRef, triggerRef } from "vue";
import { useI18n } from "vue-i18n";
import { mdiMagnify } from "@mdi/js";
import type { Touch, TouchServer, Which } from "@/api/types";
import { rowKey, whichOf } from "@/views/nodes/model";
import { subscriptionName } from "@/views/subscriptions/model";

defineOptions({ name: "GroupMembersDialog" });
const props = defineProps<{
  outbound: string;
  touch: Touch;
  members: Which[];
}>();
const emit = defineEmits<{ close: [touches?: Which[]] }>();
const { t } = useI18n();
const query = ref("");
/** one key per node, the same for a row and for a connected Which */
const keyOfWhich = (w: Which) =>
  `${w._type}|${w.id}|${w._type === "subscriptionServer" ? (w.sub ?? 0) : ""}`;
const chosen = shallowRef(new Set(props.members.map(keyOfWhich)));

interface IndexedMemberRow {
  row: TouchServer;
  idKey: string;
  domKey: string;
  title: string;
  subtitle: string;
  searchLower: string;
}

// The touch does not carry a subscription server's index; without it every
// subscription row would key and save as subscription 0. Disabled
// subscriptions are omitted so their nodes cannot join proxy groups.
const allRows = computed<IndexedMemberRow[]>(() => {
  const localLabel = t("proxies.sources.local");
  const subLabels = props.touch.subscriptions.map((s) => subscriptionName(s));
  const raw: TouchServer[] = [
    ...props.touch.servers,
    ...props.touch.subscriptions.flatMap((s, sub) =>
      s.disabled ? [] : s.servers.map((row) => ({ ...row, sub })),
    ),
  ];
  return raw.map((row) => {
    const source =
      row._type === "server" ? localLabel : (subLabels[row.sub ?? -1] ?? "");
    const title = row.name || row.address;
    const subtitle = [row.net, source].filter(Boolean).join("  ");
    return {
      row,
      idKey: keyOfWhich(whichOf(row)),
      domKey: rowKey(row),
      title,
      subtitle,
      searchLower: `${row.name}\n${row.address}\n${row.net}`.toLowerCase(),
    };
  });
});

const rows = computed<IndexedMemberRow[]>(() => {
  const search = (query.value ?? "").trim().toLowerCase();
  if (!search) return allRows.value;
  return allRows.value.filter((item) => item.searchLower.includes(search));
});

const VIRTUAL_THRESHOLD = 80;

function toggle(item: IndexedMemberRow) {
  if (chosen.value.has(item.idKey)) chosen.value.delete(item.idKey);
  else chosen.value.add(item.idKey);
  triggerRef(chosen);
}

function save() {
  const selected = chosen.value;
  emit(
    "close",
    allRows.value
      .filter((item) => selected.has(item.idKey))
      .map(({ row }) => ({
        ...whichOf(row),
        sub: row.sub ?? 0,
        outbound: props.outbound,
      })),
  );
}
</script>

<template>
  <v-card rounded="xl">
    <v-card-item class="px-6 pt-6 pb-2">
      <v-card-title class="md3-headline-small pa-0">
        {{ t("dashboard.editGroup") }}
        <span class="text-on-surface-variant ms-2">{{
          outbound.toUpperCase()
        }}</span>
      </v-card-title>
    </v-card-item>
    <v-card-text class="px-6 pb-0">
      <v-text-field
        v-model="query"
        :placeholder="t('proxyGroup.searchNodes')"
        :prepend-inner-icon="mdiMagnify"
        variant="solo-filled"
        bg-color="surface-container-high"
        rounded="pill"
        density="compact"
        flat
        hide-details
        clearable
        class="mb-2"
        @click:clear="query = ''"
      />
      <p class="md3-body-small text-on-surface-variant mb-2">
        {{ t("common.selectedCount", chosen.size) }}
      </p>
      <v-virtual-scroll
        v-if="rows.length > VIRTUAL_THRESHOLD"
        :items="rows"
        :item-height="56"
        class="group-members__virtual"
      >
        <template #default="{ item }">
          <v-list-item
            :key="item.domKey"
            :title="item.title"
            :subtitle="item.subtitle"
            rounded="lg"
            @click="toggle(item)"
          >
            <template #prepend>
              <v-checkbox-btn
                :model-value="chosen.has(item.idKey)"
                :aria-label="item.title"
                @click.stop="toggle(item)"
              />
            </template>
          </v-list-item>
        </template>
      </v-virtual-scroll>
      <v-list
        v-else-if="rows.length"
        class="group-members__list pa-0"
        bg-color="transparent"
      >
        <v-list-item
          v-for="item in rows"
          :key="item.domKey"
          :title="item.title"
          :subtitle="item.subtitle"
          rounded="lg"
          @click="toggle(item)"
        >
          <template #prepend>
            <v-checkbox-btn
              :model-value="chosen.has(item.idKey)"
              :aria-label="item.title"
              @click.stop="toggle(item)"
            />
          </template>
        </v-list-item>
      </v-list>
      <v-empty-state v-else :title="t('proxyGroup.noMatch')" />
    </v-card-text>
    <v-card-actions class="px-6 pb-4">
      <v-spacer />
      <v-btn variant="text" @click="emit('close')">{{
        t("operations.cancel")
      }}</v-btn>
      <v-btn variant="flat" color="primary" @click="save">{{
        t("operations.save")
      }}</v-btn>
    </v-card-actions>
  </v-card>
</template>

<style scoped>
.group-members__list {
  max-height: 50vh;
  overflow-y: auto;
}
.group-members__virtual {
  height: min(50vh, 420px);
}
</style>
