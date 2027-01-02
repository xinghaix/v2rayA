<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { useDisplay } from "vuetify";
import {
  mdiChevronDown,
  mdiContentCopy,
  mdiDownloadOutline,
  mdiMagnify,
  mdiPlus,
  mdiServerNetworkOutline,
  mdiSpeedometer,
  mdiTrayArrowDown,
  mdiViewGridOutline,
  mdiViewListOutline,
} from "@mdi/js";
import { rowKey, type Row } from "./nodes/model";
import { useProxies, type NodeAction } from "./proxies/model";
import { focusInput, useHotkeys } from "@/composables";
import NodeCard from "./proxies/NodeCard.vue";
import NodeListItem from "./proxies/NodeListItem.vue";
import NodeMenu from "./proxies/NodeMenu.vue";

defineOptions({ name: "ProxiesView" });
const { t } = useI18n();
const { width } = useDisplay();
const expanded = computed(() => width.value >= 840);
/** phones: the batch bar keeps the test button and folds the rest into a menu */
const compact = computed(() => width.value < 600);
// Track the actual container width with one observer so NodeGroups fills all
// spare horizontal room before collapsing excess pills into "+N".
const rootEl = ref<HTMLElement | null>(null);
const containerWidth = ref(0);
let resizeObserver: ResizeObserver | undefined;
let resizeFrame = 0;
onMounted(() => {
  if (!rootEl.value) return;
  containerWidth.value = Math.round(rootEl.value.clientWidth);
  if (typeof ResizeObserver === "undefined") return;
  resizeObserver = new ResizeObserver(([entry]) => {
    const next = Math.round(entry.contentRect.width);
    if (next === containerWidth.value) return;
    cancelAnimationFrame(resizeFrame);
    resizeFrame = requestAnimationFrame(() => {
      containerWidth.value = next;
    });
  });
  resizeObserver.observe(rootEl.value);
});
onUnmounted(() => {
  cancelAnimationFrame(resizeFrame);
  resizeObserver?.disconnect();
});
const effectiveWidth = computed(() => {
  if (containerWidth.value > 0) return containerWidth.value;
  // Fallback before first measurement (or in non-layout test environments).
  const w = width.value;
  if (w >= 1200) return Math.min(1352, w - 304);
  if (w >= 600) return w - 128;
  return Math.max(280, w - 32);
});
const listGroupsMaxWidth = computed(() => {
  const cw = effectiveWidth.value;
  // On compact (<600px) rows, NodeGroups sits inside .v-list-item__content
  // alongside the left checkbox and right latency + menu columns (~232px total).
  if (compact.value) return Math.max(110, cw - 232);
  return Math.max(120, Math.min(cw - 360, Math.round(cw * 0.56)));
});
const cardGroupsMaxWidth = computed(() => {
  const cw = effectiveWidth.value;
  if (!expanded.value) return Math.max(140, cw - 84);
  const cols = Math.max(1, Math.floor((cw + 12) / (240 + 12)));
  const cardWidth = (cw - (cols - 1) * 12) / cols;
  return Math.max(140, Math.floor(cardWidth - 84));
});
const model = useProxies();
const { store } = model;
const {
  query,
  source,
  sources,
  groupFilter,
  groupFilterItems,
  isFiltered,
  sort,
  sorts,
  view,
  loading,
  loadError,
  busy,
  testing,
  rows,
  disabledSubscriptions,
  listed,
  failed,
  selected,
  allSelected,
  canDelete,
  egressRowKey,
  sync,
} = model;
const disabled = computed(() => busy.value || loading.value);
const latencyVersion = model.nodes.latencyVersion;
// Singleton row menu anchored to whichever row's button was clicked.
const menuOpen = ref(false);
const menuRow = ref<Row | null>(null);
const menuTarget = ref<HTMLElement | null>(null);
const menuAnchorKey = ref(0);
let menuOpenSeq = 0;
const menuMemberGroups = computed(() =>
  menuRow.value ? model.memberGroups(menuRow.value) : [],
);
function onRowCheck(row: Row, checked: boolean) {
  model.selectRow(row, checked);
}
async function openNodeMenu(row: Row, anchor: HTMLElement) {
  if (menuOpen.value && menuTarget.value === anchor && menuRow.value === row) {
    menuOpen.value = false;
    return;
  }
  const seq = ++menuOpenSeq;
  const switchedAnchor = menuTarget.value !== anchor;
  if (menuOpen.value) {
    menuOpen.value = false;
  }
  menuRow.value = row;
  menuTarget.value = anchor;
  if (switchedAnchor) {
    menuAnchorKey.value++;
  }
  await nextTick();
  if (seq === menuOpenSeq) {
    menuOpen.value = true;
  }
}
function onMenuAction(action: NodeAction, group?: string) {
  if (!menuRow.value) return;
  void model.nodeAction(menuRow.value, action, group);
}
// A subscription can hold well over a thousand nodes, and mounting every card
// at once freezes the page: a page of rows is mounted, and the
// sentinel under the last one adds the next as it scrolls into view.
// Selection, tests and batch actions still work on the whole listed set.
const PAGE = 60;
const limit = ref(PAGE);
const shown = computed(() => listed.value.slice(0, limit.value));
watch([query, source, groupFilter, sort, view], () => {
  limit.value = PAGE;
  menuOpen.value = false;
});
function more(visible: boolean) {
  if (visible) limit.value += PAGE;
}
// Ctrl/Cmd+A selects every listed node, Escape clears (list view), "/" goes to the search
useHotkeys((event) => {
  const ctrl = event.ctrlKey || event.metaKey;
  if (ctrl && event.key.toLowerCase() === "a" && view.value === "list") {
    model.selectAll(true);
    event.preventDefault();
  } else if (event.key === "Escape" && selected.value.length) {
    model.selectAll(false);
  } else if (event.key === "/" && !ctrl) {
    focusInput(".proxies__search");
    event.preventDefault();
  }
});
defineExpose({ sync });
onMounted(sync);
</script>

<template>
  <div ref="rootEl" class="proxies" :class="{ 'proxies--expanded': expanded }">
    <div class="proxies__toolbar">
      <v-text-field
        v-model="query"
        :label="t('proxyGroup.searchNodes')"
        :prepend-inner-icon="mdiMagnify"
        variant="solo-filled"
        bg-color="surface-container-high"
        rounded="pill"
        flat
        hide-details
        clearable
        class="proxies__search"
        @click:clear="query = ''"
      />
      <v-spacer />
      <v-btn
        variant="outlined"
        :prepend-icon="mdiPlus"
        :disabled="disabled"
        @click="model.newNode"
        >{{ t("proxies.newNode") }}</v-btn
      >
      <v-btn
        v-if="rows.length || loading || loadError"
        variant="flat"
        color="primary"
        :prepend-icon="mdiTrayArrowDown"
        :disabled="disabled"
        @click="model.importNodes()"
        >{{ t("operations.import") }}</v-btn
      >
    </div>
    <v-alert v-if="loadError" type="error" variant="tonal" class="mb-4">
      {{ loadError }}
      <template #append
        ><v-btn variant="text" @click="sync">{{
          t("operations.update")
        }}</v-btn></template
      >
    </v-alert>
    <v-skeleton-loader
      v-if="loading && !rows.length"
      type="card, card"
      class="bg-transparent"
    />
    <template v-else-if="!loadError || rows.length">
      <section>
        <div class="proxies__row mb-3">
          <h2 class="md3-title-medium ma-0 me-2">
            {{ t("common.nodes") }}
            <span class="md3-label-medium text-on-surface-variant ms-1">{{
              isFiltered ? `${listed.length} / ${rows.length}` : rows.length
            }}</span>
          </h2>
          <v-select
            v-model="groupFilter"
            :items="groupFilterItems"
            item-title="title"
            item-value="value"
            :label="t('dashboard.proxyGroup')"
            :placeholder="t('proxies.sources.all')"
            persistent-placeholder
            multiple
            :clearable="groupFilter.length > 0"
            variant="outlined"
            density="compact"
            hide-details
            class="proxies__group-filter"
          >
            <template #selection="{ internalItem, index }">
              <span
                v-if="index === 0"
                class="proxies__group-selection d-inline-flex align-center ga-1"
              >
                <span class="text-truncate">{{ internalItem.title }}</span>
                <span
                  v-if="groupFilter.length > 1"
                  class="proxies__group-extra md3-label-small"
                  >+{{ groupFilter.length - 1 }}</span
                >
              </span>
            </template>
            <template #item="{ internalItem, props: itemProps }">
              <v-list-item v-bind="itemProps" :title="undefined">
                <template #prepend="{ isSelected }">
                  <v-checkbox-btn
                    :model-value="isSelected"
                    tabindex="-1"
                    density="compact"
                    class="proxies__filter-check me-1"
                  />
                </template>
                <v-list-item-title class="d-flex align-center ga-2">
                  <span class="text-truncate">{{ internalItem.title }}</span>
                  <span class="md3-label-small text-on-surface-variant">{{
                    (internalItem.raw as { count: number }).count
                  }}</span>
                </v-list-item-title>
                <template #append>
                  <v-chip
                    v-if="
                      store.running === 'running' &&
                      (internalItem.raw as { active: boolean }).active
                    "
                    size="x-small"
                    variant="tonal"
                    color="primary"
                  >
                    {{ t("proxies.inUse") }}
                  </v-chip>
                </template>
              </v-list-item>
            </template>
          </v-select>
          <v-select
            v-model="source"
            :items="sources"
            :label="t('proxies.source')"
            variant="outlined"
            density="compact"
            hide-details
            class="proxies__source"
          />
          <v-select
            v-model="sort"
            :items="sorts"
            :label="t('proxies.sort')"
            variant="outlined"
            density="compact"
            hide-details
            class="proxies__sort"
          />
          <v-spacer />
          <v-btn
            variant="tonal"
            :prepend-icon="mdiSpeedometer"
            :loading="testing"
            :disabled="disabled || !listed.length"
            @click="model.testListed()"
            >{{ t("proxies.testLatency") }}</v-btn
          >
          <v-btn-toggle
            v-model="view"
            mandatory
            divided
            variant="outlined"
            rounded="xl"
            selected-class="bg-secondary-container text-on-secondary-container"
            :aria-label="t('operations.view')"
          >
            <v-btn value="cards" :aria-label="t('proxies.cards')" width="48">
              <v-icon :icon="mdiViewGridOutline" size="20" />
            </v-btn>
            <v-btn value="list" :aria-label="t('proxies.list')" width="48">
              <v-icon :icon="mdiViewListOutline" size="20" />
            </v-btn>
          </v-btn-toggle>
        </div>
        <v-sheet
          v-if="disabledSubscriptions.length > 0"
          color="surface-container-low"
          rounded="lg"
          class="proxies__disabled-notice d-flex flex-wrap align-center justify-space-between ga-2 px-4 py-2 mb-3"
        >
          <span class="md3-body-small text-on-surface-variant">
            {{
              t("proxies.disabledSubscriptionsHidden", {
                count: disabledSubscriptions.length,
              })
            }}
          </span>
          <v-btn
            variant="text"
            size="small"
            color="primary"
            @click="store.view = 'subscriptions'"
          >
            {{ t("proxies.manageSubscriptions") }}
          </v-btn>
        </v-sheet>
        <v-empty-state
          v-if="!rows.length"
          :icon="mdiServerNetworkOutline"
          :title="t('common.empty')"
          :text="t('proxies.emptyHint')"
        >
          <template #actions
            ><v-btn
              variant="flat"
              color="primary"
              :disabled="disabled"
              @click="model.importNodes()"
              >{{ t("operations.import") }}</v-btn
            ></template
          >
        </v-empty-state>
        <v-empty-state
          v-else-if="!listed.length"
          :title="t('proxyGroup.noMatch')"
        />
        <template v-else>
          <div class="proxies__batch mb-2">
            <v-checkbox-btn
              :model-value="allSelected"
              :indeterminate="selected.length > 0 && !allSelected"
              :aria-label="t('proxies.selectAll')"
              :disabled="disabled"
              @update:model-value="model.selectAll(!!$event)"
            />
            <span class="md3-label-large">{{
              t("common.selectedCount", selected.length)
            }}</span>
            <!-- on a phone with a selection it moves into the menu to keep the bar on screen -->
            <v-btn
              v-if="failed.length && !(compact && selected.length)"
              variant="text"
              :disabled="disabled"
              @click="model.selectFailed()"
              >{{ t("proxies.selectFailed") }}</v-btn
            >
            <template v-if="selected.length">
              <v-btn
                variant="text"
                :disabled="disabled || testing"
                @click="model.testRows(selected)"
                >{{ t("proxies.testLatency") }}</v-btn
              >
              <v-menu v-if="compact">
                <template #activator="{ props: menu }">
                  <v-btn
                    v-bind="menu"
                    variant="text"
                    :append-icon="mdiChevronDown"
                    :disabled="disabled"
                    >{{ t("operations.moreActions") }}</v-btn
                  >
                </template>
                <v-list density="compact" min-width="240">
                  <template v-if="failed.length">
                    <v-list-item
                      :title="t('proxies.selectFailed')"
                      @click="model.selectFailed()"
                    />
                    <v-divider class="my-1" />
                  </template>
                  <template v-for="add in [true, false]" :key="String(add)">
                    <v-list-subheader>{{
                      t(add ? "proxies.addToGroup" : "proxies.removeFromGroup")
                    }}</v-list-subheader>
                    <v-list-item
                      v-for="g in store.outbounds"
                      :key="g"
                      :title="g.toUpperCase()"
                      class="ps-8"
                      @click="model.batchMembership(add, g)"
                    />
                  </template>
                  <v-divider class="my-1" />
                  <v-list-item
                    :title="t('operations.delete')"
                    :subtitle="
                      canDelete
                        ? undefined
                        : t('proxies.deleteSubscriptionNodes')
                    "
                    :disabled="disabled || !canDelete"
                    @click="model.removeRows(selected)"
                  />
                  <v-divider class="my-1" />
                  <v-list-item
                    :title="t('operations.exportClipboard')"
                    :prepend-icon="mdiContentCopy"
                    :disabled="disabled"
                    @click="model.exportSelected('clipboard')"
                  />
                  <v-list-item
                    :title="t('operations.exportTxt')"
                    :prepend-icon="mdiDownloadOutline"
                    :disabled="disabled"
                    @click="model.exportSelected('file')"
                  />
                </v-list>
              </v-menu>
              <template v-else>
                <v-menu v-for="add in [true, false]" :key="String(add)">
                  <template #activator="{ props: menu }">
                    <v-btn
                      v-bind="menu"
                      variant="text"
                      :append-icon="mdiChevronDown"
                      :disabled="disabled"
                      >{{
                        t(
                          add
                            ? "proxies.addToGroup"
                            : "proxies.removeFromGroup",
                        )
                      }}</v-btn
                    >
                  </template>
                  <v-list density="compact" min-width="200">
                    <v-list-item
                      v-for="g in store.outbounds"
                      :key="g"
                      :title="g.toUpperCase()"
                      @click="model.batchMembership(add, g)"
                    />
                  </v-list>
                </v-menu>
                <v-tooltip
                  :disabled="canDelete"
                  :text="t('proxies.deleteSubscriptionNodes')"
                >
                  <template #activator="{ props }"
                    ><span v-bind="props" :tabindex="canDelete ? undefined : 0"
                      ><v-btn
                        variant="text"
                        :disabled="disabled || !canDelete"
                        @click="model.removeRows(selected)"
                        >{{ t("operations.delete") }}</v-btn
                      ></span
                    ></template
                  >
                </v-tooltip>
                <v-menu>
                  <template #activator="{ props: exportMenu }">
                    <v-btn
                      v-bind="exportMenu"
                      variant="text"
                      :append-icon="mdiChevronDown"
                      :disabled="disabled"
                      >{{ t("operations.export") }}</v-btn
                    >
                  </template>
                  <v-list density="compact" min-width="240">
                    <v-list-item
                      :title="t('operations.exportClipboard')"
                      :prepend-icon="mdiContentCopy"
                      @click="model.exportSelected('clipboard')"
                    />
                    <v-list-item
                      :title="t('operations.exportTxt')"
                      :prepend-icon="mdiDownloadOutline"
                      @click="model.exportSelected('file')"
                    />
                  </v-list>
                </v-menu>
              </template>
            </template>
          </div>
          <div v-if="view === 'cards'" class="proxies__cards">
            <NodeCard
              v-for="row in shown"
              :key="rowKey(row)"
              :row="row"
              :source="model.sourceName(row)"
              :latency="latencyVersion >= 0 ? row.pingLatency : ''"
              :member="model.isMember(row)"
              :member-groups="model.memberGroups(row)"
              :active-outbound="store.outboundName"
              :effective-outbound="store.effectiveOutbound"
              :running="store.running === 'running'"
              :in-use="egressRowKey !== '' && egressRowKey === rowKey(row)"
              :groups-max-width="cardGroupsMaxWidth"
              :checked="model.isSelected(row)"
              :disabled="disabled"
              @check="onRowCheck"
              @open-menu="openNodeMenu"
            />
          </div>
          <v-list
            v-else
            bg-color="surface-container-low"
            rounded="xl"
            class="proxies__list"
          >
            <NodeListItem
              v-for="row in shown"
              :key="rowKey(row)"
              :row="row"
              :source="model.sourceName(row)"
              :latency="latencyVersion >= 0 ? row.pingLatency : ''"
              :compact="compact"
              :member="model.isMember(row)"
              :member-groups="model.memberGroups(row)"
              :active-outbound="store.outboundName"
              :effective-outbound="store.effectiveOutbound"
              :running="store.running === 'running'"
              :in-use="egressRowKey !== '' && egressRowKey === rowKey(row)"
              :groups-max-width="listGroupsMaxWidth"
              :checked="model.isSelected(row)"
              :disabled="disabled"
              @check="onRowCheck"
              @open-menu="openNodeMenu"
            />
          </v-list>
          <NodeMenu
            v-if="menuRow"
            :key="menuAnchorKey"
            v-model="menuOpen"
            :target="menuTarget"
            :compact="compact"
            :groups="store.outbounds"
            :member-groups="menuMemberGroups"
            :local="menuRow._type === 'server'"
            :skip-cert-verify="!!menuRow.skipCertVerify"
            :disabled="disabled"
            :testing="testing"
            @action="onMenuAction"
          />
          <!-- keyed by the limit: a new observer reports at once, so a
               sentinel still in view after a page loads asks for the next -->
          <div
            v-if="shown.length < listed.length"
            :key="limit"
            v-intersect="{
              handler: more,
              options: { rootMargin: '0px 0px 480px' },
            }"
            class="proxies__more"
          />
        </template>
      </section>
    </template>
  </div>
</template>

<style scoped>
.proxies__row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.proxies__label {
  min-width: 40px;
}
.proxies__group-filter,
.proxies__source,
.proxies__sort {
  max-width: 220px;
  min-width: 160px;
}
.proxies__group-selection {
  min-width: 0;
  max-width: 100%;
}
.proxies__group-extra {
  display: inline-flex;
  align-items: center;
  height: 20px;
  padding: 0 6px;
  border-radius: 999px;
  background: rgb(var(--v-theme-secondary-container));
  color: rgb(var(--v-theme-on-secondary-container));
  flex-shrink: 0;
}
.proxies__filter-check {
  pointer-events: none;
}
.proxies {
  padding-bottom: 96px;
}
.proxies__toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-bottom: 24px;
}
.proxies__search {
  flex: 1 1 280px;
  max-width: 480px;
}
.proxies__cards {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 12px;
}
.proxies--expanded .proxies__cards {
  grid-template-columns: repeat(auto-fill, minmax(240px, 1fr));
}
.proxies__more {
  height: 1px;
}
.proxies__batch {
  display: flex;
  align-items: center;
  gap: 8px;
  white-space: nowrap;
  overflow-x: auto;
  min-height: 48px;
}
.proxies__batch > * {
  flex-shrink: 0;
}
.proxies__batch :deep(.v-selection-control) {
  flex: 0 0 48px;
}
.proxies :deep(.v-btn) {
  min-height: 48px;
}
.proxies :deep(.v-chip--link) {
  min-height: 48px;
}
.proxies :deep(.node-menu),
.proxies :deep(.subscription-card__menu) {
  min-height: 40px;
}
.proxies__disabled-notice {
  border: 1px dashed rgb(var(--v-theme-outline-variant));
}
.proxies__disabled-notice :deep(.v-btn) {
  min-height: 32px;
}
</style>
