<script lang="ts">
const PILL_GAP = 4;
const PILL_PADDING = 16;
const PILL_DOT_WIDTH = 11; // 6px dot + 5px gap
const PILL_MAX_WIDTH = 116;
const MORE_PADDING = 14;
const SAFETY_MARGIN = 4;

let measureCtx: CanvasRenderingContext2D | null | undefined;
const textWidthCache = new Map<string, number>();

function measureLabelWidth(text: string): number {
  const cached = textWidthCache.get(text);
  if (cached !== undefined) return cached;
  let width: number;
  if (measureCtx === undefined && typeof document !== "undefined") {
    try {
      const canvas = document.createElement("canvas");
      measureCtx = canvas.getContext("2d");
      if (measureCtx) {
        measureCtx.font =
          '500 11px "Red Hat Text", -apple-system, BlinkMacSystemFont, sans-serif';
      }
    } catch {
      measureCtx = null;
    }
  }
  if (measureCtx) {
    // Include 0.5px letter-spacing from md3-label-small.
    width = Math.ceil(measureCtx.measureText(text).width + text.length * 0.5);
  } else {
    // Fallback heuristic for non-canvas test environments (e.g. happy-dom).
    let est = 0;
    for (const ch of text) est += ch.charCodeAt(0) > 0x7f ? 11.5 : 7.2;
    width = Math.ceil(est);
  }
  if (textWidthCache.size > 512) textWidthCache.clear();
  textWidthCache.set(text, width);
  return width;
}

export function fitVisibleCount(
  labels: string[],
  hasDot: boolean[],
  availableWidth: number,
  cap?: number,
): number {
  const total = labels.length;
  if (total === 0) return 0;
  const maxAllowed = cap !== undefined ? Math.min(total, cap) : total;
  if (availableWidth <= 0) return Math.min(total, cap ?? 2);

  const widths = labels.map((label, i) =>
    Math.min(
      PILL_MAX_WIDTH,
      measureLabelWidth(label) +
        PILL_PADDING +
        (hasDot[i] ? PILL_DOT_WIDTH : 0),
    ),
  );

  // If every group fits without needing a "+N" button, show them all.
  const allWidth =
    widths.reduce((sum, w) => sum + w, 0) + (total - 1) * PILL_GAP;
  if (total <= maxAllowed && allWidth + SAFETY_MARGIN <= availableWidth) {
    return total;
  }

  // Otherwise fit as many pills as possible alongside the "+N" overflow pill.
  let used = 0;
  let count = 0;
  const limit = Math.min(maxAllowed, total - 1);
  for (let i = 0; i < limit; i++) {
    const nextUsed = used + (i > 0 ? PILL_GAP : 0) + widths[i];
    const moreWidth =
      MORE_PADDING + measureLabelWidth(`+${total - (i + 1)}`) + SAFETY_MARGIN;
    if (nextUsed + PILL_GAP + moreWidth <= availableWidth) {
      used = nextUsed;
      count = i + 1;
    } else {
      break;
    }
  }
  return Math.max(1, count);
}
</script>

<script setup lang="ts">
// Node proxy group membership pills with active-group-first ordering,
// Material 3 borderless tonal hierarchy, and space-aware "+N" overflow menu.
import { computed } from "vue";
import { useI18n } from "vue-i18n";

defineOptions({ name: "NodeGroups" });
const props = defineProps<{
  /** proxy groups this node belongs to, in backend order */
  groups: string[];
  /** persisted active default proxy group */
  activeOutbound: string;
  /** runtime effective proxy group (may differ on empty-group fallback) */
  effectiveOutbound: string;
  /** true only while the core is actively running */
  running: boolean;
  /** true only when this node is the definite single/pinned egress node of the effective group */
  egress: boolean;
  /** available horizontal budget in px; when set, fits as many pills as space permits */
  availableWidth?: number;
  /** optional hard cap (or fallback count when availableWidth is omitted) */
  maxVisible?: number;
}>();

const { t } = useI18n();

const resolvedEffective = computed(
  () => props.effectiveOutbound || props.activeOutbound,
);
const isFallbackMode = computed(
  () =>
    !!props.effectiveOutbound &&
    props.effectiveOutbound !== props.activeOutbound,
);

const ordered = computed(() => {
  if (props.groups.length <= 1) return props.groups;
  const active = props.activeOutbound;
  const effective = resolvedEffective.value;
  return [...props.groups].sort((a, b) => {
    const rank = (g: string) => (g === active ? 0 : g === effective ? 1 : 2);
    return rank(a) - rank(b);
  });
});

function pillTier(group: string): "active" | "fallback" | "neutral" {
  if (group === props.activeOutbound && !isFallbackMode.value) return "active";
  if (isFallbackMode.value && group === props.effectiveOutbound)
    return "fallback";
  return "neutral";
}

function showEgressDot(group: string): boolean {
  return props.running && props.egress && group === resolvedEffective.value;
}

const visibleCount = computed(() => {
  const list = ordered.value;
  if (!list.length) return 0;
  if (props.availableWidth && props.availableWidth > 0) {
    return fitVisibleCount(
      list.map((g) => g.toUpperCase()),
      list.map((g) => showEgressDot(g)),
      props.availableWidth,
      props.maxVisible,
    );
  }
  return Math.min(list.length, props.maxVisible ?? 2);
});

const visible = computed(() => ordered.value.slice(0, visibleCount.value));
const hidden = computed(() => ordered.value.slice(visibleCount.value));

function pillTitle(group: string): string {
  const label = group.toUpperCase();
  if (showEgressDot(group)) return `${label} · ${t("dashboard.inUse")}`;
  if (props.running && pillTier(group) === "active")
    return `${label} · ${t("proxies.inUse")}`;
  if (props.running && pillTier(group) === "fallback")
    return `${label} · ${t("outbound.fallbackShort")}`;
  return label;
}
</script>

<template>
  <div
    v-if="ordered.length"
    class="node-groups"
    :aria-label="t('common.proxyGroups')"
  >
    <span
      v-for="group in visible"
      :key="group"
      class="node-groups__pill md3-label-small"
      :class="`node-groups__pill--${pillTier(group)}`"
      :title="pillTitle(group)"
      dir="ltr"
    >
      <span
        v-if="showEgressDot(group)"
        class="node-groups__dot"
        :class="`node-groups__dot--${pillTier(group)}`"
        aria-hidden="true"
      />
      <span class="node-groups__name">{{ group.toUpperCase() }}</span>
    </span>
    <v-menu
      v-if="hidden.length"
      open-on-hover
      open-on-click
      :open-delay="150"
      :close-delay="120"
      location="bottom end"
    >
      <template #activator="{ props: menu }">
        <button
          v-bind="menu"
          type="button"
          class="node-groups__more md3-label-small"
          :aria-label="t('proxies.moreGroups', { n: hidden.length })"
          @click.stop
        >
          +{{ hidden.length }}
        </button>
      </template>
      <v-list density="compact" min-width="200">
        <v-list-subheader>{{
          t("proxies.memberOfGroups", ordered.length)
        }}</v-list-subheader>
        <v-list-item
          v-for="group in ordered"
          :key="group"
          :title="group.toUpperCase()"
        >
          <template #append>
            <v-chip
              v-if="showEgressDot(group)"
              size="x-small"
              variant="tonal"
              :color="pillTier(group) === 'fallback' ? 'tertiary' : 'primary'"
            >
              {{ t("dashboard.inUse") }}
            </v-chip>
            <v-chip
              v-else-if="running && pillTier(group) === 'active'"
              size="x-small"
              variant="tonal"
              color="primary"
            >
              {{ t("proxies.inUse") }}
            </v-chip>
            <v-chip
              v-else-if="running && pillTier(group) === 'fallback'"
              size="x-small"
              variant="tonal"
              color="tertiary"
            >
              {{ t("outbound.fallbackShort") }}
            </v-chip>
          </template>
        </v-list-item>
      </v-list>
    </v-menu>
  </div>
</template>

<style scoped>
.node-groups {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  min-width: 0;
  max-width: 100%;
}
.node-groups__pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 22px;
  padding: 0 8px;
  border-radius: 999px;
  max-width: 116px;
  white-space: nowrap;
  flex-shrink: 0;
}
.node-groups__pill--active {
  background: rgb(var(--v-theme-primary-container));
  color: rgb(var(--v-theme-on-primary-container));
}
.node-groups__pill--fallback {
  background: rgb(var(--v-theme-tertiary-container));
  color: rgb(var(--v-theme-on-tertiary-container));
}
.node-groups__pill--neutral {
  background: rgb(var(--v-theme-surface-container-high));
  color: rgb(var(--v-theme-on-surface-variant));
}
.node-groups__name {
  overflow: hidden;
  text-overflow: ellipsis;
}
.node-groups__dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  flex-shrink: 0;
}
.node-groups__dot--active,
.node-groups__dot--neutral {
  background: rgb(var(--v-theme-primary));
}
.node-groups__dot--fallback {
  background: rgb(var(--v-theme-tertiary));
}
.node-groups__more {
  position: relative;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  height: 22px;
  padding: 0 7px;
  border: 0;
  border-radius: 999px;
  background: rgb(var(--v-theme-secondary-container));
  color: rgb(var(--v-theme-on-secondary-container));
  cursor: pointer;
  flex-shrink: 0;
}
.node-groups__more::after {
  content: "";
  position: absolute;
  inset: -6px;
}
.node-groups__more:focus-visible {
  outline: 2px solid rgb(var(--v-theme-primary));
  outline-offset: 2px;
}
</style>
