<script setup lang="ts">
import { computed } from "vue";
import { useI18n } from "vue-i18n";
defineOptions({ name: "NodeLatency" });
const props = defineProps<{ latency: string }>();
const { t } = useI18n();
const testing = computed(() => props.latency === t("latency.testing"));
const color = computed(() => {
  const text = props.latency.trim();
  if (!text || text === "—" || testing.value) return "text-on-surface-variant";
  const match = /^(\d+(?:\.\d+)?)\s*ms$/i.exec(text);
  if (!match) return "text-error";
  const value = Number(match[1]);
  return value < 200
    ? "text-primary"
    : value < 500
      ? "text-tertiary"
      : "text-error";
});
</script>
<template>
  <span
    class="node-latency md3-label-large"
    :class="color"
    dir="ltr"
    :title="latency && !testing && latency !== '—' ? latency : undefined"
  >
    <v-progress-circular
      v-if="testing"
      indeterminate
      size="16"
      width="2"
      :aria-label="t('latency.testing')"
    />
    <template v-else>{{ latency || "—" }}</template>
  </span>
</template>
<style scoped>
.node-latency {
  display: inline-block;
  flex-shrink: 0;
  max-width: 140px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  vertical-align: middle;
}
</style>
