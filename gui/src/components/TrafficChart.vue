<script setup lang="ts">
// The traffic plot: the download rate as a filled area and the upload
// rate as a line, both smoothed through the midpoints of the samples and
// sharing one scale that uses the top 70 % of the plot. Drawn as one SVG
// so the path can transition when the next sample shifts everything left.
import { computed } from "vue";
import { useI18n } from "vue-i18n";

const props = defineProps<{ down: number[]; up: number[] }>();
const { t } = useI18n();
const width = 100;
const height = 40;
const plot = height * 0.7;

const max = computed(() => {
  let m = 1;
  for (let i = 0; i < props.down.length; i++) {
    if (props.down[i] > m) m = props.down[i];
  }
  for (let i = 0; i < props.up.length; i++) {
    if (props.up[i] > m) m = props.up[i];
  }
  return m;
});

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

/** curve joins the samples with quadratic curves through their midpoints without intermediate tuple arrays */
function curve(series: number[], scaleMax: number): string {
  const n = series.length;
  if (n < 2) return "";
  const step = width / (n - 1);
  const yAt = (i: number) => round2(height - (series[i] / scaleMax) * plot);
  let d = `M0,${yAt(0)}`;
  let cx = step;
  let cy = yAt(1);
  for (let i = 1; i < n - 1; i++) {
    const nx = (i + 1) * step;
    const ny = yAt(i + 1);
    const mx = round2((cx + nx) / 2);
    const my = round2((cy + ny) / 2);
    d += ` Q${round2(cx)},${cy} ${mx},${my}`;
    cx = nx;
    cy = ny;
  }
  return `${d} L${round2((n - 1) * step)},${yAt(n - 1)}`;
}
const downLine = computed(() => curve(props.down, max.value));
const downArea = computed(() =>
  downLine.value ? `${downLine.value} L${width},${height} L0,${height} Z` : "",
);
const upLine = computed(() => curve(props.up, max.value));
</script>

<template>
  <svg
    :viewBox="`0 0 ${width} ${height}`"
    preserveAspectRatio="none"
    class="traffic-chart"
    role="img"
    :aria-label="`${t('traffic.download')} / ${t('traffic.upload')}`"
  >
    <defs>
      <linearGradient id="traffic-down-fill" x1="0" y1="0" x2="0" y2="1">
        <stop
          offset="0"
          stop-color="rgb(var(--v-theme-primary))"
          stop-opacity="0.38"
        />
        <stop
          offset="1"
          stop-color="rgb(var(--v-theme-primary))"
          stop-opacity="0.08"
        />
      </linearGradient>
    </defs>
    <path
      :d="downArea"
      fill="url(#traffic-down-fill)"
      class="traffic-chart__path"
    />
    <path
      :d="downLine"
      fill="none"
      stroke="rgb(var(--v-theme-primary))"
      stroke-width="2"
      vector-effect="non-scaling-stroke"
      stroke-linejoin="round"
      class="traffic-chart__path traffic-chart__down"
    />
    <path
      :d="upLine"
      fill="none"
      stroke="rgb(var(--v-theme-tertiary))"
      stroke-width="1.5"
      vector-effect="non-scaling-stroke"
      stroke-linejoin="round"
      class="traffic-chart__path traffic-chart__up"
    />
  </svg>
</template>

<style scoped>
.traffic-chart {
  display: block;
  width: 100%;
  height: 100%;
  overflow: visible;
}
/* the next sample slides the curves left where the browser can animate d */
.traffic-chart__path {
  transition: d 300ms cubic-bezier(0.2, 0, 0, 1);
}
</style>
