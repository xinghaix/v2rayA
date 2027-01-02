import { computed, ref, shallowRef, triggerRef } from "vue";
import type { TrafficMessage } from "@/api/types";

const capacity = 30;

/** createTraffic retains the last thirty one-second traffic frames, oldest sample first. */
export function createTraffic() {
  const up = ref(0);
  const down = ref(0);
  const upTotal = ref(0);
  const downTotal = ref(0);
  const upSamples = shallowRef<number[]>([]);
  const downSamples = shallowRef<number[]>([]);
  let next = 0;
  let hasNonZeroSample = false;

  // oldest first, padded with zeros to the window so the chart is a flat
  // line before the first frame and keeps one time scale as frames come in
  const ordered = (samples: number[]) => {
    const out = new Array<number>(capacity);
    const pad = capacity - samples.length;
    for (let i = 0; i < pad; i++) out[i] = 0;
    const len = samples.length;
    for (let i = 0; i < len; i++) {
      out[pad + i] = samples[(next + i) % len];
    }
    return out;
  };
  const upSeries = computed(() => ordered(upSamples.value));
  const downSeries = computed(() => ordered(downSamples.value));

  function feed({ body }: TrafficMessage) {
    const isZero = body.up === 0 && body.down === 0;
    if (
      isZero &&
      !hasNonZeroSample &&
      up.value === 0 &&
      down.value === 0 &&
      upTotal.value === body.upTotal &&
      downTotal.value === body.downTotal
    ) {
      return;
    }
    up.value = body.up;
    down.value = body.down;
    upTotal.value = body.upTotal;
    downTotal.value = body.downTotal;
    upSamples.value[next] = body.up;
    downSamples.value[next] = body.down;
    next = (next + 1) % capacity;
    if (!isZero) {
      hasNonZeroSample = true;
    } else if (hasNonZeroSample) {
      let anyNonZero = false;
      const len = upSamples.value.length;
      for (let i = 0; i < len; i++) {
        if (upSamples.value[i] !== 0 || downSamples.value[i] !== 0) {
          anyNonZero = true;
          break;
        }
      }
      hasNonZeroSample = anyNonZero;
    }
    triggerRef(upSamples);
    triggerRef(downSamples);
  }

  function reset() {
    next = 0;
    hasNonZeroSample = false;
    up.value = down.value = upTotal.value = downTotal.value = 0;
    upSamples.value = [];
    downSamples.value = [];
  }

  return { feed, reset, up, down, upTotal, downTotal, upSeries, downSeries };
}

// One stream for the page: the shell feeds it from the message socket
// and resets it with the session; the dashboard reads it.
const shared = createTraffic();

export function useTraffic() {
  return shared;
}
