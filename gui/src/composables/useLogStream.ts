// The core's log as a growing list of lines: GET /logger from a byte
// offset every few seconds, a half line kept until its rest arrives,
// the level and source of each line read off its text. Scope-bound:
// the timer stops with the component.
import {
  computed,
  getCurrentScope,
  onScopeDispose,
  ref,
  shallowRef,
  watch,
} from "vue";
import { getLogger } from "@/api";
import { usePageVisible } from "./usePageVisible";

export interface LogLine {
  id: number;
  text: string;
  level: string;
  source: string;
}

const utf8Encoder = new TextEncoder();

function detectLevelFromLower(lower: string): string {
  if (lower.includes("[e]") || lower.includes(" error ")) return "error";
  if (lower.includes("[w]") || lower.includes(" warn")) return "warn";
  if (lower.includes("[d]") || lower.includes(" debug")) return "debug";
  if (lower.includes("[t]") || lower.includes(" trace")) return "trace";
  if (lower.includes("[i]") || lower.includes(" info")) return "info";
  return "other";
}

export function detectLevel(text: string): string {
  return detectLevelFromLower(text.toLowerCase());
}

const sourcePattern =
  /\[([^\]]+\.go|[A-Za-z]+Service|[A-Za-z]+\.[A-Za-z]+)(?::\d+)?\]/;

/** detectSource reads the [file.go:123] or [SomeService] tag. */
export function detectSource(text: string): string {
  const m = sourcePattern.exec(text);
  return m ? m[1] : "other";
}

export function useLogStream(intervalSeconds = 5) {
  const maxLines = 20000;
  const pageVisible = usePageVisible();
  const lines = shallowRef<LogLine[]>([]);
  const version = ref(0);
  const sources = ref<string[]>([]);
  const sourceSet = new Set<string>();
  const interval = ref(intervalSeconds);
  let skip = 0;
  let nextId = 0;
  let endOfLine = true;
  let fetching = false;
  let active = false;
  let timer: ReturnType<typeof setInterval> | null = null;

  function noteSource(source: string) {
    if (source && !sourceSet.has(source)) {
      sourceSet.add(source);
      sources.value.push(source);
    }
  }

  /** append folds a chunk into the lines; the chunk may end mid-line. */
  function append(chunk: string) {
    if (!chunk) return;
    const parts = chunk.split("\n");
    const complete = chunk.endsWith("\n");
    if (complete) parts.pop();
    const list = lines.value.slice();
    if (!endOfLine && list.length) {
      const prev = list[list.length - 1];
      const text = prev.text + (parts.shift() ?? "");
      const source = detectSource(text);
      noteSource(source);
      list[list.length - 1] = {
        id: prev.id,
        text,
        level: detectLevel(text),
        source,
      };
    }
    for (let i = 0; i < parts.length; i++) {
      const text = parts[i];
      const source = detectSource(text);
      noteSource(source);
      list.push({
        id: nextId++,
        text,
        level: detectLevel(text),
        source,
      });
    }
    // a page left open for days must not keep every line ever streamed
    if (list.length > maxLines) {
      list.splice(0, list.length - maxLines);
    }
    lines.value = list;
    version.value++;
    endOfLine = complete;
    // the offset is in bytes, the text in characters
    skip += utf8Encoder.encode(chunk).byteLength;
  }

  async function fetch(): Promise<void> {
    if (fetching) return;
    fetching = true;
    try {
      append(await getLogger({ skip }));
    } catch {
      // the next tick tries again
    } finally {
      fetching = false;
    }
  }

  function clearTimer() {
    if (timer) clearInterval(timer);
    timer = null;
  }
  function scheduleTimer() {
    clearTimer();
    if (!active || !pageVisible.value) return;
    timer = setInterval(fetch, interval.value * 1000);
  }
  function start() {
    active = true;
    scheduleTimer();
  }
  function stop() {
    active = false;
    clearTimer();
  }
  watch(interval, () => {
    if (active) scheduleTimer();
  });
  watch(pageVisible, (visible) => {
    if (!active) return;
    if (!visible) {
      clearTimer();
    } else {
      void fetch();
      scheduleTimer();
    }
  });
  if (getCurrentScope()) onScopeDispose(stop);

  return {
    lines,
    version,
    sources,
    interval,
    fetch,
    start,
    stop,
    append,
    count: computed(() => lines.value.length),
  };
}
