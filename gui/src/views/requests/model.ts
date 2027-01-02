// State, incremental polling, filtering, formatting, and privacy-redacting
// export helpers for the Requests & Proxy Chain Inspector view.
import { computed, onScopeDispose, ref, shallowRef, watch } from "vue";
import {
  deleteRequests,
  getRequests,
  postCloseRequests,
  putRequestsConfig,
} from "@/api";
import type {
  RequestConfigPatch,
  RequestRecord,
  RequestState,
} from "@/api/types";
import { usePageVisible } from "@/composables/usePageVisible";
import { useAppStore } from "@/stores/app";

export const DEFAULT_REQUEST_STATE: RequestState = {
  enabled: false,
  capacity: 1000,
  maxActive: 2000,
  includeDns: true,
  preciseTraffic: true,
  idleTimeoutSec: 1800,
  activeCount: 0,
  totalCount: 0,
  evictedCount: 0,
  latestSeq: 0,
  estMemoryBytes: 0,
};

export type RequestSort = "time" | "latency" | "traffic";

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB"];
  let value = bytes;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx++;
  }
  return idx === 0 ? `${Math.round(value)} B` : `${value.toFixed(1)} ${units[idx]}`;
}

export function formatMs(ms?: number | null): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return "—";
  if (ms < 1) return `${ms.toFixed(1)} ms`;
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

export function formatTime(tsMs: number): string {
  if (!tsMs) return "";
  const d = new Date(tsMs);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function formatFullTime(tsMs: number): string {
  if (!tsMs) return "";
  const d = new Date(tsMs);
  const pad = (n: number, w = 2) => String(n).padStart(w, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
}

export function targetAddress(rec: RequestRecord): string {
  if (!rec.host) return rec.originalTarget || "";
  if (rec.kind === "dns") return rec.host;
  const host = rec.host.includes(":") && !rec.host.startsWith("[") ? `[${rec.host}]` : rec.host;
  return rec.port > 0 ? `${host}:${rec.port}` : host;
}

export function protocolBadge(rec: RequestRecord): string {
  if (rec.kind === "http" && rec.method) return rec.method;
  if (rec.kind === "dns") return rec.method ? `DNS ${rec.method}` : "DNS";
  return rec.protocol || rec.network || "TCP";
}

export function statusOutcomeText(rec: RequestRecord): string {
  if (rec.kind === "http" && rec.httpStatus && rec.httpStatus > 0) {
    return String(rec.httpStatus);
  }
  if (rec.kind === "dns" && rec.dnsRcode) {
    return rec.dnsRcode;
  }
  return "";
}

export function statusOutcomeColor(rec: RequestRecord): string {
  if (rec.status === "error") return "error";
  if (rec.status === "blocked") return "secondary";
  if (rec.kind === "http" && rec.httpStatus) {
    if (rec.httpStatus >= 500) return "error";
    if (rec.httpStatus >= 400) return "warning";
    if (rec.httpStatus >= 300) return "info";
    if (rec.httpStatus >= 200) return "success";
  }
  if (rec.kind === "dns" && rec.dnsRcode) {
    if (rec.dnsRcode === "CACHE") return "info";
    if (rec.dnsRcode === "NOERROR") return "success";
    if (rec.dnsRcode === "REFUSED") return "secondary";
    return "warning";
  }
  if (rec.status === "active") return "primary";
  return "success";
}

export function buildRoutingASnippet(rec: RequestRecord): string {
  const host = (rec.host || "").trim();
  if (!host) return "";
  const isIp =
    /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.includes(":");
  const out =
    rec.group && rec.group !== "DNS" && rec.group !== "direct" && rec.group !== "block"
      ? rec.group
      : "proxy";
  if (isIp) return `ip(${host}) -> ${out}`;
  return `domain(suffix:${host}) -> ${out}`;
}

const SENSITIVE_QUERY_RE =
  /([?&](?:token|key|api_?key|secret|auth|authorization|password|passwd|pwd|sig|signature|session|sid|cookie|access_token|refresh_token)=)([^&#]*)/gi;

export function redactPath(path: string | undefined, enabled: boolean): string {
  if (!path) return "";
  if (!enabled) return path;
  return path.replace(SENSITIVE_QUERY_RE, "$1[REDACTED]");
}

export function redactSourceAddr(addr: string | undefined, enabled: boolean): string {
  if (!addr) return "";
  if (!enabled) return addr;
  // IPv4:port or bare IPv4 -> keep /24 prefix only.
  const v4 = addr.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}(:\d+)?$/);
  if (v4) return `${v4[1]}.x`;
  // IPv6 -> mask lower segments.
  if (addr.includes(":")) return "[redacted-ipv6]";
  return "[redacted]";
}

export interface ExportOptions {
  redactQuery: boolean;
  redactIp: boolean;
}

function sanitizeForExport(rec: RequestRecord, opts: ExportOptions) {
  return {
    id: rec.id,
    time: new Date(rec.timestampMs).toISOString(),
    kind: rec.kind,
    network: rec.network,
    protocol: rec.protocol,
    method: rec.method || "",
    host: rec.host,
    port: rec.port,
    path: redactPath(rec.path, opts.redactQuery),
    originalTarget: rec.originalTarget || "",
    sniffed: !!rec.sniffed,
    status: rec.status,
    httpStatus: rec.httpStatus || 0,
    dnsRcode: rec.dnsRcode || "",
    ttfbMs: rec.ttfbMs ?? null,
    durationMs: rec.durationMs,
    upBytes: rec.upBytes,
    downBytes: rec.downBytes,
    inboundTag: rec.inboundTag,
    sourceAddr: redactSourceAddr(rec.sourceAddr, opts.redactIp),
    ruleTag: rec.ruleTag || "",
    ruleDesc: rec.ruleDesc || "",
    group: rec.group || "",
    strategy: rec.strategy || "",
    outboundTag: rec.outboundTag || "",
    effectiveNode: rec.effectiveNode || "",
    effectiveProto: rec.effectiveProto || "",
    chain: (rec.chain ?? []).map((h) => ({
      tag: h.tag,
      label: h.label,
      proto: h.proto || "",
      role: h.role,
      inferred: !!h.inferred,
    })),
    resolved: rec.resolved || "",
    fallbackNote: rec.fallbackNote || "",
    error: rec.error || "",
  };
}

export function buildExportJson(
  records: RequestRecord[],
  opts: ExportOptions,
): string {
  return JSON.stringify(
    records.map((r) => sanitizeForExport(r, opts)),
    null,
    2,
  );
}

function csvCell(value: unknown): string {
  const s = value === null || value === undefined ? "" : String(value);
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

export function buildExportCsv(
  records: RequestRecord[],
  opts: ExportOptions,
): string {
  const headers = [
    "id",
    "time",
    "kind",
    "protocol",
    "method",
    "host",
    "port",
    "path",
    "status",
    "httpStatus",
    "dnsRcode",
    "ttfbMs",
    "durationMs",
    "upBytes",
    "downBytes",
    "inboundTag",
    "sourceAddr",
    "ruleDesc",
    "group",
    "strategy",
    "effectiveNode",
    "effectiveProto",
    "chain",
    "resolved",
    "fallbackNote",
    "error",
  ];
  const lines = [headers.join(",")];
  for (const raw of records) {
    const r = sanitizeForExport(raw, opts);
    const chainStr = r.chain
      .map((h) => (h.proto ? `${h.label}(${h.proto})` : h.label))
      .join(" -> ");
    lines.push(
      [
        r.id,
        r.time,
        r.kind,
        r.protocol,
        r.method,
        r.host,
        r.port,
        r.path,
        r.status,
        r.httpStatus || "",
        r.dnsRcode,
        r.ttfbMs ?? "",
        r.durationMs,
        r.upBytes,
        r.downBytes,
        r.inboundTag,
        r.sourceAddr,
        r.ruleDesc,
        r.group,
        r.strategy,
        r.effectiveNode,
        r.effectiveProto,
        chainStr,
        r.resolved,
        r.fallbackNote,
        r.error,
      ]
        .map(csvCell)
        .join(","),
    );
  }
  return "\uFEFF" + lines.join("\r\n") + "\r\n";
}

const requestSearchCache = new WeakMap<RequestRecord, string>();

export function requestSearchText(r: RequestRecord): string {
  let cached = requestSearchCache.get(r);
  if (cached === undefined) {
    cached = `${r.host}\0${r.path ?? ""}\0${r.ruleDesc ?? ""}\0${r.group ?? ""}\0${r.effectiveNode ?? ""}\0${r.inboundTag ?? ""}\0${r.sourceAddr ?? ""}\0${r.error ?? ""}`.toLowerCase();
    requestSearchCache.set(r, cached);
  }
  return cached;
}

function sameRequestState(a: RequestState, b: RequestState): boolean {
  return (
    a.enabled === b.enabled &&
    a.capacity === b.capacity &&
    a.maxActive === b.maxActive &&
    a.includeDns === b.includeDns &&
    a.preciseTraffic === b.preciseTraffic &&
    a.idleTimeoutSec === b.idleTimeoutSec &&
    a.activeCount === b.activeCount &&
    a.totalCount === b.totalCount &&
    a.evictedCount === b.evictedCount &&
    a.latestSeq === b.latestSeq &&
    a.estMemoryBytes === b.estMemoryBytes
  );
}

function compareRequestRecordsDesc(a: RequestRecord, b: RequestRecord): number {
  if (b.timestampMs !== a.timestampMs) return b.timestampMs - a.timestampMs;
  return b.id - a.id;
}

export function useRequestStream(pollIntervalMs = 1500) {
  const store = useAppStore();
  const pageVisible = usePageVisible();
  const running = ref(store.running === "running");
  const state = ref<RequestState>({ ...DEFAULT_REQUEST_STATE });
  const records = shallowRef<RequestRecord[]>([]);
  const paused = ref(false);
  const loading = ref(false);
  const toggling = ref(false);
  const error = ref("");

  let sinceSeq = 0;
  let inFlight = false;
  let fetchController: AbortController | null = null;
  let timer: ReturnType<typeof setInterval> | null = null;
  const indexById = new Map<number, number>();
  let lastGroups: string[] = [];

  function rebuildIndex(list: RequestRecord[]) {
    indexById.clear();
    for (let i = 0; i < list.length; i++) {
      indexById.set(list[i].id, i);
    }
  }

  function applyState(next: RequestState | undefined) {
    const resolved = next ?? { ...DEFAULT_REQUEST_STATE };
    if (!sameRequestState(state.value, resolved)) {
      state.value = resolved;
    }
  }

  function abortInFlight() {
    if (fetchController) {
      fetchController.abort();
      fetchController = null;
    }
  }

  function mergeRecords(
    incoming: RequestRecord[],
    fullSync: boolean,
    cap: number,
  ) {
    if (fullSync) {
      const next = incoming.slice(0, cap || incoming.length);
      rebuildIndex(next);
      records.value = next;
      return;
    }
    if (!incoming.length) return;
    const current = records.value;

    // Fast path: all updates target existing records with unchanged timestamps (O(incoming)).
    let allInPlace = true;
    for (let i = 0; i < incoming.length; i++) {
      const r = incoming[i];
      const idx = indexById.get(r.id);
      if (idx === undefined || current[idx].timestampMs !== r.timestampMs) {
        allInPlace = false;
        break;
      }
    }
    if (allInPlace) {
      const next = current.slice();
      for (let i = 0; i < incoming.length; i++) {
        const r = incoming[i];
        const idx = indexById.get(r.id)!;
        next[idx] = r;
      }
      records.value = next;
      return;
    }

    // Fast prepend path: existing records updated in place and new records are strictly newer than head.
    const head = current[0];
    const newlyAdded: RequestRecord[] = [];
    let canPrepend = true;
    for (let i = 0; i < incoming.length; i++) {
      const r = incoming[i];
      const idx = indexById.get(r.id);
      if (idx !== undefined) {
        if (current[idx].timestampMs !== r.timestampMs) {
          canPrepend = false;
          break;
        }
      } else if (head && compareRequestRecordsDesc(r, head) > 0) {
        canPrepend = false;
        break;
      } else {
        newlyAdded.push(r);
      }
    }
    if (canPrepend) {
      // Apply updates to existing entries first.
      for (let i = 0; i < incoming.length; i++) {
        const r = incoming[i];
        const idx = indexById.get(r.id);
        if (idx !== undefined) current[idx] = r;
      }
      if (newlyAdded.length > 1) {
        newlyAdded.sort(compareRequestRecordsDesc);
      }
      // Deduplicate any repeated IDs inside newlyAdded (keep latest occurrence).
      const dedupedNew: RequestRecord[] = [];
      const seenNew = new Set<number>();
      for (let i = 0; i < newlyAdded.length; i++) {
        const r = newlyAdded[i];
        if (seenNew.has(r.id)) continue;
        seenNew.add(r.id);
        dedupedNew.push(r);
      }
      const combined = dedupedNew.concat(current);
      if (cap > 0 && combined.length > cap) {
        combined.length = cap;
      }
      rebuildIndex(combined);
      records.value = combined;
      return;
    }

    // Fallback: out-of-order timestamps require a full deduplicated merge and sort.
    const byId = new Map<number, RequestRecord>();
    for (const r of current) byId.set(r.id, r);
    for (const r of incoming) byId.set(r.id, r);
    const merged = Array.from(byId.values()).sort(compareRequestRecordsDesc);
    if (cap > 0 && merged.length > cap) {
      merged.length = cap;
    }
    rebuildIndex(merged);
    records.value = merged;
  }

  async function fetchOnce(forceFull = false): Promise<void> {
    if (inFlight) return;
    inFlight = true;
    const controller = new AbortController();
    fetchController = controller;
    try {
      const res = await getRequests(
        { sinceSeq: forceFull ? 0 : sinceSeq },
        { signal: controller.signal },
      );
      if (controller.signal.aborted) return;
      running.value = res.running;
      applyState(res.state);
      error.value = "";
      if (!res.running || !state.value.enabled) {
        indexById.clear();
        records.value = [];
        sinceSeq = 0;
        stopTimer();
        return;
      }
      mergeRecords(
        res.records ?? [],
        res.fullSync || forceFull,
        state.value.capacity,
      );
      sinceSeq = state.value.latestSeq;
      ensureTimer();
    } catch (err) {
      if (controller.signal.aborted) return;
      error.value = err instanceof Error ? err.message : String(err);
    } finally {
      if (fetchController === controller) fetchController = null;
      inFlight = false;
    }
  }

  function ensureTimer() {
    if (
      timer ||
      paused.value ||
      !pageVisible.value ||
      !running.value ||
      !state.value.enabled
    ) {
      return;
    }
    timer = setInterval(() => {
      if (
        !paused.value &&
        pageVisible.value &&
        running.value &&
        state.value.enabled
      ) {
        void fetchOnce(false);
      }
    }, pollIntervalMs);
  }

  function stopTimer() {
    if (timer) {
      clearInterval(timer);
      timer = null;
    }
  }

  async function sync(): Promise<void> {
    loading.value = records.value.length === 0;
    try {
      await fetchOnce(true);
    } finally {
      loading.value = false;
    }
  }

  async function updateConfig(patch: RequestConfigPatch): Promise<boolean> {
    toggling.value = true;
    abortInFlight();
    try {
      const res = await putRequestsConfig(patch);
      running.value = res.running;
      applyState(res.state);
      error.value = "";
      if (!state.value.enabled) {
        indexById.clear();
        records.value = [];
        sinceSeq = 0;
        paused.value = false;
        stopTimer();
      } else {
        sinceSeq = 0;
        await fetchOnce(true);
      }
      return true;
    } catch (err) {
      error.value = err instanceof Error ? err.message : String(err);
      return false;
    } finally {
      toggling.value = false;
    }
  }

  async function clear(): Promise<boolean> {
    abortInFlight();
    try {
      const res = await deleteRequests();
      running.value = res.running;
      applyState(res.state);
      indexById.clear();
      sinceSeq = 0;
      await fetchOnce(true);
      return true;
    } catch (err) {
      error.value = err instanceof Error ? err.message : String(err);
      return false;
    }
  }

  async function closeConnection(id: number): Promise<number> {
    const res = await postCloseRequests({ id });
    await fetchOnce(false);
    return res.closed;
  }

  async function closeAllActive(): Promise<number> {
    const res = await postCloseRequests({ all: true });
    await fetchOnce(false);
    return res.closed;
  }

  watch(paused, (isPaused) => {
    if (isPaused) {
      stopTimer();
    } else if (pageVisible.value && running.value && state.value.enabled) {
      void fetchOnce(false);
      ensureTimer();
    }
  });

  watch(pageVisible, (visible) => {
    if (!visible) {
      stopTimer();
    } else if (!paused.value && running.value && state.value.enabled) {
      void fetchOnce(false);
      ensureTimer();
    }
  });

  watch(
    () => store.running,
    (next) => {
      if (next !== "running") {
        abortInFlight();
        running.value = false;
        applyState({ ...DEFAULT_REQUEST_STATE });
        indexById.clear();
        records.value = [];
        sinceSeq = 0;
        stopTimer();
      } else {
        void sync();
      }
    },
  );

  onScopeDispose(() => {
    stopTimer();
    abortInFlight();
  });

  const groups = computed(() => {
    const set = new Set<string>();
    const list = records.value;
    for (let i = 0; i < list.length; i++) {
      const g = list[i].group;
      if (g) set.add(g);
    }
    const next = Array.from(set).sort((a, b) => a.localeCompare(b));
    if (
      next.length === lastGroups.length &&
      next.every((g, i) => g === lastGroups[i])
    ) {
      return lastGroups;
    }
    lastGroups = next;
    return next;
  });

  return {
    running,
    state,
    records,
    groups,
    paused,
    loading,
    toggling,
    error,
    sync,
    updateConfig,
    clear,
    closeConnection,
    closeAllActive,
  };
}
