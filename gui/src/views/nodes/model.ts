// Shared node state and backend operations for the dashboard and proxies page.
import {
  computed,
  getCurrentScope,
  onScopeDispose,
  ref,
  shallowRef,
} from "vue";
import dayjs from "dayjs";
import { getNodeLatency, getTouch, putOutboundConnections } from "@/api";
import type {
  Touch,
  TouchResponse,
  TouchServer,
  TouchSubscription,
  Which,
} from "@/api/types";
import { openLoading } from "@/composables/useLoading";
import { useAppStore, type Running } from "@/stores/app";

export type Row = TouchServer;
/** what a table row may be: a server, a subscription's server, or a subscription */
export type Selectable = TouchServer | TouchSubscription;
export function runningOf(running: boolean, networkPaused: boolean): Running {
  if (networkPaused) return "paused";
  return running ? "running" : "stopped";
}

/** whichOf addresses a row the way the backend does. */
export function whichOf(row: Selectable): Which {
  return row._type === "subscriptionServer"
    ? { _type: row._type, id: row.id, sub: (row as Row).sub }
    : { _type: row._type, id: row.id };
}

export function sameWhich(a: Which, b: Which): boolean {
  return (
    a._type === b._type &&
    a.id === b.id &&
    (a._type !== "subscriptionServer" || a.sub === b.sub)
  );
}

/** whichKey is equal for two Whiches exactly when sameWhich holds, so it can key a Set or Map. */
export function whichKey(w: Which): string {
  return `${w._type}|${w.id}|${w._type === "subscriptionServer" ? w.sub : ""}`;
}

/** rowWhichKey computes whichKey(whichOf(row)) without allocating an intermediate Which object. */
export function rowWhichKey(row: Row): string {
  return `${row._type}|${row.id}|${row._type === "subscriptionServer" ? row.sub : ""}`;
}

/** rowKey identifies a row across refreshes: a subscription update reorders nodes and reuses ids, so the key is what the row points at. */
export function rowKey(row: Selectable): string {
  if (row._type === "subscription")
    return `subscription|${row.id}|${row.address}`;
  const r = row as Row;
  return `${r._type}|${r.sub ?? -1}|${r.address}|${r.name}|${r.net}`;
}

const latencyOf = (row: Row) => parseInt(row.pingLatency);

/** compareLatency sorts measured rows by latency and puts the rest (untested, testing, failed) last, whatever the direction; those compare equal, so a stable sort keeps their order. */
export function compareLatency(a: Row, b: Row, asc = true): number {
  const x = latencyOf(a);
  const y = latencyOf(b);
  if (isNaN(x) || isNaN(y)) return Number(isNaN(x)) - Number(isNaN(y));
  return asc ? x - y : y - x;
}

/** latencyFailed holds when the last test finished without a time: TIMEOUT or another error the backend returned. */
export function latencyFailed(row: Row, testing: string): boolean {
  return (
    !!row.pingLatency && row.pingLatency !== testing && isNaN(latencyOf(row))
  );
}

/** compareConnection puts connected rows first, then by latency. */
export function compareConnection(a: Row, b: Row, asc = true): number {
  if (a.connected && !b.connected) return -1;
  if (!a.connected && b.connected) return 1;
  return compareLatency(a, b, asc);
}

const rowSearchCache = new WeakMap<Row, string>();
function rowSearchText(row: Row): string {
  let cached = rowSearchCache.get(row);
  if (cached === undefined) {
    cached = `${row.name}\0${row.address}\0${row.net}`.toLowerCase();
    rowSearchCache.set(row, cached);
  }
  return cached;
}

export function filterRows(rows: Row[], query: string): Row[] {
  const search = query.trim().toLowerCase();
  if (!search) return rows;
  return rows.filter((row) => rowSearchText(row).includes(search));
}

export function useNodes() {
  const store = useAppStore();
  // Shallow storage avoids wrapping thousands of TouchServer entries in deep reactive Proxies.
  const touch = shallowRef<Touch>({
    servers: [],
    subscriptions: [],
    connectedServer: [],
  });
  const ready = ref(false);
  // Bumped whenever testAll mutates row.pingLatency in place so shallowRef consumers update.
  const latencyVersion = ref(0);
  // a response that lands after the page is gone must not overwrite what the
  // next page has since written to the store
  const probes = new AbortController();
  if (getCurrentScope()) onScopeDispose(() => probes.abort());

  const connected = computed<Which[]>(() => touch.value.connectedServer ?? []);
  /** the groups each node is a member of, by whichKey: a long list asks for every row */
  const membership = computed(() => {
    const groups = new Map<string, Set<string>>();
    for (const c of connected.value) {
      const key = whichKey(c);
      if (!groups.has(key)) groups.set(key, new Set());
      groups.get(key)!.add(c.outbound ?? "proxy");
    }
    return groups;
  });
  /** the rows connected in the current outbound */
  const connectedRows = computed(() =>
    connected.value
      .filter((w) => (w.outbound ?? "proxy") === store.outboundName)
      .map((w) => ({ which: w, row: locate(touch.value, w) }))
      .filter((x): x is { which: Which; row: Row } => x.row !== null),
  );
  function apply(res: TouchResponse) {
    if (probes.signal.aborted) return;
    store.syncOutboundState(res);
    const next = res.touch;
    const tz = next.subscriptions.length ? dayjs.tz.guess() : "";
    for (let i = 0; i < next.subscriptions.length; i++) {
      const s = next.subscriptions[i];
      s.status = dayjs(s.status).tz(tz).format("YYYY-MM-DD HH:mm:ss");
      for (let j = 0; j < s.servers.length; j++) {
        s.servers[j].sub = i;
      }
    }
    touch.value = next;
    latencyVersion.value++;
    store.setRunning(
      runningOf(res.running, !!res.networkPaused),
      !!res.networkPaused,
    );
    store.connectedServer = next.connectedServer ?? [];
  }

  let syncInFlight: Promise<void> | null = null;
  /** sync reloads the touch; the socket's open and every mutation call it. */
  async function sync(): Promise<void> {
    if (!syncInFlight) {
      syncInFlight = (async () => {
        apply(await getTouch());
        ready.value = true;
      })().finally(() => {
        syncInFlight = null;
      });
    }
    await syncInFlight;
  }

  function inGroup(row: Row, group: string): boolean {
    return membership.value.get(rowWhichKey(row))?.has(group) ?? false;
  }

  /** toggleGroup adds the row to the group's members, or removes it. */
  async function toggleGroup(row: Row, group: string): Promise<void> {
    const w = whichOf(row);
    const members = connected.value
      .filter((c) => (c.outbound ?? "proxy") === group)
      .map((c) => ({
        id: c.id,
        _type: c._type,
        sub: c._type === "subscriptionServer" ? c.sub : 0,
        outbound: group,
      }));
    const next = inGroup(row, group)
      ? members.filter((m) => !sameWhich(m, w))
      : members.concat([
          { id: w.id, _type: w._type, sub: w.sub ?? 0, outbound: group },
        ]);
    const loading = openLoading();
    try {
      apply(await putOutboundConnections({ outbound: group, touches: next }));
    } finally {
      loading.close();
    }
  }

  async function testAll(rows: Row[], testingText: string): Promise<void> {
    const whiches = rows.map(
      (r) => ({ ...whichOf(r), sub: r.sub ?? null }) as Which,
    );
    const previous = rows.map((r) => r.pingLatency);
    for (let i = 0; i < rows.length; i++) rows[i].pingLatency = testingText;
    latencyVersion.value++;
    try {
      const res = await getNodeLatency(whiches, probes.signal);
      if (probes.signal.aborted) return;
      for (const w of res.whiches) {
        const row = locate(touch.value, w);
        if (row) row.pingLatency = w.pingLatency ?? "";
      }
    } catch (err) {
      if (probes.signal.aborted) return;
      for (let i = 0; i < rows.length; i++) rows[i].pingLatency = "";
      throw err;
    } finally {
      for (let i = 0; i < rows.length; i++) {
        if (rows[i].pingLatency === testingText) {
          rows[i].pingLatency = previous[i] ?? "";
        }
      }
      latencyVersion.value++;
    }
  }

  return {
    touch,
    ready,
    latencyVersion,
    connectedRows,
    membership,
    sync,
    inGroup,
    toggleGroup,
    testAll,
    apply,
  };
}

/** locate finds the row a Which points at, ignoring disabled subscriptions. */
export function locate(touch: Touch, which: Which): Row | null {
  if (which._type === "server") return touch.servers[which.id - 1] ?? null;
  if (which._type === "subscriptionServer") {
    const sub = touch.subscriptions[which.sub ?? -1];
    if (!sub || sub.disabled) return null;
    return sub.servers[which.id - 1] ?? null;
  }
  return null;
}
