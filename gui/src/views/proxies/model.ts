import {
  computed,
  defineAsyncComponent,
  getCurrentScope,
  onScopeDispose,
  ref,
  watch,
} from "vue";
import { useI18n } from "vue-i18n";
import {
  deleteTouch,
  getSharingAddress,
  patchSubscription,
  postCertPinRefresh,
  putOutboundConnections,
} from "@/api";
import { errorText } from "@/api/errors";
import { copyText } from "@/lib/clipboard";
import { exportName, saveText } from "@/lib/download";
import type { Touch, TouchSubscription, Which } from "@/api/types";
import {
  formatSubscriptionFetchMessage,
  useConfirm,
  useDialog,
  useNotify,
  useSubscriptionBypass,
  useSubscriptionUpdate,
} from "@/composables";
import { useAppStore } from "@/stores/app";
import {
  filterRows,
  latencyFailed,
  locate,
  rowKey,
  rowWhichKey,
  sameWhich,
  useNodes,
  whichKey,
  whichOf,
  type Row,
} from "../nodes/model";
import { subscriptionName, useSubscriptions } from "../subscriptions/model";

const ImportDialog = defineAsyncComponent(() => import("@/dialogs/Import.vue"));
const ServerDialog = defineAsyncComponent(
  () => import("@/dialogs/Server/index.vue"),
);
const SharingDialog = defineAsyncComponent(
  () => import("@/dialogs/Sharing.vue"),
);
const SubscriptionDialog = defineAsyncComponent(
  () => import("@/dialogs/Subscription.vue"),
);
const SubscriptionSettings = defineAsyncComponent(
  () => import("@/dialogs/SubscriptionSettings.vue"),
);
const SubscriptionSnapshotsDialog = defineAsyncComponent(
  () => import("@/dialogs/SubscriptionSnapshots.vue"),
);
const SubscriptionUpdateSourceDialog = defineAsyncComponent(
  () => import("@/dialogs/SubscriptionUpdateSource.vue"),
);

export type NodeAction =
  | "test"
  | "refreshCertPin"
  | "addToGroup"
  | "removeFromGroup"
  | "edit"
  | "share"
  | "delete";
export type SubscriptionAction =
  | "toggleDisabled"
  | "update"
  | "replace"
  | "rollback"
  | "edit"
  | "share"
  | "delete";
/** the order of the listed nodes: as the backend lists them, or by latency */
export type NodeSort = "none" | "asc" | "desc";

export function groupMembers(
  touch: Touch,
  connected: Which[],
  group: string,
): Row[] {
  return connected
    .filter((w) => (w.outbound ?? "proxy") === group)
    .map((w) => locate(touch, w))
    .filter((row): row is Row => row !== null);
}

export function useProxies() {
  const store = useAppStore();
  const nodes = useNodes();
  const subscriptionsModel = useSubscriptions();
  const { t } = useI18n();
  const notify = useNotify();
  const confirm = useConfirm();
  const subscriptionBypass = useSubscriptionBypass();
  const { updateWithGuard } = useSubscriptionUpdate();
  const { open } = useDialog();
  const query = ref("");
  const appliedQuery = ref("");
  let queryTimer: ReturnType<typeof setTimeout> | undefined;
  if (getCurrentScope()) {
    onScopeDispose(() => {
      if (queryTimer !== undefined) clearTimeout(queryTimer);
    });
  }
  const source = ref(localStorage.getItem("proxiesSource") ?? "all");
  const groupFilter = ref<string[]>([]);
  const view = ref(
    localStorage.getItem("proxiesView") === "list" ? "list" : "cards",
  );
  const savedSort = localStorage.getItem("proxiesSort");
  const sort = ref<NodeSort>(
    savedSort === "asc" || savedSort === "desc" ? savedSort : "none",
  );
  const loading = ref(true);
  const loadError = ref("");
  const busy = ref(false);
  const testing = ref(false);
  const updatingAll = ref(false);
  const subscriptionBusyIds = ref<number[]>([]);
  const subscriptionErrors = ref<Record<number, string>>({});
  const selectedKeys = ref<string[]>([]);
  const subscriptions = computed(() => nodes.touch.value.subscriptions);
  const enabledSubscriptions = computed(() =>
    subscriptions.value.filter((s) => !s.disabled),
  );
  const disabledSubscriptions = computed(() =>
    subscriptions.value.filter((s) => !!s.disabled),
  );
  const eligibleUpdateSubscriptions = computed(() =>
    subscriptions.value.filter(
      (s) =>
        !s.disabled &&
        !s.temporary &&
        !s.isLocal &&
        !s.address.toLowerCase().startsWith("local://"),
    ),
  );
  const rows = computed(() => [
    ...nodes.touch.value.servers,
    ...enabledSubscriptions.value.flatMap((s) => s.servers),
  ]);
  // Instant synchronous filtering on normal-sized lists; debounce rapid keystrokes only on large catalogs (> 200 rows).
  watch(
    query,
    (next) => {
      const val = next ?? "";
      if (queryTimer !== undefined) {
        clearTimeout(queryTimer);
        queryTimer = undefined;
      }
      if (!val.trim() || rows.value.length <= 200) {
        appliedQuery.value = val;
        return;
      }
      queryTimer = setTimeout(() => {
        queryTimer = undefined;
        appliedQuery.value = val;
      }, 100);
    },
    { flush: "sync" },
  );
  const members = computed(() =>
    groupMembers(nodes.touch.value, store.connectedServer, store.outboundName),
  );
  /** each member's groups in the app bar's order, built once: a page re-render then hands every row the array it had */
  const groupLists = computed(() => {
    const lists = new Map<string, string[]>();
    for (const [key, groups] of nodes.membership.value)
      lists.set(
        key,
        store.outbounds.filter((group) => groups.has(group)),
      );
    return lists;
  });
  const noGroups: string[] = [];
  const groupCounts = computed(() => {
    const counts = new Map<string, number>();
    for (const groups of nodes.membership.value.values()) {
      for (const group of groups)
        counts.set(group, (counts.get(group) ?? 0) + 1);
    }
    return counts;
  });
  const groupFilterItems = computed(() =>
    store.outbounds.map((group) => ({
      value: group,
      title: group.toUpperCase(),
      count: groupCounts.value.get(group) ?? 0,
      active: group === store.activeOutbound,
    })),
  );
  const sources = computed(() => [
    { value: "all", title: t("proxies.sources.all") },
    { value: "local", title: t("proxies.sources.local") },
    ...enabledSubscriptions.value.map((s) => {
      const title = subscriptionName(s);
      return {
        value: s.address,
        title,
        props: { subtitle: title !== s.host ? s.host : undefined },
      };
    }),
  ]);
  const sorts = computed(() => [
    { value: "none", title: t("proxies.sorts.none") },
    { value: "asc", title: t("proxies.sorts.asc") },
    { value: "desc", title: t("proxies.sorts.desc") },
  ]);
  const poolRows = computed(() => {
    const selectedGroups =
      groupFilter.value.length > 0 ? new Set(groupFilter.value) : null;
    const seen = new Set<string>();
    const filtered: Row[] = [];
    const currentSource = source.value;
    const subs = subscriptions.value;
    const membershipMap = nodes.membership.value;
    for (const row of rows.value) {
      const key = rowWhichKey(row);
      if (seen.has(key)) continue;
      if (
        currentSource !== "all" &&
        (currentSource === "local"
          ? row._type !== "server"
          : subs[row.sub ?? -1]?.address !== currentSource)
      ) {
        continue;
      }
      if (selectedGroups) {
        const groups = membershipMap.get(key);
        if (!groups) continue;
        let matched = false;
        for (const g of selectedGroups) {
          if (groups.has(g)) {
            matched = true;
            break;
          }
        }
        if (!matched) continue;
      }
      seen.add(key);
      filtered.push(row);
    }
    return filtered;
  });
  const matchedRows = computed(() =>
    filterRows(poolRows.value, appliedQuery.value),
  );
  const listed = computed(() => {
    const found = matchedRows.value;
    if (sort.value === "none" || found.length <= 1) return found;
    // Track in-place latency mutations stored on shallowRef rows.
    void nodes.latencyVersion.value;
    const asc = sort.value === "asc";
    const decorated = found.map((row) => ({
      row,
      ms: parseInt(row.pingLatency),
    }));
    decorated.sort((a, b) => {
      const aNaN = Number.isNaN(a.ms);
      const bNaN = Number.isNaN(b.ms);
      if (aNaN || bNaN) return Number(aNaN) - Number(bNaN);
      return asc ? a.ms - b.ms : b.ms - a.ms;
    });
    return decorated.map((d) => d.row);
  });
  const isFiltered = computed(
    () =>
      groupFilter.value.length > 0 ||
      source.value !== "all" ||
      !!(query.value ?? "").trim(),
  );
  /** the listed nodes whose last latency test failed or timed out */
  const failed = computed(() => {
    void nodes.latencyVersion.value;
    const testingLabel = t("latency.testing");
    return listed.value.filter((row) => latencyFailed(row, testingLabel));
  });
  const selectedSet = computed(() => new Set(selectedKeys.value));
  const selected = computed(() => {
    if (!selectedKeys.value.length) return [];
    const set = selectedSet.value;
    return listed.value.filter((row) => set.has(rowKey(row)));
  });
  const allSelected = computed(
    () =>
      listed.value.length > 0 && selected.value.length === listed.value.length,
  );
  const canDelete = computed(
    () =>
      selected.value.length > 0 &&
      selected.value.every((r) => r._type === "server"),
  );
  const preferred = computed(() => inUse(store.outboundName));
  /** Definite single, pinned, or sticky egress node of the effective group while running. */
  const egressRow = computed<Row | null>(() => {
    if (store.running !== "running") return null;
    const group =
      store.effectiveOutbound || store.activeOutbound || store.outboundName;
    const connected = store.connectedServer.filter(
      (w) => (w.outbound ?? "proxy") === group,
    );
    if (!connected.length) return null;
    const pinned = connected.find((w) => w.selected);
    if (pinned) return locate(nodes.touch.value, pinned);
    if (connected.length === 1) return locate(nodes.touch.value, connected[0]);
    const strategy = store.observatoryMeta[group]?.strategy;
    const coreSelected = store.observatorySelected[group];
    if (
      coreSelected &&
      (strategy === "stickyleastping" || strategy === "stickyfailover")
    ) {
      const matched = connected.find((w) => sameWhich(w, coreSelected));
      if (matched) return locate(nodes.touch.value, matched);
    }
    return null;
  });
  const egressRowKey = computed(() =>
    egressRow.value ? rowKey(egressRow.value) : "",
  );

  watch(view, (value) => localStorage.setItem("proxiesView", value));
  watch(source, (value) => localStorage.setItem("proxiesSource", value));
  watch(sort, (value) => localStorage.setItem("proxiesSort", value));
  watch(listed, (value) => {
    if (!selectedKeys.value.length) return;
    const keys = new Set(value.map(rowKey));
    selectedKeys.value = selectedKeys.value.filter((key) => keys.has(key));
  });
  watch(
    () => store.outboundName,
    () => {
      selectedKeys.value = [];
    },
  );
  // the subscriptions arrive with the first sync: a saved source is dropped
  // only once they are known and it is not among them
  watch([sources, nodes.ready], ([value, ready]) => {
    if (ready && !value.some((s) => s.value === source.value))
      source.value = "all";
  });
  // drop any deleted group from the active multi-select filter
  watch(
    () => store.outbounds,
    (valid) => {
      if (!groupFilter.value.length) return;
      const allowed = new Set(valid);
      const next = groupFilter.value.filter((g) => allowed.has(g));
      if (next.length !== groupFilter.value.length) groupFilter.value = next;
    },
  );

  function isMember(row: Row) {
    return nodes.inGroup(row, store.outboundName);
  }
  /** the groups the row belongs to, in the order the app bar lists them */
  function memberGroups(row: Row) {
    return groupLists.value.get(rowWhichKey(row)) ?? noGroups;
  }
  function isSelected(row: Row) {
    return selectedSet.value.has(rowKey(row));
  }
  function inUse(group: string): Row | null {
    const connected = store.connectedServer.filter(
      (w) => (w.outbound ?? "proxy") === group,
    );
    const chosen = connected.find((w) => w.selected);
    if (chosen) return locate(nodes.touch.value, chosen);
    const coreSelected = store.observatorySelected[group];
    if (coreSelected) {
      const matched = connected.find((w) => sameWhich(w, coreSelected));
      if (matched) return locate(nodes.touch.value, matched);
    }
    let best: Which | null = null;
    let delay = Infinity;
    for (const status of store.observatory[group] ?? []) {
      if (
        status.alive &&
        status.delay < delay &&
        connected.some((w) => sameWhich(w, status.which))
      ) {
        best = status.which;
        delay = status.delay;
      }
    }
    return best ? locate(nodes.touch.value, best) : null;
  }
  function sourceName(row: Row) {
    const subscription = subscriptions.value[row.sub ?? -1];
    return row._type === "server"
      ? t("proxies.sources.local")
      : subscriptionName(subscription);
  }
  function selectAll(value: boolean) {
    selectedKeys.value = value ? listed.value.map(rowKey) : [];
  }
  function selectFailed() {
    selectedKeys.value = failed.value.map(rowKey);
  }
  function selectRow(row: Row, value: boolean) {
    const key = rowKey(row);
    selectedKeys.value = value
      ? [...new Set([...selectedKeys.value, key])]
      : selectedKeys.value.filter((k) => k !== key);
  }
  async function run(action: () => Promise<unknown>) {
    if (busy.value) return;
    busy.value = true;
    try {
      await action();
    } catch (err) {
      notify.warning(errorText(err));
    } finally {
      busy.value = false;
    }
  }
  async function sync() {
    loading.value = true;
    loadError.value = "";
    try {
      await nodes.sync();
    } catch (err) {
      loadError.value = errorText(err);
    } finally {
      loading.value = false;
    }
  }
  /** setMembership adds or removes the row, leaving the other members alone */
  async function setMembership(row: Row, group: string, member: boolean) {
    if (nodes.inGroup(row, group) === member) return;
    await run(() => nodes.toggleGroup(row, group));
  }
  async function batchMembership(add: boolean, outbound = store.outboundName) {
    const selectedRows = selected.value;
    if (!selectedRows.length) return;
    await run(async () => {
      const touches: Which[] = store.connectedServer
        .filter((w) => (w.outbound ?? "proxy") === outbound)
        .map(({ id, _type, sub }) => ({ id, _type, sub }));
      const chosen = selectedRows.map(whichOf);
      const keys = new Set((add ? touches : chosen).map(whichKey));
      const next = add
        ? [...touches]
        : touches.filter((w) => !keys.has(whichKey(w)));
      if (add)
        for (const which of chosen) {
          const key = whichKey(which);
          if (keys.has(key)) continue;
          keys.add(key);
          next.push(which);
        }
      nodes.apply(await putOutboundConnections({ outbound, touches: next }));
    });
  }
  async function testRows(targets: Row[]) {
    if (testing.value || !targets.length) return;
    testing.value = true;
    try {
      await nodes.testAll(targets, t("latency.testing"));
    } catch (err) {
      notify.warning(t("latency.failed", { message: errorText(err) }));
    } finally {
      testing.value = false;
    }
  }
  const testListed = () => testRows(listed.value);
  async function removeRows(targets: Row[]) {
    if (!targets.length || targets.some((r) => r._type !== "server")) return;
    await run(async () => {
      if (
        !(await confirm({
          title: t("delete.title"),
          message: t("delete.message", targets.length),
          confirmText: t("operations.delete"),
          destructive: true,
        }))
      )
        return;
      const res = await deleteTouch(targets.map(whichOf));
      selectedKeys.value = [];
      if (res?.touch) nodes.apply(res);
      else await sync();
    });
  }
  /** exportSelected copies the selected nodes' links, or saves them as a file */
  async function exportSelected(where: "clipboard" | "file" = "clipboard") {
    const targets = [...selected.value];
    await run(async () => {
      const links = (
        await Promise.all(targets.map((row) => getSharingAddress(whichOf(row))))
      )
        .map((res) => res.sharingAddress)
        .filter(Boolean);
      if (!links.length) {
        notify.warning(t("operations.exportEmpty"));
        return;
      }
      if (where === "file") {
        const file = exportName();
        saveText(file, links.join("\n"));
        notify.success(t("operations.exportSaved", { file }));
        return;
      }
      await copyText(links.join("\n"));
      notify.success(t("operations.copySelectedDone"));
    });
  }
  async function newNode() {
    await run(async () => {
      if (
        await open<boolean>(ServerDialog, { which: null }, { width: 560 })
          .result
      )
        await sync();
    });
  }
  async function importNodes(kind: "server" | "subscription" = "server") {
    await run(async () => {
      if (await open<boolean>(ImportDialog, { kind }, { width: 480 }).result)
        await sync();
    });
  }
  const subscriptionSettings = () =>
    open(SubscriptionSettings, {}, { width: 560 });
  async function nodeAction(
    row: Row,
    action: NodeAction,
    group = store.outboundName,
  ) {
    if (action === "test") return testRows([row]);
    if (action === "addToGroup") return setMembership(row, group, true);
    if (action === "removeFromGroup") return setMembership(row, group, false);
    if (action === "delete") return removeRows([row]);
    await run(async () => {
      if (action === "refreshCertPin") {
        const res = await postCertPinRefresh({ which: whichOf(row) });
        if (res.touch) {
          nodes.apply(res as import("@/api/types").TouchResponse);
        }
        if (res.certPin.systemValid) {
          notify.success(t("certPin.refreshedSystemValid"));
        } else {
          notify.success(
            t("certPin.refreshedPinned", {
              sha256: res.certPin.sha256.slice(0, 16),
            }),
          );
        }
        return;
      }
      if (action === "edit") {
        if (
          await open<boolean>(
            ServerDialog,
            {
              which: whichOf(row),
              readonly: row._type !== "server",
              autoPinnedCert: row.autoPinnedCert,
              skipCertVerify: row.skipCertVerify,
            },
            { width: 560 },
          ).result
        )
          await sync();
      } else {
        const { sharingAddress: link } = await getSharingAddress(whichOf(row));
        open(
          SharingDialog,
          {
            title: t("sharing.serverTitle"),
            link,
            name: row.name,
            type: row._type,
          },
          { width: 420 },
        );
      }
    });
  }
  function isSubscriptionBusy(id: number) {
    return subscriptionBusyIds.value.includes(id);
  }
  function subscriptionError(subscription: TouchSubscription): string {
    if (subscription.disabled) return "";
    return (
      subscriptionErrors.value[subscription.id] || subscription.lastError || ""
    );
  }
  function setSubscriptionError(id: number, message: string) {
    if (!message) {
      const next = { ...subscriptionErrors.value };
      delete next[id];
      subscriptionErrors.value = next;
    } else {
      subscriptionErrors.value = { ...subscriptionErrors.value, [id]: message };
    }
  }
  const subscriptionMemberCounts = computed(() => {
    const uniqueBySubIndex = new Map<number, Set<number>>();
    for (const w of store.connectedServer) {
      if (w._type !== "subscriptionServer" || w.sub === undefined) continue;
      let set = uniqueBySubIndex.get(w.sub);
      if (!set) {
        set = new Set<number>();
        uniqueBySubIndex.set(w.sub, set);
      }
      set.add(w.id);
    }
    const byId = new Map<number, number>();
    const subs = subscriptions.value;
    for (let i = 0; i < subs.length; i++) {
      const sub = subs[i];
      if (sub.disabled) continue;
      byId.set(sub.id, uniqueBySubIndex.get(i)?.size ?? 0);
    }
    return byId;
  });
  function subscriptionMemberCount(subscription: TouchSubscription): number {
    if (subscription.disabled) return 0;
    return subscriptionMemberCounts.value.get(subscription.id) ?? 0;
  }
  async function runForSubscription(
    id: number,
    action: () => Promise<unknown>,
  ) {
    if (isSubscriptionBusy(id)) return;
    subscriptionBusyIds.value = [...subscriptionBusyIds.value, id];
    try {
      await action();
    } catch (err) {
      const message = errorText(err);
      setSubscriptionError(id, message);
      notify.warning(message);
    } finally {
      subscriptionBusyIds.value = subscriptionBusyIds.value.filter(
        (item) => item !== id,
      );
    }
  }
  async function toggleSubscriptionDisabled(subscription: TouchSubscription) {
    const nextDisabled = !subscription.disabled;
    const name = subscriptionName(subscription) || t("subscription.localBadge");
    if (nextDisabled) {
      const subIndex = subscriptions.value.findIndex(
        (s) => s.id === subscription.id,
      );
      const affected = store.connectedServer.filter(
        (w) => w._type === "subscriptionServer" && w.sub === subIndex,
      );
      if (affected.length > 0) {
        const affectedGroups = [
          ...new Set(
            affected.map((w) => (w.outbound ?? "proxy").toUpperCase()),
          ),
        ];
        const remainingConnected = store.connectedServer.filter(
          (w) => !(w._type === "subscriptionServer" && w.sub === subIndex),
        ).length;
        const willStopCore =
          store.running === "running" && remainingConnected === 0;
        const lines = [
          t("subscription.disableConfirmMessage", {
            count: affected.length,
            groups: affectedGroups.join(", "),
          }),
          ...(willStopCore ? [t("subscription.disableConfirmStopCore")] : []),
        ];
        const ok = await confirm({
          title: t("subscription.disableConfirmTitle", { name }),
          message: lines.join("\n"),
          confirmText: t(
            willStopCore
              ? "subscription.disableConfirmStopAction"
              : "subscription.disableConfirmAction",
          ),
          destructive: willStopCore,
        });
        if (!ok) return;
      }
    }
    const res = await patchSubscription({
      subscription: {
        ...subscription,
        servers: [],
        disabled: nextDisabled,
      },
    });
    nodes.apply(res);
    setSubscriptionError(subscription.id, "");
    notify.success(
      t(
        nextDisabled
          ? "subscription.disabledNotice"
          : "subscription.enabledNotice",
        { name },
      ),
    );
  }
  async function updateAllSubscriptions() {
    if (updatingAll.value) return;
    const eligible = [...eligibleUpdateSubscriptions.value];
    const skipped = subscriptions.value.length - eligible.length;
    if (!eligible.length) {
      notify.info(t("subscription.updateAllNoneEligible"));
      return;
    }
    const bypassProxy = await subscriptionBypass(true);
    if (bypassProxy === null) return;
    updatingAll.value = true;
    let okCount = 0;
    let failCount = 0;
    try {
      await Promise.allSettled(
        eligible.map(async (sub) => {
          if (isSubscriptionBusy(sub.id)) return;
          subscriptionBusyIds.value = [...subscriptionBusyIds.value, sub.id];
          try {
            const res = await updateWithGuard(whichOf(sub), { bypassProxy });
            if (!res) return;
            nodes.apply(res);
            setSubscriptionError(sub.id, "");
            okCount++;
          } catch (err) {
            failCount++;
            setSubscriptionError(sub.id, errorText(err));
          } finally {
            subscriptionBusyIds.value = subscriptionBusyIds.value.filter(
              (item) => item !== sub.id,
            );
          }
        }),
      );
      try {
        await nodes.sync();
      } catch {
        // Keep the latest per-subscription results visible if final sync fails.
      }
      if (failCount > 0) {
        notify.warning(
          skipped > 0
            ? t("subscription.updateAllPartialSkipped", {
                ok: okCount,
                failed: failCount,
                skipped,
              })
            : t("subscription.updateAllPartial", {
                ok: okCount,
                failed: failCount,
              }),
        );
      } else if (okCount > 0) {
        notify.success(
          skipped > 0
            ? t("subscription.updateAllSuccessSkipped", {
                ok: okCount,
                skipped,
              })
            : t("subscription.updateAllSuccess", { ok: okCount }),
        );
      } else if (skipped > 0) {
        notify.info(t("subscription.updateAllSkipped", { count: skipped }));
      }
    } finally {
      updatingAll.value = false;
    }
  }
  async function subscriptionAction(
    subscription: TouchSubscription,
    action: SubscriptionAction,
  ) {
    if (action === "share") {
      await runForSubscription(subscription.id, async () => {
        const link = await subscriptionsModel.sharingLink(subscription);
        open(
          SharingDialog,
          {
            title: t("sharing.subscriptionTitle"),
            link,
            name: subscriptionName(subscription),
            type: subscription._type,
          },
          { width: 420 },
        );
      });
      return;
    }
    if (action === "toggleDisabled") {
      await runForSubscription(subscription.id, () =>
        toggleSubscriptionDisabled(subscription),
      );
      return;
    }
    if (action === "update") {
      if (subscription.disabled) return;
      await runForSubscription(subscription.id, async () => {
        const bypassProxy = await subscriptionBypass();
        if (bypassProxy === null) return;
        const res = await updateWithGuard(whichOf(subscription), {
          bypassProxy,
        });
        if (!res) {
          setSubscriptionError(subscription.id, "");
          await nodes.sync().catch(() => {});
          return;
        }
        nodes.apply(res);
        setSubscriptionError(subscription.id, "");
        notify.success(
          formatSubscriptionFetchMessage(t, res.fetchMeta, "update"),
        );
      });
      return;
    }
    if (action === "replace") {
      if (subscription.disabled) return;
      await runForSubscription(subscription.id, async () => {
        const updated = await open<boolean>(
          SubscriptionUpdateSourceDialog,
          { subscription },
          { width: 520 },
        ).result;
        if (updated) setSubscriptionError(subscription.id, "");
        await sync().catch(() => {});
      });
      return;
    }
    if (action === "rollback") {
      if (subscription.disabled) return;
      await runForSubscription(subscription.id, async () => {
        if (
          !(await open<boolean>(
            SubscriptionSnapshotsDialog,
            { subscription },
            { width: 520 },
          ).result)
        )
          return;
        setSubscriptionError(subscription.id, "");
        await sync();
      });
      return;
    }
    if (action === "edit") {
      await runForSubscription(subscription.id, async () => {
        if (
          !(await open<boolean>(
            SubscriptionDialog,
            { subscription },
            { width: 480 },
          ).result)
        )
          return;
        setSubscriptionError(subscription.id, "");
        await sync();
      });
      return;
    }
    if (action === "delete") {
      await runForSubscription(subscription.id, async () => {
        if (
          !(await confirm({
            title: t("delete.title"),
            message: t("delete.message", 1),
            confirmText: t("operations.delete"),
            destructive: true,
          }))
        )
          return;
        await subscriptionsModel.remove(subscription);
        setSubscriptionError(subscription.id, "");
        await sync();
      });
    }
  }
  return {
    store,
    nodes,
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
    updatingAll,
    rows,
    subscriptions,
    enabledSubscriptions,
    disabledSubscriptions,
    eligibleUpdateSubscriptions,
    isSubscriptionBusy,
    subscriptionError,
    subscriptionMemberCount,
    updateAllSubscriptions,
    members,
    listed,
    failed,
    selected,
    selectedKeys,
    allSelected,
    canDelete,
    preferred,
    egressRow,
    egressRowKey,
    isMember,
    memberGroups,
    isSelected,
    inUse,
    sourceName,
    selectAll,
    selectFailed,
    selectRow,
    sync,
    setMembership,
    batchMembership,
    testRows,
    testListed,
    removeRows,
    exportSelected,
    newNode,
    importNodes,
    subscriptionSettings,
    nodeAction,
    subscriptionAction,
  };
}
