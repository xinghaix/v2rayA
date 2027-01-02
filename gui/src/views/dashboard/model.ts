import {
  computed,
  defineAsyncComponent,
  onMounted,
  onScopeDispose,
  ref,
  shallowRef,
} from "vue";
import { useI18n } from "vue-i18n";
import dayjs from "dayjs";
import "@/plugins/dayjs";
import {
  deleteV2ray,
  getNodeLatency,
  getTouch,
  patchSubscription,
  postV2ray,
  putOutboundConnections,
  putOutboundSelection,
} from "@/api";
import { watchConnected } from "@/api/connect";
import { errorText } from "@/api/errors";
import type {
  OutboundStatus,
  TouchSubscription,
  Touch,
  TouchResponse,
  TouchServer,
  Which,
} from "@/api/types";
import {
  formatSubscriptionFetchMessage,
  openLoading,
  useConfirm,
  useConfirmStopCore,
  useDialog,
  useNotify,
  useSubscriptionBypass,
  useSubscriptionUpdate,
} from "@/composables";
import { useAppStore } from "@/stores/app";
import { locate, runningOf, sameWhich, whichKey } from "@/views/nodes/model";
import { parseQuota } from "@/lib/quota";
import { useSettings, type SettingForm } from "@/views/settings/model";
import type { SubscriptionAction } from "@/views/proxies/model";
import {
  subscriptionName,
  useSubscriptions,
} from "@/views/subscriptions/model";

const GroupMembersDialog = defineAsyncComponent(
  () => import("./GroupMembers.vue"),
);
const ImportDialog = defineAsyncComponent(() => import("@/dialogs/Import.vue"));
const SharingDialog = defineAsyncComponent(
  () => import("@/dialogs/Sharing.vue"),
);
const SubscriptionDialog = defineAsyncComponent(
  () => import("@/dialogs/Subscription.vue"),
);
const SubscriptionSnapshotsDialog = defineAsyncComponent(
  () => import("@/dialogs/SubscriptionSnapshots.vue"),
);
const SubscriptionUpdateSourceDialog = defineAsyncComponent(
  () => import("@/dialogs/SubscriptionUpdateSource.vue"),
);
const PortsDialog = defineAsyncComponent(
  () => import("@/dialogs/settings/Ports.vue"),
);
const RoutingADialog = defineAsyncComponent(
  () => import("@/dialogs/settings/RoutingA.vue"),
);

interface AutoProbeCacheEntry {
  at: number;
  results: Array<[string, string]>;
}
const AUTO_PROBE_COOLDOWN_MS = 60_000;
const autoProbeCache = new Map<string, AutoProbeCacheEntry>();

export function resetDashboardAutoProbeCache() {
  autoProbeCache.clear();
}

export interface DashboardMember {
  key: string;
  which: Which;
  row: TouchServer;
  alive: boolean;
  /** true when the core's observatory explicitly marked this member unreachable */
  observatoryDead: boolean;
  /** true when the displayed probe failed or the observatory marked this member unreachable */
  failed: boolean;
  /** non-empty when the node is isolated due to unsupported protocol or core load failure */
  isolatedReason: string;
  latency: string;
  /** the observatory's delay when alive */
  delay?: number;
  /** the number behind `latency`: undefined when untested, timed out, or failed */
  ms?: number;
}

/** parseMs reads "157ms" / "157 ms" / "15.5ms"; anything else (TIMEOUT, error, empty) is undefined. */
function parseMs(text: string): number | undefined {
  const match = /^(\d+(?:\.\d+)?)\s*ms$/i.exec(text.trim());
  return match ? Number(match[1]) : undefined;
}

// The backend formats both quota values in GiB.
export function useDashboard() {
  const probes = new AbortController();
  onScopeDispose(() => probes.abort());
  const store = useAppStore();
  const { t, locale } = useI18n();
  const notify = useNotify();
  const subscriptionBypass = useSubscriptionBypass();
  const { updateWithGuard } = useSubscriptionUpdate();
  const settings = useSettings();
  const touch = shallowRef<Touch>();
  const loading = ref(true);
  const busy = ref(false);
  const error = ref("");
  const quickLoading = ref(true);
  const quickSaving = ref(false);
  const selecting = ref(false);
  const testing = ref<string>();
  const measured = ref(new Map<string, string>());
  const updating = ref<number>();
  const updatingIds = ref<number[]>([]);
  const updatingAll = ref(false);
  const observatoryByWhich = computed(() => {
    const map = new Map<string, OutboundStatus>();
    for (const entry of store.observatory[store.outboundName] ?? []) {
      if (entry.which) map.set(whichKey(entry.which), entry);
    }
    return map;
  });
  const members = computed<DashboardMember[]>(() => {
    const currentTouch = touch.value;
    if (!currentTouch) return [];
    const obsMap = observatoryByWhich.value;
    const outName = store.outboundName;
    const result: DashboardMember[] = [];
    for (const which of store.connectedServer) {
      if ((which.outbound ?? "proxy") !== outName) continue;
      const row = locate(currentTouch, which);
      if (!row) continue;
      const isolatedReason = row.isolatedReason ?? "";
      const status = obsMap.get(whichKey(which));
      const alive = !isolatedReason && (status?.alive ?? false);
      const observatoryDead =
        !isolatedReason && status !== undefined && !status.alive;
      // Dead burst-observatory entries report delay 0; never treat that as a valid latency.
      const delay =
        !isolatedReason &&
        status &&
        status.alive &&
        Number.isFinite(status.delay) &&
        status.delay >= 0
          ? status.delay
          : undefined;
      const key = `${outName}|${which._type}|${which.sub ?? ""}|${which.id}|${row.address}|${row.name}`;
      const measuredLatency = measured.value.get(key);
      let latency: string;
      let ms: number | undefined;
      let failed: boolean;
      if (isolatedReason) {
        latency = t("proxies.isolated");
        ms = undefined;
        failed = true;
      } else if (measuredLatency !== undefined) {
        latency = measuredLatency;
        ms = parseMs(measuredLatency);
        failed = ms === undefined || observatoryDead;
      } else if (delay !== undefined) {
        latency = `${delay} ms`;
        ms = delay;
        failed = false;
      } else if (observatoryDead) {
        latency = t("common.fail");
        ms = undefined;
        failed = true;
      } else {
        latency = row.pingLatency || "—";
        ms = parseMs(row.pingLatency ?? "");
        failed = Boolean(
          row.pingLatency && row.pingLatency !== "—" && ms === undefined,
        );
      }
      result.push({
        key,
        which,
        row,
        delay,
        alive,
        observatoryDead,
        failed,
        isolatedReason,
        latency,
        ms,
      });
    }
    return result;
  });
  const coreSelectedMember = computed(() => {
    const coreSelected = store.observatorySelected[store.outboundName];
    if (!coreSelected) return undefined;
    return members.value.find((member) =>
      sameWhich(member.which, coreSelected),
    );
  });
  const nodeInUse = computed(() => {
    const pinned = members.value.find((member) => member.which.selected);
    if (pinned) return pinned;
    if (coreSelectedMember.value) return coreSelectedMember.value;
    let best: DashboardMember | undefined;
    for (const member of members.value) {
      if (
        member.alive &&
        member.delay !== undefined &&
        (best?.delay === undefined || member.delay < best.delay)
      )
        best = member;
    }
    return best ?? (members.value.length === 1 ? members.value[0] : undefined);
  });
  const stickySelectedKey = computed(() => {
    const strategy = store.observatoryMeta[store.outboundName]?.strategy;
    if (
      (strategy === "stickyleastping" || strategy === "stickyfailover") &&
      coreSelectedMember.value
    ) {
      return coreSelectedMember.value.key;
    }
    return "";
  });
  const subscriptions = computed(() => {
    const mapped = (touch.value?.subscriptions ?? []).map((subscription) => {
      const quota = parseQuota(subscription.info);
      const date = dayjs(subscription.status);
      const dateLocale =
        locale.value === "zh"
          ? "zh-cn"
          : locale.value === "fa-ir"
            ? "fa"
            : locale.value;
      return {
        ...subscription,
        name: subscriptionName(subscription),
        usage: quota,
        summary: quota
          ? [
              quota.used && quota.total
                ? t("dashboard.usage", { used: quota.used, total: quota.total })
                : quota.used
                  ? t("dashboard.usedOnly", { used: quota.used })
                  : quota.total
                    ? t("dashboard.totalOnly", { total: quota.total })
                    : "",
              quota.expires
                ? t("dashboard.expires", { date: quota.expires })
                : "",
            ]
              .filter((part) => part)
              .join("  ")
          : subscription.info,
        updatedAt:
          subscription.status && date.isValid()
            ? date.locale(dateLocale).fromNow()
            : subscription.status || "—",
      };
    });
    // Keep enabled subscriptions ahead of disabled ones in the compact dashboard tile.
    return [
      ...mapped.filter((s) => !s.disabled),
      ...mapped.filter((s) => !!s.disabled),
    ];
  });
  const enabledSubscriptionCount = computed(
    () => subscriptions.value.filter((s) => !s.disabled).length,
  );
  const eligibleUpdateCount = computed(
    () =>
      subscriptions.value.filter(
        (sub) =>
          !sub.disabled &&
          !sub.temporary &&
          !sub.isLocal &&
          !sub.address.toLowerCase().startsWith("local://"),
      ).length,
  );
  const stateLabel = computed(() =>
    t(
      {
        running: "common.isRunning",
        stopped: "common.notRunning",
        paused: "common.waitingNetwork",
        checking: "common.checkRunning",
      }[store.running],
    ),
  );
  const canToggle = computed(
    () => !loading.value && !busy.value && store.running !== "checking",
  );
  const quickDisabled = computed(
    () => quickLoading.value || !settings.ready.value || quickSaving.value,
  );
  const subscriptionsBusy = computed(
    () => updatingAll.value || updatingIds.value.length > 0,
  );
  function isSubscriptionUpdating(id: number) {
    return updatingIds.value.includes(id);
  }
  function markSubscriptionUpdating(id: number, active: boolean) {
    if (active) {
      if (!updatingIds.value.includes(id))
        updatingIds.value = [...updatingIds.value, id];
      updating.value = id;
    } else {
      updatingIds.value = updatingIds.value.filter((item) => item !== id);
      updating.value = updatingIds.value[0];
    }
  }

  function apply(response: TouchResponse) {
    touch.value = response.touch;
    store.connectedServer = response.touch.connectedServer ?? [];
    store.syncOutboundState(response);
    store.setRunning(
      runningOf(response.running, response.networkPaused),
      response.networkPaused,
    );
  }

  // a load failure shows as the page's alert; a toast on top would say it twice
  function report(err: unknown) {
    error.value = errorText(err);
  }

  async function loadQuick() {
    quickLoading.value = true;
    settings.ready.value = false;
    try {
      await settings.load();
    } catch (err) {
      report(err);
    } finally {
      quickLoading.value = false;
    }
  }

  const { open: openDialog } = useDialog();
  /** importNodes opens the import dialog; a subscription or link added there shows at once. */
  async function importNodes(kind: "server" | "subscription" = "server") {
    const imported = await openDialog<boolean>(
      ImportDialog,
      { kind },
      { width: 480 },
    ).result;
    if (imported) await getTouch().then(apply).catch(report);
  }
  /** editGroup lets the user pick the group's members from every node; Save replaces the list. */
  async function editGroup() {
    if (!touch.value) return;
    const outbound = store.outboundName;
    const touches = await openDialog<Which[]>(
      GroupMembersDialog,
      {
        outbound,
        touch: touch.value,
        members: store.connectedServer.filter(
          (w) => (w.outbound ?? "proxy") === outbound,
        ),
      },
      { width: 560 },
    ).result;
    if (!touches) return;
    const overlay = openLoading();
    try {
      apply(await putOutboundConnections({ outbound, touches }));
      measured.value.clear();
      autoProbeCache.clear();
      void testMembers();
    } catch (err) {
      notify.warning(errorText(err));
    } finally {
      overlay.close();
    }
  }
  /** editRoutingA opens the RoutingA editor. */
  function editRoutingA() {
    openDialog(RoutingADialog, {}, { width: 960 });
  }
  /** editPorts opens the address dialog. */
  function editPorts() {
    openDialog(PortsDialog, {}, { width: 520 });
  }

  let syncInFlight: Promise<void> | null = null;
  /** sync reloads the touch; the shell calls it when the socket reopens. */
  async function sync() {
    if (!syncInFlight) {
      syncInFlight = getTouch()
        .then(apply)
        .catch(report)
        .finally(() => {
          syncInFlight = null;
        });
    }
    await syncInFlight;
  }

  function autoProbeSignature(): string {
    return `${store.outboundName}|${members.value.map((m) => m.key).join(",")}`;
  }

  function autoTestMembersOnMount() {
    const list = members.value;
    if (!list.length) return;
    // Skip redundant active TCP/HTTP probes when live observatory already covers every healthy member.
    const probeable = list.filter((m) => !m.isolatedReason);
    if (
      store.running === "running" &&
      probeable.length > 0 &&
      probeable.every((m) => m.delay !== undefined || m.observatoryDead)
    ) {
      return;
    }
    const sig = autoProbeSignature();
    const cached = autoProbeCache.get(sig);
    if (cached && Date.now() - cached.at < AUTO_PROBE_COOLDOWN_MS) {
      for (const [k, v] of cached.results) {
        measured.value.set(k, v);
      }
      return;
    }
    void testMembers();
  }

  onMounted(async () => {
    await Promise.all([sync(), loadQuick()]);
    loading.value = false;
    // Probe members once on arrival unless observatory or a recent probe already populated them.
    autoTestMembersOnMount();
  });

  async function setQuick<K extends keyof SettingForm>(
    key: K,
    value: SettingForm[K],
  ) {
    if (quickDisabled.value) return;
    settings.form[key] = value;
    quickSaving.value = true;
    try {
      await settings.save();
      notify.success(t("setting.saved"));
    } catch (err) {
      notify.warning(t("setting.saveFailed", { message: errorText(err) }));
      await loadQuick();
    } finally {
      quickSaving.value = false;
    }
  }

  async function selectNode(
    which: Which | null,
    outbound = store.outboundName,
  ) {
    if (selecting.value) return false;
    selecting.value = true;
    try {
      apply(await putOutboundSelection({ outbound, which }));
      return true;
    } catch (err) {
      notify.warning(errorText(err));
      return false;
    } finally {
      selecting.value = false;
    }
  }

  async function testNode() {
    const member = nodeInUse.value;
    if (!member || testing.value) return;
    testing.value = member.key;
    try {
      const result = await getNodeLatency([member.which], probes.signal);
      const latency = result.whiches[0]?.pingLatency;
      if (latency) measured.value.set(member.key, latency);
    } catch (err) {
      if (!probes.signal.aborted) notify.warning(errorText(err));
    } finally {
      testing.value = undefined;
    }
  }

  /** testMembers pings every member of the group; the latency tile ranks the results. */
  async function testMembers() {
    if (!members.value.length || testing.value) return;
    const sig = autoProbeSignature();
    testing.value = "all";
    try {
      const result = await getNodeLatency(
        members.value.map((m) => m.which),
        probes.signal,
      );
      const entries: Array<[string, string]> = [];
      for (const which of result.whiches) {
        const member = members.value.find((m) => sameWhich(m.which, which));
        if (member && which.pingLatency) {
          measured.value.set(member.key, which.pingLatency);
          entries.push([member.key, which.pingLatency]);
        }
      }
      if (autoProbeCache.size >= 16) {
        const oldest = autoProbeCache.keys().next().value;
        if (oldest !== undefined) autoProbeCache.delete(oldest);
      }
      autoProbeCache.set(sig, { at: Date.now(), results: entries });
    } catch (err) {
      if (!probes.signal.aborted) notify.warning(errorText(err));
    } finally {
      testing.value = undefined;
    }
  }

  async function refreshSubscription(
    id: number,
    bypassProxy = false,
    silentError = false,
    syncOnFailure = true,
  ): Promise<"ok" | "cancelled" | "failed"> {
    markSubscriptionUpdating(id, true);
    try {
      const res = await updateWithGuard(
        { _type: "subscription", id },
        bypassProxy ? { bypassProxy: true } : {},
      );
      if (!res) {
        if (syncOnFailure) {
          await getTouch()
            .then(apply)
            .catch(() => {});
        }
        return "cancelled";
      }
      apply(res);
      measured.value.clear();
      autoProbeCache.clear();
      if (
        !silentError &&
        (res.fetchMeta?.fallbackUsed ||
          res.fetchMeta?.uaFallbackUsed ||
          (res.fetchMeta?.skippedNodes ?? 0) > 0)
      ) {
        notify.success(
          formatSubscriptionFetchMessage(t, res.fetchMeta, "update"),
        );
      }
      return "ok";
    } catch (err) {
      if (!silentError) notify.warning(errorText(err));
      if (syncOnFailure) {
        await getTouch()
          .then(apply)
          .catch(() => {});
      }
      return "failed";
    } finally {
      markSubscriptionUpdating(id, false);
    }
  }

  const confirm = useConfirm();
  const subscriptionsModel = useSubscriptions();
  async function toggleSubscriptionDisabled(subscription: TouchSubscription) {
    const nextDisabled = !subscription.disabled;
    const name = subscriptionName(subscription) || t("subscription.localBadge");
    if (nextDisabled) {
      const subIndex = (touch.value?.subscriptions ?? []).findIndex(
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
    apply(res);
    measured.value.clear();
    autoProbeCache.clear();
    notify.success(
      t(
        nextDisabled
          ? "subscription.disabledNotice"
          : "subscription.enabledNotice",
        { name },
      ),
    );
  }
  /** subscriptionAction handles the card's menu: update here, the rest through the shared model. */
  async function subscriptionAction(
    subscription: TouchSubscription,
    action: SubscriptionAction,
  ) {
    if (action === "update") {
      if (subscription.disabled) return;
      return updateSubscription(subscription.id);
    }
    try {
      if (action === "toggleDisabled") {
        await toggleSubscriptionDisabled(subscription);
        return;
      }
      if (action === "share") {
        const link = await subscriptionsModel.sharingLink(subscription);
        openDialog(
          SharingDialog,
          {
            title: t("sharing.subscriptionTitle"),
            link,
            name: subscriptionName(subscription),
            type: subscription._type,
          },
          { width: 420 },
        );
        return;
      }
      if (action === "replace") {
        if (subscription.disabled) return;
        await openDialog<boolean>(
          SubscriptionUpdateSourceDialog,
          { subscription },
          { width: 520 },
        ).result;
        apply(await getTouch());
        return;
      }
      if (action === "rollback") {
        if (subscription.disabled) return;
        const restored = await openDialog<boolean>(
          SubscriptionSnapshotsDialog,
          { subscription },
          { width: 520 },
        ).result;
        if (!restored) return;
      }
      if (action === "edit") {
        const saved = await openDialog<boolean>(
          SubscriptionDialog,
          { subscription },
          { width: 480 },
        ).result;
        if (!saved) return;
      }
      if (action === "delete") {
        const ok = await confirm({
          title: t("delete.title"),
          message: t("delete.message", 1),
          confirmText: t("operations.delete"),
          destructive: true,
        });
        if (!ok) return;
        await subscriptionsModel.remove(subscription);
      }
      apply(await getTouch());
    } catch (err) {
      notify.warning(errorText(err));
    }
  }

  async function updateSubscription(id: number) {
    if (isSubscriptionUpdating(id)) return;
    markSubscriptionUpdating(id, true);
    try {
      const bypassProxy = await subscriptionBypass();
      if (bypassProxy === null) return;
      await refreshSubscription(id, bypassProxy);
    } catch (err) {
      notify.warning(errorText(err));
    } finally {
      markSubscriptionUpdating(id, false);
    }
  }

  async function updateAll() {
    if (updatingAll.value) return;
    const eligible = subscriptions.value.filter(
      (sub) =>
        !sub.disabled &&
        !sub.temporary &&
        !sub.isLocal &&
        !sub.address.toLowerCase().startsWith("local://"),
    );
    const skipped = subscriptions.value.length - eligible.length;
    if (!eligible.length) {
      notify.info(t("subscription.updateAllNoneEligible"));
      return;
    }
    updatingAll.value = true;
    try {
      const bypassProxy = await subscriptionBypass(true);
      if (bypassProxy === null) return;
      let failCount = 0;
      let cancelCount = 0;
      for (const { id } of eligible) {
        const outcome = await refreshSubscription(
          id,
          bypassProxy,
          false,
          false,
        );
        if (outcome === "failed") failCount++;
        if (outcome === "cancelled") cancelCount++;
      }
      if (failCount > 0 || cancelCount > 0) {
        await getTouch()
          .then(apply)
          .catch(() => {});
      }
      if (failCount === 0 && skipped > 0) {
        notify.info(t("subscription.updateAllSkipped", { count: skipped }));
      }
    } catch (err) {
      notify.warning(errorText(err));
    } finally {
      updatingAll.value = false;
    }
  }

  const confirmStopCore = useConfirmStopCore();

  async function toggleRunning() {
    if (!canToggle.value) return;
    const starting = store.running !== "running";
    if (!starting) {
      if (!(await confirmStopCore())) return;
      if (!canToggle.value || store.running !== "running") return;
    }
    busy.value = true;
    const overlay = openLoading();
    try {
      if (starting) {
        const control = new AbortController();
        const response = await watchConnected(
          postV2ray({ signal: control.signal }),
          () => control.abort(),
          {
            onCheckFailed: (err) =>
              notify.warning(
                t("connection.checkFailed", { message: errorText(err) }),
              ),
          },
        );
        // The watcher can finish before POST answers; fetch the confirmed state.
        apply(response ?? (await getTouch()));
      } else {
        apply(await deleteV2ray());
      }
    } catch (err) {
      notify.warning(
        t(starting ? "v2ray.startFailed" : "v2ray.stopFailed", {
          message: errorText(err),
        }),
      );
    } finally {
      overlay.close();
      busy.value = false;
    }
  }

  return {
    store,
    loading,
    busy,
    error,
    members,
    nodeInUse,
    stickySelectedKey,
    editPorts,
    editRoutingA,
    editGroup,
    importNodes,
    subscriptions,
    enabledSubscriptionCount,
    eligibleUpdateCount,
    quick: settings.form,
    quickLoading,
    quickSaving,
    quickDisabled,
    selecting,
    testing,
    updating,
    updatingAll,
    subscriptionsBusy,
    isSubscriptionUpdating,
    stateLabel,
    canToggle,
    toggleRunning,
    sync,
    setQuick,
    selectNode,
    testNode,
    testMembers,
    updateAll,
    updateSubscription,
    subscriptionAction,
  };
}
