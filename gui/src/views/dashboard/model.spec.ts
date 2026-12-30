// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { DOMWrapper, flushPromises } from "@vue/test-utils";
import type { VueWrapper } from "@vue/test-utils";
import type * as api from "@/api";
import {
  deleteV2ray,
  getEgress,
  getSetting,
  getTouch,
  postV2ray,
  getPorts,
  putSetting,
  putOutboundActive,
  putOutboundConnections,
  putOutboundSelection,
  getNodeLatency,
  putSubscription,
} from "@/api";
import { watchConnected } from "@/api/connect";
import type { TouchResponse, TouchServer } from "@/api/types";
import { loadingState } from "@/composables/useLoading";
import { closeAllNotices, noticeState } from "@/composables/useNotify";
import {
  closeAllDialogs,
  closeDialog,
  dialogState,
} from "@/composables/useDialog";
import ConfirmDialog from "@/components/hosts/ConfirmDialog.vue";
import DialogHost from "@/components/hosts/DialogHost.vue";
import GroupMembersDialog from "./GroupMembers.vue";
import { useAppStore } from "@/stores/app";
import { mountWithApp } from "@/test/mount";
import DashboardView from "../DashboardView.vue";

vi.mock("@/api", async (original) => ({
  ...(await original<typeof api>()),
  getTouch: vi.fn(),
  getEgress: vi.fn(),
  getSetting: vi.fn(),
  postV2ray: vi.fn(),
  deleteV2ray: vi.fn(),
  getPorts: vi.fn(),
  putSetting: vi.fn(),
  putOutboundActive: vi.fn(),
  putOutboundSelection: vi.fn(),
  putOutboundConnections: vi.fn(),
  getNodeLatency: vi.fn(),
  putSubscription: vi.fn(),
}));
vi.mock("@/api/connect", () => ({
  watchConnected: vi.fn((request: Promise<TouchResponse>) => request),
}));

const server = (name: string): TouchServer => ({
  id: 1,
  _type: "server",
  name,
  address: `${name}.example:443`,
  net: "vmess",
  pingLatency: "24ms",
});
function response(running = false): TouchResponse {
  return {
    running,
    networkPaused: false,
    touch: {
      servers: [server("Standalone")],
      subscriptions: [
        {
          id: 1,
          _type: "subscription",
          host: "subscription.example",
          address: "https://subscription.example",
          status: "",
          info: "",
          autoSelect: false,
          servers: [{ ...server("Subscribed"), _type: "subscriptionServer" }],
        },
      ],
      connectedServer: [
        { _type: "server", id: 1 },
        { _type: "subscriptionServer", id: 1, sub: 0, outbound: "work" },
      ],
    },
  };
}

let wrapper: VueWrapper;
const button = (text: string) =>
  wrapper.findAll("button").find((item) => item.text() === text)!;
/** menus render in the body, so their entries are found there */
const listItem = (text: string) =>
  [...document.body.querySelectorAll<HTMLElement>(".v-list-item")].find(
    (item) => item.textContent?.trim() === text,
  )!;
const control = () =>
  wrapper
    .getComponent(".dashboard-status")
    .findAll("button")
    .find((b) => /Start|Stop/.test(b.text()))!;

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  closeAllNotices();
  closeAllDialogs();
  vi.mocked(getPorts).mockResolvedValue({
    socks5: 20170,
    http: 20171,
    httpWithPac: 20172,
    socks5WithPac: 0,
    vmess: 0,
    api: { port: 0, services: [] },
  });
  vi.mocked(putSetting).mockResolvedValue(undefined);
  vi.mocked(putSubscription).mockResolvedValue(response());
  vi.mocked(putOutboundSelection).mockResolvedValue(response());
  vi.mocked(putOutboundConnections).mockResolvedValue(response());
  // the tile pings the members once on arrival; a test that wants a
  // result arranges it after the mount
  vi.mocked(getNodeLatency).mockResolvedValue({ whiches: [] });
  vi.mocked(getEgress).mockResolvedValue({
    direct: {},
    proxy: {
      running: false,
      activeOutbound: "proxy",
      effectiveOutbound: "",
      group: "proxy",
      unavailableReason: "stopped",
    },
    checkedAt: 0,
  });
  vi.mocked(getTouch).mockResolvedValue(response());
  vi.mocked(getSetting).mockResolvedValue({
    setting: {
      transparent: "close",
      transparentType: "tproxy",
      pacMode: "routingA",
      logLevel: "info",
    },
    localGFWListVersion: "",
    localGeositeVersion: "",
  });
  vi.mocked(postV2ray).mockResolvedValue(response(true));
  vi.mocked(deleteV2ray).mockResolvedValue(response());
});
afterEach(() => {
  wrapper?.unmount();
  closeAllDialogs();
});

describe("dashboard", () => {
  test("shows the subscription name above its host and names the menu", async () => {
    const data = response();
    data.touch.subscriptions[0].profileTitle = "Provider title";
    vi.mocked(getTouch).mockResolvedValue(data);
    wrapper = mountWithApp(DashboardView);
    await flushPromises();
    const row = wrapper.get(".dashboard-subscriptions .v-list-item");
    expect(row.get("p").text()).toBe("Provider title");
    expect(row.get("p + p").text()).toBe("subscription.example");
    expect(row.get("button").attributes("aria-label")).toContain(
      "Provider title",
    );
  });

  test("shows the current group node, then starts and stops the core after confirmation", async () => {
    wrapper = mountWithApp(DashboardView);
    await flushPromises();
    expect(wrapper.get('[role="status"]').text()).toBe("Ready");
    expect(wrapper.get(".dashboard-connection").text()).toContain("Standalone");
    await control().trigger("click");
    await flushPromises();
    expect(postV2ray).toHaveBeenCalledOnce();
    expect(dialogState.stack).toHaveLength(0);
    expect(wrapper.get('[role="status"]').text()).toBe("Running");
    await control().trigger("click");
    await flushPromises();
    expect(deleteV2ray).not.toHaveBeenCalled();
    expect(dialogState.stack).toHaveLength(1);
    expect(dialogState.stack[0].component).toBe(ConfirmDialog);
    closeDialog(dialogState.stack[0].id, true);
    await flushPromises();
    expect(deleteV2ray).toHaveBeenCalledOnce();
    expect(wrapper.get('[role="status"]').text()).toBe("Ready");
    expect(getTouch).toHaveBeenCalledOnce();

    useAppStore().outboundName = "work";
    await flushPromises();
    expect(wrapper.get(".dashboard-connection").text()).toContain("Subscribed");
  });

  test("cancels stop without calling deleteV2ray and avoids stacking duplicate dialogs", async () => {
    vi.mocked(getTouch).mockResolvedValue(response(true));
    wrapper = mountWithApp(DashboardView);
    await flushPromises();
    expect(wrapper.get('[role="status"]').text()).toBe("Running");

    await control().trigger("click");
    await control().trigger("click");
    await flushPromises();
    expect(dialogState.stack).toHaveLength(1);
    expect(loadingState.open.size).toBe(0);
    expect(deleteV2ray).not.toHaveBeenCalled();

    closeDialog(dialogState.stack[0].id, false);
    await flushPromises();
    expect(deleteV2ray).not.toHaveBeenCalled();
    expect(wrapper.get('[role="status"]').text()).toBe("Running");
    expect(control().attributes("disabled")).toBeUndefined();
  });

  test("keeps the confirmed state while starting and prevents duplicate requests", async () => {
    // The project's ES library target predates Promise.withResolvers.
    let finish!: (value: TouchResponse) => void;
    const promise = new Promise<TouchResponse>((resolve) => {
      finish = resolve;
    });
    vi.mocked(postV2ray).mockReturnValue(promise);
    wrapper = mountWithApp(DashboardView);
    await flushPromises();
    await control().trigger("click");
    await control().trigger("click");
    expect(postV2ray).toHaveBeenCalledOnce();
    expect(wrapper.get('[role="status"]').text()).toBe("Ready");
    expect(control().attributes("disabled")).toBeDefined();
    expect(loadingState.open.size).toBe(1);
    finish(response(true));
    await flushPromises();
    expect(wrapper.get('[role="status"]').text()).toBe("Running");
    expect(loadingState.open.size).toBe(0);
  });

  test("refreshes confirmed state when the connection watcher wins", async () => {
    vi.mocked(watchConnected).mockResolvedValueOnce(undefined);
    vi.mocked(getTouch)
      .mockResolvedValueOnce(response())
      .mockResolvedValueOnce(response(true));
    wrapper = mountWithApp(DashboardView);
    await flushPromises();
    await control().trigger("click");
    await flushPromises();
    expect(wrapper.get('[role="status"]').text()).toBe("Running");
    expect(getTouch).toHaveBeenCalledTimes(2);
  });

  test("resumes a paused core and preserves state on a failed stop", async () => {
    vi.mocked(getTouch).mockResolvedValue({
      ...response(true),
      networkPaused: true,
    });
    wrapper = mountWithApp(DashboardView);
    await flushPromises();
    expect(wrapper.get('[role="status"]').text()).toBe("Waiting for network");
    await control().trigger("click");
    await flushPromises();
    expect(postV2ray).toHaveBeenCalledOnce();
    vi.mocked(deleteV2ray).mockRejectedValueOnce(new Error("Core is busy"));
    await control().trigger("click");
    await flushPromises();
    expect(dialogState.stack).toHaveLength(1);
    closeDialog(dialogState.stack[0].id, true);
    await flushPromises();
    expect(wrapper.get('[role="status"]').text()).toBe("Running");
    expect(noticeState.current?.text).toContain("Core is busy");
    expect(control().attributes("disabled")).toBeUndefined();
    expect(loadingState.open.size).toBe(0);
  });

  test("keeps start disabled and reports a failed load", async () => {
    vi.mocked(getTouch).mockRejectedValueOnce(new Error("Backend unreachable"));
    wrapper = mountWithApp(DashboardView);
    expect(control().attributes("disabled")).toBeDefined();
    await flushPromises();
    expect(wrapper.get('[role="alert"]').text()).toContain(
      "Backend unreachable",
    );
    expect(noticeState.current).toBeNull();
    expect(control().attributes("disabled")).toBeDefined();
  });

  test("offers the group editor for an empty group and saves its members", async () => {
    const dialogs = mountWithApp(DialogHost);
    vi.mocked(getTouch).mockResolvedValueOnce({
      ...response(),
      touch: { ...response().touch, connectedServer: [] },
    });
    wrapper = mountWithApp(DashboardView);
    await flushPromises();
    expect(wrapper.get(".dashboard-connection").text()).toContain(
      "This group has no nodes",
    );
    await button("Add or remove nodes").trigger("click");
    await flushPromises();
    const dialog = dialogs.getComponent(GroupMembersDialog);
    await dialog.findAll(".v-list-item")[0].trigger("click");
    await dialog
      .findAll("button")
      .find((b) => b.text() === "Save")!
      .trigger("click");
    await flushPromises();
    expect(putOutboundConnections).toHaveBeenCalledWith({
      outbound: "proxy",
      touches: [{ _type: "server", id: 1, sub: 0, outbound: "proxy" }],
    });
    dialogs.unmount();
  });

  test("names the proxy group in view on the card and switches it from there", async () => {
    vi.mocked(putOutboundActive).mockResolvedValueOnce({
      outbounds: ["proxy", "work"],
      activeOutbound: "work",
      effectiveOutbound: "work",
      outboundRev: 1,
    });
    wrapper = mountWithApp(DashboardView);
    useAppStore().setOutbounds(["proxy", "work"]);
    await flushPromises();
    const card = wrapper.get(".dashboard-connection");
    expect(card.text()).toContain("Proxy group");
    expect(card.text()).toContain("PROXY");
    await card
      .findAll("button")
      .find((b) => b.text() === "PROXY")!
      .trigger("click");
    await flushPromises();
    await listItem("WORK").dispatchEvent(
      new MouseEvent("click", { bubbles: true }),
    );
    await flushPromises();
    expect(putOutboundActive).toHaveBeenCalledWith({ outbound: "work" });
    expect(useAppStore().outboundName).toBe("work");
    expect(wrapper.get(".dashboard-connection").text()).toContain("Subscribed");
  });
  test("prefers a pinned member, then the best alive probe, then a single member", async () => {
    const data = response();
    data.touch.servers.push(
      { ...server("Fast"), id: 2 },
      { ...server("Dead"), id: 3 },
    );
    data.touch.connectedServer = [
      { _type: "server", id: 1, selected: true },
      { _type: "server", id: 2 },
      { _type: "server", id: 3 },
    ];
    vi.mocked(getTouch).mockResolvedValue(data);
    wrapper = mountWithApp(DashboardView);
    await flushPromises();
    const store = useAppStore();
    store.observatory.proxy = [1, 2, 3].map((id) => ({
      which: { _type: "server", id },
      alive: id !== 3,
      delay: id === 1 ? 90 : id === 2 ? 20 : 1,
      outbound_tag: "",
      last_seen_time: 0,
      last_try_time: 0,
    }));
    await flushPromises();
    const connection = () => wrapper.get(".dashboard-connection").text();
    expect(connection()).toContain("Standalone");
    expect(connection()).toContain("90 ms");
    store.connectedServer[0].selected = false;
    await flushPromises();
    expect(connection()).toContain("Fast");
    expect(connection()).toContain("20 ms");
    expect(
      wrapper
        .get(".dashboard-latency")
        .findAll(".v-list-item")
        .map((item) => item.text()),
    ).toEqual(["Fast20 ms", "Standalone90 ms", "DeadFailed"]);
    store.observatory = {};
    await flushPromises();
    expect(connection()).not.toContain("Fast");
    store.connectedServer = [{ _type: "server", id: 1 }];
    await flushPromises();
    expect(connection()).toContain("Standalone");
    // the latency tile tests every member, the node in use included
    vi.mocked(getNodeLatency).mockResolvedValueOnce({
      whiches: [{ _type: "server", id: 1, pingLatency: "17ms" }],
    });
    await wrapper
      .get(".dashboard-latency")
      .findAll("button")
      .find((b) => b.text() === "Test latency")!
      .trigger("click");
    await flushPromises();
    expect(getNodeLatency).toHaveBeenLastCalledWith(
      [{ _type: "server", id: 1 }],
      expect.any(AbortSignal),
    );
    expect(connection()).toContain("17ms");
  });

  test("chooses a member and returns to automatic routing through the picker", async () => {
    wrapper = mountWithApp(DashboardView);
    await flushPromises();
    const pinned = response();
    pinned.touch.connectedServer![0].selected = true;
    vi.mocked(putOutboundSelection)
      .mockResolvedValueOnce(pinned)
      .mockResolvedValueOnce(response());
    const menuItem = async (index: number) => {
      await wrapper
        .get(".dashboard-connection .dashboard-node-name")
        .trigger("click");
      await flushPromises();
      const items = [...document.querySelectorAll('[role="menuitemradio"]')];
      await new DOMWrapper(items[index]).trigger("click");
      await flushPromises();
    };
    await menuItem(1);
    expect(putOutboundSelection).toHaveBeenNthCalledWith(1, {
      outbound: "proxy",
      which: { _type: "server", id: 1 },
    });
    expect(wrapper.get(".dashboard-connection").text()).toContain("Pinned");
    await menuItem(0);
    expect(putOutboundSelection).toHaveBeenNthCalledWith(2, {
      outbound: "proxy",
      which: null,
    });
    expect(wrapper.get(".dashboard-connection").text()).not.toContain("Pinned");
  });

  test("autosaves the whole form from a quick control", async () => {
    wrapper = mountWithApp(DashboardView);
    await flushPromises();
    await wrapper
      .get('.dashboard-transparent input[type="checkbox"]')
      .setValue(true);
    await flushPromises();
    const saved = vi.mocked(putSetting).mock.calls[0][0];
    expect(saved).toMatchObject({
      transparent: "close",
      transparentType: "tproxy",
      pacMode: "routingA",
      logLevel: "info",
      portSharing: true,
      mux: 8,
      tunAutoRoute: true,
      subscriptionAutoUpdateIntervalHour: 0,
    });
    expect(putSetting).toHaveBeenCalledOnce();
  });

  test("updates all subscriptions sequentially and continues after an update fails", async () => {
    const data = response();
    data.touch.subscriptions[0].info =
      "Used 1 GiB / 10 GiB · Expires 2026-10-01";
    data.touch.subscriptions.push({
      ...data.touch.subscriptions[0],
      id: 2,
      host: "second.example",
    });
    vi.mocked(getTouch).mockResolvedValue(data);
    let reject!: (err: Error) => void;
    vi.mocked(putSubscription)
      .mockReturnValueOnce(
        new Promise((_resolve, fail) => {
          reject = fail;
        }),
      )
      .mockResolvedValueOnce(data);
    wrapper = mountWithApp(DashboardView);
    await flushPromises();
    expect(wrapper.get(".dashboard-subscriptions").text()).toContain(
      "1 GiB / 10 GiB",
    );
    // the card's loading bar is indeterminate; the usage bar carries the value
    expect(
      wrapper
        .findAll(".dashboard-subscriptions [role='progressbar']")
        .map((bar) => bar.attributes("aria-valuenow"))
        .filter((value) => value !== undefined),
    ).toContain("10");
    await button("Update all").trigger("click");
    expect(putSubscription).toHaveBeenCalledTimes(1);
    reject(new Error("Subscription unavailable"));
    await flushPromises();
    expect(
      vi.mocked(putSubscription).mock.calls.map(([which]) => which),
    ).toEqual([
      { _type: "subscription", id: 1 },
      { _type: "subscription", id: 2 },
    ]);
    expect(noticeState.current?.text).toContain("Subscription unavailable");
    expect(button("Update all").attributes("disabled")).toBeUndefined();
  });

  test("asks once and bypasses the proxy for every subscription in Update all", async () => {
    const data = response();
    data.touch.subscriptions.push({
      ...data.touch.subscriptions[0],
      id: 2,
      host: "second.example",
    });
    vi.mocked(getTouch).mockResolvedValue(data);
    vi.mocked(getSetting).mockResolvedValue({
      setting: {
        transparent: "close",
        transparentType: "tproxy",
        pacMode: "routingA",
        logLevel: "info",
        proxyModeWhenSubscribe: "proxy",
      },
      localGFWListVersion: "",
      localGeositeVersion: "",
    });
    vi.mocked(putSubscription).mockResolvedValue(data);
    wrapper = mountWithApp(DashboardView);
    await flushPromises();

    await button("Update all").trigger("click");
    await flushPromises();
    expect(putSubscription).not.toHaveBeenCalled();
    expect(dialogState.stack).toHaveLength(1);
    expect(dialogState.stack[0].props).toMatchObject({
      message: "The core is stopped. Update all subscriptions without the proxy?",
    });

    closeDialog(dialogState.stack[0].id, true);
    await flushPromises();

    expect(vi.mocked(putSubscription).mock.calls).toEqual([
      [{ _type: "subscription", id: 1 }, true],
      [{ _type: "subscription", id: 2 }, true],
    ]);
    expect(dialogState.stack).toHaveLength(0);
  });

  test("reports a failed bypass check and does not start Update all", async () => {
    vi.mocked(getSetting)
      .mockResolvedValueOnce({
        setting: {
          transparent: "close",
          transparentType: "tproxy",
          pacMode: "routingA",
          logLevel: "info",
        },
        localGFWListVersion: "",
        localGeositeVersion: "",
      })
      .mockRejectedValueOnce(new Error("settings unavailable"));
    wrapper = mountWithApp(DashboardView);
    await flushPromises();

    await button("Update all").trigger("click");
    await flushPromises();

    expect(noticeState.current?.text).toContain("settings unavailable");
    expect(putSubscription).not.toHaveBeenCalled();
    expect(dialogState.stack).toHaveLength(0);
    expect(button("Update all").attributes("disabled")).toBeUndefined();
  });

  test("ignores dead observatory zero-delay, syncs progress bars with measured errors, and guards layout", async () => {
    const data = response(true);
    data.touch.servers = [
      { ...server("IEPL-1"), id: 1, pingLatency: "" },
      { ...server("Fast08"), id: 2, pingLatency: "" },
      { ...server("Fast09"), id: 3, pingLatency: "" },
    ];
    data.touch.connectedServer = [
      { _type: "server", id: 1 },
      { _type: "server", id: 2 },
      { _type: "server", id: 3 },
    ];
    vi.mocked(getTouch).mockResolvedValue(data);
    wrapper = mountWithApp(DashboardView);
    await flushPromises();

    const store = useAppStore();
    store.observatory.proxy = [
      {
        which: { _type: "server", id: 1 },
        alive: true,
        delay: 120,
        outbound_tag: "",
        last_seen_time: 0,
        last_try_time: 0,
      },
      {
        which: { _type: "server", id: 2 },
        alive: false,
        delay: 0,
        outbound_tag: "",
        last_seen_time: 0,
        last_try_time: 0,
      },
      {
        which: { _type: "server", id: 3 },
        alive: false,
        delay: 0,
        outbound_tag: "",
        last_seen_time: 0,
        last_try_time: 0,
      },
    ];
    await flushPromises();

    const items = () =>
      wrapper.get(".dashboard-latency").findAll(".v-list-item");
    expect(items().map((item) => item.text())).toEqual([
      "IEPL-1120 ms",
      "Fast08Failed",
      "Fast09Failed",
    ]);
    expect(
      items()[1].get('[role="progressbar"]').attributes("aria-valuenow"),
    ).toBe("0");
    expect(items()[1].get(".dashboard-latency-value").classes()).toContain(
      "text-error",
    );

    const dnsErr =
      "lookup b76c5sh0-fde6.aws-agent.biz on 127.2.0.17:53: no such host";
    vi.mocked(getNodeLatency).mockResolvedValueOnce({
      whiches: [
        { _type: "server", id: 1, pingLatency: dnsErr },
        { _type: "server", id: 2, pingLatency: "176ms" },
        { _type: "server", id: 3, pingLatency: "141ms" },
      ],
    });
    await wrapper
      .get(".dashboard-latency")
      .findAll("button")
      .find((b) => b.text() === "Test latency")!
      .trigger("click");
    await flushPromises();

    const after = items();
    expect(after[0].get(".dashboard-latency-name").text()).toBe("IEPL-1");
    expect(after[0].get(".dashboard-latency-value").text()).toBe(dnsErr);
    expect(after[0].get(".dashboard-latency-value").attributes("title")).toBe(
      dnsErr,
    );
    expect(after[0].get(".dashboard-latency-value").classes()).toContain(
      "text-error",
    );
    // Failed measured latency must zero its bar instead of showing 100% from stale observatory delay.
    expect(
      after[0].get('[role="progressbar"]').attributes("aria-valuenow"),
    ).toBe("0");
    // Dead observatory members with numeric TCP pings show proportional bars in error state.
    expect(after[1].get(".dashboard-latency-name").text()).toBe("Fast09");
    expect(
      Number(after[1].get('[role="progressbar"]').attributes("aria-valuenow")),
    ).toBeCloseTo((141 / 176) * 100, 1);
    expect(after[1].get(".dashboard-latency-value").classes()).toContain(
      "text-error",
    );
    expect(after[2].get(".dashboard-latency-name").text()).toBe("Fast08");
    expect(
      after[2].get('[role="progressbar"]').attributes("aria-valuenow"),
    ).toBe("100");
    expect(
      wrapper.get(".dashboard-connection .dashboard-figures").classes(),
    ).toContain("text-error");
  });

  test("clears stale observatory data when the core stops", async () => {
    const data = response(true);
    data.touch.servers.push({ ...server("Fast"), id: 2 });
    data.touch.connectedServer = [
      { _type: "server", id: 1 },
      { _type: "server", id: 2 },
    ];
    vi.mocked(getTouch).mockResolvedValue(data);
    wrapper = mountWithApp(DashboardView);
    await flushPromises();

    const store = useAppStore();
    store.observatory.proxy = [
      {
        which: { _type: "server", id: 2 },
        alive: true,
        delay: 25,
        outbound_tag: "",
        last_seen_time: 0,
        last_try_time: 0,
      },
    ];
    await flushPromises();
    expect(wrapper.get(".dashboard-connection").text()).toContain("Fast");

    store.setRunning("stopped");
    await flushPromises();
    expect(store.observatory).toEqual({});
    expect(wrapper.get(".dashboard-connection").text()).not.toContain("Fast");
  });

  test("skips disabled subscriptions in Update all, prioritizes enabled ones, and omits them from GroupMembers", async () => {
    const dialogs = mountWithApp(DialogHost);
    const data = response();
    data.touch.subscriptions[0].disabled = true;
    data.touch.subscriptions.push({
      ...data.touch.subscriptions[0],
      id: 2,
      host: "active.example",
      address: "https://active.example/sub",
      disabled: false,
      servers: [{ ...server("ActiveNode"), _type: "subscriptionServer" }],
    });
    vi.mocked(getTouch).mockResolvedValue(data);
    vi.mocked(putSubscription).mockResolvedValue(data);
    wrapper = mountWithApp(DashboardView);
    await flushPromises();

    // Compact list puts enabled active.example first and shows Disabled badge on subscription.example.
    const rows = wrapper.findAll(".dashboard-subscriptions .v-list-item");
    expect(rows[0].text()).toContain("active.example");
    expect(rows[1].text()).toContain("Disabled");

    await button("Update all").trigger("click");
    await flushPromises();
    expect(
      vi.mocked(putSubscription).mock.calls.map(([which]) => which.id),
    ).toEqual([2]);

    // GroupMembersDialog must omit disabled subscription's node ("Subscribed").
    await button("Add or remove nodes").trigger("click");
    await flushPromises();
    const gmText = dialogs.getComponent(GroupMembersDialog).text();
    expect(gmText).toContain("Standalone");
    expect(gmText).toContain("ActiveNode");
    expect(gmText).not.toContain("Subscribed");
    dialogs.unmount();
  });

  test("shows Isolated status and reason tooltip even when TCP ping succeeds, then clears on recovery", async () => {
    const reason =
      'unsupported REALITY transport "ws": xray-core REALITY only supports raw/tcp, xhttp/splithttp, or grpc';
    const data = response(true);
    data.touch.servers = [
      { ...server("BadNode"), id: 1, pingLatency: "", isolatedReason: reason },
      { ...server("GoodNode"), id: 2, pingLatency: "25ms" },
    ];
    data.touch.connectedServer = [
      { _type: "server", id: 1 },
      { _type: "server", id: 2 },
    ];
    vi.mocked(getTouch).mockResolvedValueOnce(data);
    vi.mocked(getNodeLatency).mockResolvedValueOnce({
      whiches: [
        { _type: "server", id: 1, pingLatency: "12ms" },
        { _type: "server", id: 2, pingLatency: "25ms" },
      ],
    });
    wrapper = mountWithApp(DashboardView);
    await flushPromises();

    const items = () =>
      wrapper.get(".dashboard-latency").findAll(".v-list-item");
    expect(items()[0].get(".dashboard-latency-name").text()).toBe("GoodNode");
    expect(items()[0].get(".dashboard-latency-value").text()).toBe("25ms");
    expect(items()[1].get(".dashboard-latency-name").text()).toBe("BadNode");
    expect(items()[1].get(".dashboard-latency-value").text()).toBe("Isolated");
    expect(items()[1].get(".dashboard-latency-value").attributes("title")).toBe(
      reason,
    );
    expect(items()[1].get(".dashboard-latency-value").classes()).toContain(
      "text-error",
    );
    expect(
      items()[1].get('[role="progressbar"]').attributes("aria-valuenow"),
    ).toBe("0");

    // Simulate subscription update recovering BadNode (isolatedReason cleared).
    const recovered = response(true);
    recovered.touch.servers = [
      { ...server("BadNode"), id: 1, pingLatency: "18ms" },
      { ...server("GoodNode"), id: 2, pingLatency: "25ms" },
    ];
    recovered.touch.connectedServer = [
      { _type: "server", id: 1 },
      { _type: "server", id: 2 },
    ];
    vi.mocked(putSubscription).mockResolvedValueOnce(recovered);
    await button("Update all").trigger("click");
    await flushPromises();

    const after = items();
    expect(after[0].get(".dashboard-latency-name").text()).toBe("BadNode");
    expect(after[0].get(".dashboard-latency-value").text()).toBe("18ms");
    expect(after[0].get(".dashboard-latency-value").classes()).not.toContain(
      "text-error",
    );
  });

  test("follows live core observatorySelected node even when another member has lower latency", async () => {
    vi.useFakeTimers();
    try {
      const data = response(true);
      data.touch.servers = [
        { ...server("FastNode"), id: 1, pingLatency: "80ms" },
        { ...server("StickyNode"), id: 2, pingLatency: "104ms" },
      ];
      data.touch.connectedServer = [
        { _type: "server", id: 1, outbound: "proxy" },
        { _type: "server", id: 2, outbound: "proxy" },
      ];
      vi.mocked(getTouch).mockResolvedValueOnce(data);

      wrapper = mountWithApp(DashboardView);
      await flushPromises();

      const store = useAppStore();
      store.observatory = {
        proxy: [
          {
            alive: true,
            delay: 80,
            outbound_tag: "『FastNode』",
            which: { _type: "server", id: 1, outbound: "proxy" },
            last_seen_time: 100,
            last_try_time: 100,
          },
          {
            alive: true,
            delay: 104,
            outbound_tag: "『StickyNode』",
            which: { _type: "server", id: 2, outbound: "proxy" },
            last_seen_time: 100,
            last_try_time: 100,
          },
        ],
      };
      store.observatorySelected = {
        proxy: { _type: "server", id: 2, outbound: "proxy" },
      };
      store.observatoryMeta = {
        proxy: {
          strategy: "stickyleastping",
          selectedTag: "『StickyNode』",
        },
      };
      await vi.advanceTimersByTimeAsync(1300);
      await flushPromises();

      // Dashboard shows the core-selected sticky node instead of the 80ms fastest node.
      expect(wrapper.get(".dashboard-connection").text()).toContain(
        "StickyNode",
      );
      const callsBefore = vi.mocked(getEgress).mock.calls.length;

      // When core switches sticky node to FastNode, Dashboard updates and refreshes egress.
      store.observatorySelected = {
        proxy: { _type: "server", id: 1, outbound: "proxy" },
      };
      store.observatoryMeta = {
        proxy: {
          strategy: "stickyleastping",
          selectedTag: "『FastNode』",
        },
      };
      await vi.advanceTimersByTimeAsync(1300);
      await flushPromises();
      expect(wrapper.get(".dashboard-connection").text()).toContain("FastNode");
      expect(vi.mocked(getEgress).mock.calls.length).toBeGreaterThan(
        callsBefore,
      );
    } finally {
      vi.useRealTimers();
    }
  });
});
