// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { defineComponent, h, nextTick } from "vue";
import { flushPromises, type VueWrapper } from "@vue/test-utils";
import type * as Api from "@/api";
import {
  deleteV2ray,
  getOutbounds,
  getTouch,
  getVersion,
  postV2ray,
} from "@/api";
import type { TouchResponse } from "@/api/types";
import ConfirmDialog from "@/components/hosts/ConfirmDialog.vue";
import { closeAllBanners } from "@/composables/useBanner";
import {
  closeAllDialogs,
  closeDialog,
  dialogState,
} from "@/composables/useDialog";
import { closeAllLoadings, loadingState } from "@/composables/useLoading";
import { closeAllNotices } from "@/composables/useNotify";
import { useAppStore } from "@/stores/app";
import { mountWithApp } from "@/test/mount";
import AppShell from "./AppShell.vue";

const syncSpy = vi.fn().mockResolvedValue(undefined);

vi.mock("@/api", async (original) => ({
  ...(await original<typeof Api>()),
  getAccount: vi.fn().mockResolvedValue({ hasAnyAccounts: true }),
  getVersion: vi.fn(),
  getOutbounds: vi.fn(),
  getTouch: vi.fn(),
  postV2ray: vi.fn(),
  deleteV2ray: vi.fn(),
}));
vi.mock("@/api/connect", () => ({
  watchConnected: vi.fn((request: Promise<TouchResponse>) => request),
}));
const setTopicsSpy = vi.fn();

vi.mock("@/composables/useWebSocket", async (original) => ({
  ...(await original<typeof import("@/composables/useWebSocket")>()),
  createMessageSocket: vi.fn(() => ({
    start: vi.fn(),
    stop: vi.fn(),
    setTopics: setTopicsSpy,
  })),
}));
vi.mock("@/views/DashboardView.vue", () => ({
  default: defineComponent({
    name: "DashboardViewStub",
    setup(_, { expose }) {
      expose({ sync: syncSpy });
      return () => h("div", { class: "dashboard-stub" });
    },
  }),
}));

const touchResponse = (running: boolean): TouchResponse => ({
  running,
  networkPaused: false,
  touch: {
    servers: [],
    subscriptions: [],
    connectedServer: [],
  },
  activeOutbound: "proxy",
  effectiveOutbound: "proxy",
  outboundRev: 1,
});

function setViewportWidth(width: number) {
  Object.defineProperty(window, "innerWidth", {
    value: width,
    configurable: true,
    writable: true,
  });
  window.dispatchEvent(new Event("resize"));
}

let wrapper: VueWrapper | undefined;

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  sessionStorage.clear();
  localStorage.setItem("token", "header.eyJ1bmFtZSI6ImFkbWluIn0=.sig");
  localStorage.setItem("onboardingSeen", "1");
  closeAllDialogs();
  closeAllNotices();
  closeAllBanners();
  closeAllLoadings();
  vi.mocked(getVersion).mockResolvedValue({
    version: "2.5.18",
    foundNew: false,
    remoteVersion: "2.5.18",
    serviceValid: true,
    v5: true,
    coreVersionValid: true,
    coreVersionErr: "",
    loadBalanceValid: true,
    hasAccounts: true,
    lastKernelExit: null,
    lite: 0,
    docker: false,
    variant: "v2raya_core",
    coreVersion: "2.5.18",
    os: "linux",
    isRoot: false,
    tunSupported: false,
  });
  vi.mocked(getOutbounds).mockResolvedValue({
    outbounds: ["proxy"],
    activeOutbound: "proxy",
    effectiveOutbound: "proxy",
    outboundRev: 1,
  });
  vi.mocked(getTouch).mockResolvedValue(touchResponse(true));
  vi.mocked(postV2ray).mockResolvedValue(touchResponse(true));
  vi.mocked(deleteV2ray).mockResolvedValue(touchResponse(false));
});

afterEach(() => {
  wrapper?.unmount();
  wrapper = undefined;
  closeAllDialogs();
  closeAllNotices();
  closeAllBanners();
  closeAllLoadings();
  setViewportWidth(1280);
});

describe("AppShell stop-core confirmation (desktop & mobile)", () => {
  test("desktop header status button asks for confirmation before stopping and clears hover text", async () => {
    setViewportWidth(1280);
    wrapper = mountWithApp(AppShell);
    await flushPromises();
    const store = useAppStore();
    store.setRunning("running");
    await nextTick();

    const headerBtn = wrapper.get(".page__header button");
    expect(headerBtn.text()).toContain("Running");

    // Mouse hover previews "Stop" on desktop.
    await headerBtn.trigger("pointerenter", { pointerType: "mouse" });
    expect(headerBtn.text()).toContain("Stop");

    // Clicking resets hover text and opens the native confirmation dialog.
    await headerBtn.trigger("click");
    await flushPromises();
    expect(headerBtn.text()).toContain("Running");
    expect(deleteV2ray).not.toHaveBeenCalled();
    expect(loadingState.open.size).toBe(0);
    expect(dialogState.stack).toHaveLength(1);
    expect(dialogState.stack[0].component).toBe(ConfirmDialog);

    // Canceling keeps the core running.
    closeDialog(dialogState.stack[0].id, false);
    await flushPromises();
    expect(deleteV2ray).not.toHaveBeenCalled();
    expect(store.running).toBe("running");

    // Confirming stops the core and refreshes the active page.
    await headerBtn.trigger("click");
    await flushPromises();
    closeDialog(dialogState.stack[0].id, true);
    await flushPromises();
    expect(deleteV2ray).toHaveBeenCalledOnce();
    expect(store.running).toBe("stopped");
    expect(syncSpy).toHaveBeenCalled();
    expect(loadingState.open.size).toBe(0);
  });

  test("mobile app bar status button ignores touch hover and confirms stop without gating start", async () => {
    setViewportWidth(390);
    wrapper = mountWithApp(AppShell);
    await flushPromises();
    const store = useAppStore();
    store.setRunning("running");
    await nextTick();

    expect(wrapper.find(".page__header").exists()).toBe(false);
    const appBarBtn = wrapper.get(".v-app-bar button.text-none");

    // Touch pointerenter must not flip the mobile label to "Stop".
    await appBarBtn.trigger("pointerenter", { pointerType: "touch" });
    const visibleLabel = () =>
      appBarBtn
        .findAll(".bar__status > span")
        .find((span) => !span.classes().includes("bar__status-label--hidden"))
        ?.text();
    expect(visibleLabel()).toBe("Running");

    // Tapping opens confirmation dialog; cancel preserves running state.
    await appBarBtn.trigger("click");
    await flushPromises();
    expect(dialogState.stack).toHaveLength(1);
    expect(dialogState.stack[0].component).toBe(ConfirmDialog);
    expect(deleteV2ray).not.toHaveBeenCalled();

    closeDialog(dialogState.stack[0].id, false);
    await flushPromises();
    expect(store.running).toBe("running");
    expect(visibleLabel()).toBe("Running");

    // Tapping and confirming stops the core.
    await appBarBtn.trigger("click");
    await flushPromises();
    closeDialog(dialogState.stack[0].id, true);
    await flushPromises();
    expect(deleteV2ray).toHaveBeenCalledOnce();
    expect(store.running).toBe("stopped");

    // Starting again from stopped does not prompt for confirmation.
    await appBarBtn.trigger("click");
    await flushPromises();
    expect(dialogState.stack).toHaveLength(0);
    expect(postV2ray).toHaveBeenCalledOnce();
    expect(store.running).toBe("running");
  });

  test("scopes WebSocket topics by active view and drops high-frequency streams while hidden", async () => {
    const setHidden = (hidden: boolean) => {
      Object.defineProperty(document, "hidden", {
        value: hidden,
        configurable: true,
      });
      document.dispatchEvent(new Event("visibilitychange"));
    };
    setHidden(false);
    try {
      wrapper = mountWithApp(AppShell);
      await flushPromises();
      expect(setTopicsSpy).toHaveBeenLastCalledWith([
        "running_state",
        "catalog_changed",
        "traffic",
        "observatory",
      ]);

      const store = useAppStore();
      store.view = "proxies";
      await nextTick();
      expect(setTopicsSpy).toHaveBeenLastCalledWith([
        "running_state",
        "catalog_changed",
        "observatory",
      ]);

      store.view = "settings";
      await nextTick();
      expect(setTopicsSpy).toHaveBeenLastCalledWith([
        "running_state",
        "catalog_changed",
      ]);

      store.view = "dashboard";
      await nextTick();
      expect(setTopicsSpy).toHaveBeenLastCalledWith([
        "running_state",
        "catalog_changed",
        "traffic",
        "observatory",
      ]);

      setHidden(true);
      await nextTick();
      expect(setTopicsSpy).toHaveBeenLastCalledWith([
        "running_state",
        "catalog_changed",
      ]);

      setHidden(false);
      await nextTick();
      expect(setTopicsSpy).toHaveBeenLastCalledWith([
        "running_state",
        "catalog_changed",
        "traffic",
        "observatory",
      ]);
    } finally {
      setHidden(false);
    }
  });
});
