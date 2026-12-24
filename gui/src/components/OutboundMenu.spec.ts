// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { flushPromises, type VueWrapper } from "@vue/test-utils";
import type * as Api from "@/api";
import { getOutbounds, putOutboundActive } from "@/api";
import { ApiError } from "@/api/client";
import { mountWithApp } from "@/test/mount";
import { useAppStore } from "@/stores/app";
import { noticeState, closeAllNotices } from "@/composables/useNotify";
import OutboundMenu from "./OutboundMenu.vue";

vi.mock("@/api", async (original) => ({
  ...(await original<typeof Api>()),
  getOutbounds: vi.fn(),
  putOutboundActive: vi.fn(),
}));

let wrapper: VueWrapper;

const menuItems = () => [
  ...document.body.querySelectorAll<HTMLElement>(".v-list-item"),
];
const menuItem = (text: string) =>
  menuItems().find((el) => el.textContent?.includes(text))!;

beforeEach(() => {
  localStorage.clear();
  vi.clearAllMocks();
  closeAllNotices();
});

afterEach(() => {
  wrapper?.unmount();
  closeAllNotices();
  vi.useRealTimers();
});

describe("OutboundMenu one-click active switching", () => {
  test("calls PUT /outboundActive, syncs store/localStorage, and ignores stale outboundRev", async () => {
    vi.mocked(putOutboundActive).mockResolvedValue({
      outbounds: ["proxy", "PROXY-JP", "PROXY_US"],
      activeOutbound: "PROXY-JP",
      effectiveOutbound: "PROXY-JP",
      outboundRev: 5,
    });
    wrapper = mountWithApp(OutboundMenu, { props: { variant: "chip" } });
    const store = useAppStore();
    store.syncOutboundState({
      outbounds: ["proxy", "PROXY-JP", "PROXY_US"],
      activeOutbound: "proxy",
      effectiveOutbound: "proxy",
      outboundRev: 4,
    });
    store.setRunning("running");
    await flushPromises();

    await wrapper.get("button").trigger("click");
    await flushPromises();
    menuItem("PROXY-JP").click();
    await flushPromises();

    expect(putOutboundActive).toHaveBeenCalledWith({ outbound: "PROXY-JP" });
    expect(store.activeOutbound).toBe("PROXY-JP");
    expect(store.outboundName).toBe("PROXY-JP");
    expect(store.effectiveOutbound).toBe("PROXY-JP");
    expect(store.outboundRev).toBe(5);
    expect(localStorage.getItem("outboundName")).toBe("PROXY-JP");
    expect(wrapper.emitted("changed")).toHaveLength(1);

    // Older out-of-order response must be dropped.
    const applied = store.syncOutboundState({
      activeOutbound: "proxy",
      effectiveOutbound: "proxy",
      outboundRev: 4,
    });
    expect(applied).toBe(false);
    expect(store.activeOutbound).toBe("PROXY-JP");
    expect(store.outboundName).toBe("PROXY-JP");
  });

  test("recovers from transient TUN/transparent network reset when backend committed the switch", async () => {
    vi.useFakeTimers();
    vi.mocked(putOutboundActive).mockRejectedValueOnce(
      new ApiError("network", "Connection reset", "/api/outboundActive"),
    );
    vi.mocked(getOutbounds).mockResolvedValueOnce({
      outbounds: ["proxy", "PROXY-JP"],
      activeOutbound: "PROXY-JP",
      effectiveOutbound: "PROXY-JP",
      outboundRev: 2,
    });

    wrapper = mountWithApp(OutboundMenu, { props: { variant: "chip" } });
    const store = useAppStore();
    store.syncOutboundState({
      outbounds: ["proxy", "PROXY-JP"],
      activeOutbound: "proxy",
      effectiveOutbound: "proxy",
      outboundRev: 1,
    });
    await flushPromises();

    await wrapper.get("button").trigger("click");
    await flushPromises();
    menuItem("PROXY-JP").click();
    await vi.advanceTimersByTimeAsync(700);
    await flushPromises();

    expect(getOutbounds).toHaveBeenCalledOnce();
    expect(store.activeOutbound).toBe("PROXY-JP");
    expect(noticeState.current).toBeNull();
  });

  test("keeps previous active group and warns when backend rejects switch", async () => {
    vi.mocked(putOutboundActive).mockRejectedValueOnce(
      new ApiError("http", "invalid config", "/api/outboundActive", {
        status: 400,
      }),
    );
    wrapper = mountWithApp(OutboundMenu, { props: { variant: "chip" } });
    const store = useAppStore();
    store.syncOutboundState({
      outbounds: ["proxy", "PROXY-JP"],
      activeOutbound: "proxy",
      effectiveOutbound: "proxy",
      outboundRev: 1,
    });
    await flushPromises();

    await wrapper.get("button").trigger("click");
    await flushPromises();
    menuItem("PROXY-JP").click();
    await flushPromises();

    expect(store.activeOutbound).toBe("proxy");
    expect(store.outboundName).toBe("proxy");
    expect(noticeState.current?.text).toContain("invalid config");
  });
});
