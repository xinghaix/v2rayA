// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { flushPromises } from "@vue/test-utils";
import type { VueWrapper } from "@vue/test-utils";
import type * as api from "@/api";
import { getEgress } from "@/api";
import type { EgressResponse } from "@/api/types";
import { closeAllNotices, noticeState } from "@/composables/useNotify";
import { copyText } from "@/lib/clipboard";
import { useAppStore } from "@/stores/app";
import { mountWithApp } from "@/test/mount";
import EgressCard from "./EgressCard.vue";
import {
  EGRESS_MASK_STORAGE_KEY,
  formatRegionName,
  maskEgressIp,
} from "./egress";

vi.mock("@/api", async (original) => ({
  ...(await original<typeof api>()),
  getEgress: vi.fn(),
}));
vi.mock("@/lib/clipboard", () => ({
  copyText: vi.fn(),
}));

let wrapper: VueWrapper;

function dualStackResponse(
  overrides: Partial<EgressResponse> = {},
): EgressResponse {
  return {
    direct: {
      ipv4: { ip: "223.104.68.142", countryCode: "CN" },
      ipv6: { ip: "2409:8a1e:6c32:1080::4f2a", countryCode: "CN" },
    },
    proxy: {
      running: true,
      activeOutbound: "proxy",
      effectiveOutbound: "proxy",
      group: "proxy",
      ipv4: { ip: "45.76.211.88", countryCode: "JP" },
      ipv6: { ip: "2400:6180:0:d0::19b:d001", countryCode: "JP" },
    },
    checkedAt: 1700000000000,
    ...overrides,
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  closeAllNotices();
  vi.mocked(copyText).mockResolvedValue(undefined);
  vi.mocked(getEgress).mockResolvedValue(dualStackResponse());
});

afterEach(() => {
  wrapper?.unmount();
  vi.useRealTimers();
});

describe("egress helpers", () => {
  test("maskEgressIp masks IPv4 and IPv6 addresses", () => {
    expect(maskEgressIp("223.104.68.142")).toBe("223.104.*.*");
    expect(maskEgressIp("2409:8a1e:6c32:1080::4f2a")).toBe("2409:8a1e:*:*");
    expect(maskEgressIp("2606::1")).toBe("2606:1:*:*");
  });

  test("formatRegionName localizes valid ISO-2 codes and skips invalid ones", () => {
    expect(formatRegionName("JP", "en")).toMatch(/Japan|JP/);
    expect(formatRegionName("cn", "zh")).toMatch(/中国|CN/);
    expect(formatRegionName("PRIVATE", "en")).toBe("");
    expect(formatRegionName(undefined, "en")).toBe("");
  });
});

describe("EgressCard", () => {
  test("defaults to masked IPs, toggles visibility with persistence, and copies full IP", async () => {
    wrapper = mountWithApp(EgressCard, {
      props: { nodeInUseKey: "" },
    });
    const store = useAppStore();
    store.setRunning("running");
    await flushPromises();

    // Hidden by default on first visit.
    expect(wrapper.text()).toContain("223.104.*.*");
    expect(wrapper.text()).toContain("2409:8a1e:*:*");
    expect(wrapper.text()).toContain("45.76.*.*");
    expect(wrapper.text()).toContain("2400:6180:*:*");
    expect(wrapper.text()).not.toContain("223.104.68.142");
    expect(wrapper.text()).not.toContain("45.76.211.88");

    // Clicking a masked row still copies the real public IP.
    const rows = wrapper.findAll(".egress-ip-row");
    expect(rows).toHaveLength(4);
    await rows[0].trigger("click");
    await flushPromises();
    expect(copyText).toHaveBeenCalledWith("223.104.68.142");
    expect(noticeState.current?.text).toContain("copied");

    // Clicking the eye button reveals full IPs and saves localStorage="false".
    const eyeBtn = wrapper.get('button[aria-pressed="true"]');
    await eyeBtn.trigger("click");
    await flushPromises();
    expect(localStorage.getItem(EGRESS_MASK_STORAGE_KEY)).toBe("false");
    expect(wrapper.text()).toContain("223.104.68.142");
    expect(wrapper.text()).toContain("2409:8a1e:6c32:1080::4f2a");
    expect(wrapper.text()).toContain("45.76.211.88");
    expect(wrapper.text()).toContain("2400:6180:0:d0::19b:d001");

    // Clicking again hides IPs and saves localStorage="true".
    await wrapper.get('button[aria-pressed="false"]').trigger("click");
    await flushPromises();
    expect(localStorage.getItem(EGRESS_MASK_STORAGE_KEY)).toBe("true");
    expect(wrapper.text()).toContain("223.104.*.*");
  });

  test("omits unavailable IPv4/IPv6 stacks and hides proxy IPs when core is stopped", async () => {
    vi.mocked(getEgress).mockResolvedValue(
      dualStackResponse({
        direct: {
          ipv4: { ip: "223.104.68.142", countryCode: "CN" },
          // no ipv6
        },
        proxy: {
          running: false,
          activeOutbound: "PROXY-JP",
          effectiveOutbound: "PROXY-JP",
          group: "PROXY-JP",
          unavailableReason: "stopped",
        },
      }),
    );

    wrapper = mountWithApp(EgressCard, {
      props: { nodeInUseKey: "" },
    });
    const store = useAppStore();
    store.setRunning("stopped");
    store.syncOutboundState({
      outbounds: ["proxy", "PROXY-JP"],
      activeOutbound: "PROXY-JP",
      effectiveOutbound: "PROXY-JP",
    });
    await flushPromises();

    const rows = wrapper.findAll(".egress-ip-row");
    expect(rows).toHaveLength(1);
    expect(wrapper.text()).toContain("v4");
    expect(wrapper.text()).not.toContain("v6");
    expect(wrapper.text()).toContain("PROXY-JP");
    expect(wrapper.text()).toContain("Core is not running");
  });

  test("manual refresh forces backend re-probe and active group switch re-queries", async () => {
    vi.useFakeTimers();
    wrapper = mountWithApp(EgressCard, {
      props: { nodeInUseKey: "" },
    });
    const store = useAppStore();
    store.setRunning("running");
    await flushPromises();

    expect(getEgress).toHaveBeenCalledTimes(1);

    // Click refresh button -> refresh: true.
    await wrapper
      .get('button[aria-label="Refresh egress IP"]')
      .trigger("click");
    await flushPromises();
    expect(getEgress).toHaveBeenLastCalledWith(
      { outbound: "proxy", refresh: true },
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    );

    // Switch active outbound group -> debounced automatic refresh with new group.
    vi.mocked(getEgress).mockResolvedValue(
      dualStackResponse({
        proxy: {
          running: true,
          activeOutbound: "US-STREAM",
          effectiveOutbound: "US-STREAM",
          group: "US-STREAM",
          ipv4: { ip: "104.28.194.61", countryCode: "US" },
        },
      }),
    );
    store.syncOutboundState({
      outbounds: ["proxy", "US-STREAM"],
      activeOutbound: "US-STREAM",
      effectiveOutbound: "US-STREAM",
      outboundRev: 2,
    });
    await flushPromises();
    vi.advanceTimersByTime(300);
    await flushPromises();

    expect(getEgress).toHaveBeenLastCalledWith(
      { outbound: "US-STREAM", refresh: false },
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    );
    expect(wrapper.text()).toContain("US-STREAM");
    expect(wrapper.text()).toContain("104.28.*.*");
  });
});
