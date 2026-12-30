// @vitest-environment happy-dom
import { describe, expect, it, vi, beforeEach } from "vitest";
import { flushPromises } from "@vue/test-utils";
import en from "@/locales/en.js";
import type { RequestRecord, RequestState } from "@/api/types";
import { mountWithApp } from "@/test/mount";
import {
  buildExportCsv,
  buildExportJson,
  buildRoutingASnippet,
  redactPath,
  redactSourceAddr,
} from "./model";

const apiMocks = vi.hoisted(() => ({
  getRequests: vi.fn(),
  putRequestsConfig: vi.fn(),
  deleteRequests: vi.fn(),
  postCloseRequests: vi.fn(),
}));

vi.mock("@/api", () => apiMocks);

import RequestsView from "@/views/RequestsView.vue";
import { useAppStore } from "@/stores/app";

function makeState(overrides: Partial<RequestState> = {}): RequestState {
  return {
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
    ...overrides,
  };
}

function makeRecord(overrides: Partial<RequestRecord> = {}): RequestRecord {
  return {
    id: 1,
    seq: 1,
    timestampMs: 1735400000000,
    kind: "tls",
    network: "TCP",
    protocol: "TLS",
    host: "api.github.com",
    port: 443,
    status: "closed",
    ttfbMs: 36,
    durationMs: 142,
    upBytes: 1200,
    downBytes: 8400,
    inboundTag: "rule-http",
    inboundProto: "http",
    sourceAddr: "192.168.1.24:54321",
    ruleTag: "whitelist:geolocation-!cn",
    ruleDesc: "geosite:geolocation-!cn",
    group: "PROXY-JP",
    strategy: "leastPing",
    outboundTag: "『JP-Tokyo-01』",
    effectiveNode: "JP-Tokyo-01",
    effectiveProto: "vless",
    chain: [
      { tag: "relay-hk", label: "HK-Relay", proto: "shadowsocks", role: "dialerProxy" },
      { tag: "『JP-Tokyo-01』", label: "JP-Tokyo-01", proto: "vless", role: "outbound" },
    ],
    ...overrides,
  };
}

function mountView(windowWidth = 1280) {
  Object.defineProperty(window, "innerWidth", {
    writable: true,
    configurable: true,
    value: windowWidth,
  });
  window.dispatchEvent(new Event("resize"));
  const wrapper = mountWithApp(RequestsView);
  const store = useAppStore();
  store.setRunning("running");
  return wrapper;
}

describe("requests model helpers", () => {
  it("redacts sensitive query params and source IPs cleanly", () => {
    expect(redactPath("/api?token=abc123&page=1", true)).toBe(
      "/api?token=[REDACTED]&page=1",
    );
    expect(redactPath("/api?token=abc123", false)).toBe("/api?token=abc123");
    expect(redactSourceAddr("192.168.1.42:51234", true)).toBe("192.168.1.x");
    expect(redactSourceAddr("2001:db8::1", true)).toBe("[redacted-ipv6]");
  });

  it("exports valid JSON and UTF-8 BOM CSV with chain info", () => {
    const rec = makeRecord({
      kind: "http",
      method: "GET",
      path: "/v1/data?api_key=secret99",
      httpStatus: 200,
    });
    const json = JSON.parse(
      buildExportJson([rec], { redactQuery: true, redactIp: true }),
    );
    expect(json[0].path).toBe("/v1/data?api_key=[REDACTED]");
    expect(json[0].sourceAddr).toBe("192.168.1.x");
    expect(json[0].chain).toHaveLength(2);

    const csv = buildExportCsv([rec], { redactQuery: true, redactIp: false });
    expect(csv.startsWith("\uFEFFid,time,")).toBe(true);
    expect(csv).toContain("api_key=[REDACTED]");
    expect(csv).toContain("HK-Relay(shadowsocks) -> JP-Tokyo-01(vless)");
    expect(buildRoutingASnippet(rec)).toBe("domain(suffix:api.github.com) -> PROXY-JP");
  });
});

describe("RequestsView", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("renders default-off empty state and enables capture on CTA click", async () => {
    apiMocks.getRequests
      .mockResolvedValueOnce({
        running: true,
        state: makeState({ enabled: false }),
        records: [],
        fullSync: true,
      })
      .mockResolvedValueOnce({
        running: true,
        state: makeState({ enabled: true, totalCount: 1, latestSeq: 1, estMemoryBytes: 2048 }),
        records: [makeRecord()],
        fullSync: true,
      });
    apiMocks.putRequestsConfig.mockResolvedValueOnce({
      running: true,
      state: makeState({ enabled: true }),
    });

    const wrapper = mountView(1280);
    await flushPromises();

    expect(wrapper.text()).toContain(en.requests.empty.offTitle);
    const startBtn = wrapper
      .findAll("button")
      .find((b) => b.text().includes(en.requests.empty.startCapture));
    expect(startBtn).toBeTruthy();
    await startBtn!.trigger("click");
    await flushPromises();

    expect(apiMocks.putRequestsConfig).toHaveBeenCalledWith({ enabled: true });
    expect(wrapper.find(".req-table").exists()).toBe(true);
    expect(wrapper.text()).toContain("api.github.com:443");
    expect(wrapper.text()).toContain("JP-Tokyo-01");
    wrapper.unmount();
  });

  it("defaults to Card view on narrow mobile screens and supports switching to List", async () => {
    apiMocks.getRequests.mockResolvedValue({
      running: true,
      state: makeState({ enabled: true, totalCount: 1, latestSeq: 1, estMemoryBytes: 1024 }),
      records: [makeRecord()],
      fullSync: true,
    });

    const wrapper = mountView(390);
    await flushPromises();

    expect(wrapper.find(".req-cards").exists()).toBe(true);
    expect(wrapper.find(".req-table").exists()).toBe(false);

    const listBtn = wrapper.find(`button[aria-label="${en.proxies.list}"]`);
    expect(listBtn.exists()).toBe(true);
    await listBtn.trigger("click");
    await flushPromises();

    expect(wrapper.find(".req-table").exists()).toBe(true);
    expect(wrapper.find(".req-cards").exists()).toBe(false);
    wrapper.unmount();
  });

  it("opens detail dialog when clicking a request card", async () => {
    apiMocks.getRequests.mockResolvedValue({
      running: true,
      state: makeState({ enabled: true, activeCount: 1, totalCount: 1, latestSeq: 1, estMemoryBytes: 1024 }),
      records: [makeRecord({ status: "active" })],
      fullSync: true,
    });

    const wrapper = mountView(390);
    await flushPromises();

    const card = wrapper.find(".req-card");
    expect(card.exists()).toBe(true);
    await card.trigger("click");
    await flushPromises();

    // Detail dialog teleports to overlay container; check component state via child prop.
    const dialog = wrapper.findComponent({ name: "RequestDetailDialog" });
    expect(dialog.props("modelValue")).toBe(true);
    expect(dialog.props("record")?.host).toBe("api.github.com");
    wrapper.unmount();
  });

  it("copies host, RoutingA rule, and export payload over plain HTTP without navigator.clipboard", async () => {
    const originalSecure = window.isSecureContext;
    const originalClipboard = navigator.clipboard;
    const originalExec = document.execCommand;
    const execCommand = vi.fn().mockReturnValue(true);
    Object.defineProperty(window, "isSecureContext", {
      value: false,
      configurable: true,
    });
    Object.defineProperty(navigator, "clipboard", {
      value: undefined,
      configurable: true,
    });
    Object.defineProperty(document, "execCommand", {
      value: execCommand,
      configurable: true,
      writable: true,
    });

    const { closeAllNotices, noticeState } =
      await import("@/composables/useNotify");
    const RequestDetailDialog = (await import("./RequestDetailDialog.vue"))
      .default;
    const RequestExportDialog = (await import("./RequestExportDialog.vue"))
      .default;
    closeAllNotices();

    const record = makeRecord({ host: "fan.571589.xyz", group: "proxy" });
    const detail = mountWithApp(RequestDetailDialog, {
      props: {
        modelValue: true,
        record,
        hasPrev: false,
        hasNext: false,
        positionLabel: "1 / 1",
      },
    });
    await flushPromises();

    const findOverlayButton = (label: string) =>
      Array.from(document.querySelectorAll<HTMLButtonElement>("button")).find(
        (btn) => btn.textContent?.includes(label),
      );

    const copyHostBtn = findOverlayButton(en.requests.copyHost);
    expect(copyHostBtn).toBeTruthy();
    copyHostBtn!.click();
    await flushPromises();
    expect(noticeState.current?.kind).toBe("success");

    closeAllNotices();
    const copyRuleBtn = findOverlayButton(en.requests.copyRule);
    expect(copyRuleBtn).toBeTruthy();
    copyRuleBtn!.click();
    await flushPromises();
    expect(noticeState.current?.kind).toBe("success");
    detail.unmount();

    closeAllNotices();
    const exporter = mountWithApp(RequestExportDialog, {
      props: {
        modelValue: true,
        filteredRecords: [record],
        allRecords: [record],
      },
    });
    await flushPromises();
    const copyExportBtn = findOverlayButton(en.requests.export.copy);
    expect(copyExportBtn).toBeTruthy();
    copyExportBtn!.click();
    await flushPromises();
    expect(noticeState.current?.kind).toBe("success");
    expect(execCommand).toHaveBeenCalledTimes(3);

    exporter.unmount();
    closeAllNotices();
    Object.defineProperty(window, "isSecureContext", {
      value: originalSecure,
      configurable: true,
    });
    Object.defineProperty(navigator, "clipboard", {
      value: originalClipboard,
      configurable: true,
    });
    Object.defineProperty(document, "execCommand", {
      value: originalExec,
      configurable: true,
      writable: true,
    });
  });
});
