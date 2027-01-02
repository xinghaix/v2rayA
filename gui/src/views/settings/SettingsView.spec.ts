// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { DOMWrapper, flushPromises, type VueWrapper } from "@vue/test-utils";
import { defineComponent, h } from "vue";
import { VApp, VMain } from "vuetify/components";
import {
  getDnsRules,
  getOutbounds,
  getRemoteGFWListVersion,
  getSetting,
  getTproxyLanClients,
  getTproxyWhiteIpGroups,
  putSetting,
} from "@/api";
import type { Setting, VersionResponse } from "@/api/types";
import DialogHost from "@/components/hosts/DialogHost.vue";
import { closeAllDialogs } from "@/composables/useDialog";
import { useAppStore } from "@/stores/app";
import { mountWithApp } from "@/test/mount";
import SettingsView from "../SettingsView.vue";

vi.mock("@/api", () => ({
  getSetting: vi.fn(),
  getRemoteGFWListVersion: vi.fn(),
  getTproxyLanClients: vi.fn(),
  getTproxyWhiteIpGroups: vi.fn(),
  putSetting: vi.fn(),
  getDnsRules: vi.fn(),
  getOutbounds: vi.fn(),
  putDnsRules: vi.fn(),
}));

const loaded: Setting = {
  transparent: "proxy",
  transparentType: "tproxy",
  ipforward: true,
  portSharing: false,
  tproxyExcludedInterfaces: "docker*,veth*",
  tproxyDisableBridgeNf: false,
  tunAutoRoute: true,
  tunRouteShellType: "bash",
  tunRouteShellPath: "/bin/bash",
  tunSetupScript: "ip route add default dev tun0",
  tunTeardownScript: "ip route del default dev tun0",
  tunExcludeProcesses: "firefox,chrome",
  pacMode: "gfwlist",
  pacAutoUpdateMode: "auto_update_at_intervals",
  pacAutoUpdateIntervalHour: 24,
  subscriptionAutoUpdateMode: "auto_update_at_intervals",
  subscriptionAutoUpdateIntervalHour: 12,
  proxyModeWhenSubscribe: "direct",
  subscriptionUserAgent: "",
  subscriptionAutoRetryUA: true,
  autoPinSkipCertVerify: true,
  tcpFastOpen: "default",
  logLevel: "info",
  nodeProbeMode: "",
  nodeProbeUrl: "",
  inboundSniffing: "http,tls",
  routeOnly: true,
  muxOn: "yes",
  mux: 8,
  autoStartPolicy: "default",
  autoStartDelay: 0,
  autoStartMaxRetries: 0,
  autoStartRetryInterval: 5,
  autoStartRetryBackoff: true,
  autoStartMaxDuration: 120,
  memoryMode: "default",
};

let wrapper: VueWrapper;
beforeEach(() => {
  vi.mocked(getSetting).mockResolvedValue({
    // the DNS mode is the service's, and the settings page never sends it back
    setting: { ...loaded, dnsMode: "service" },
    localGFWListVersion: "2026-09-15",
    localGeositeVersion: "",
  });
  vi.mocked(getRemoteGFWListVersion).mockResolvedValue({
    remoteGFWListVersion: "2026-09-15",
  });
  vi.mocked(getTproxyLanClients).mockResolvedValue({
    mode: "all",
    entries: [],
  });
  vi.mocked(getTproxyWhiteIpGroups).mockResolvedValue({
    countryCodes: ["PRIVATE"],
    customIps: [],
  });
  vi.mocked(putSetting).mockResolvedValue(undefined);
  vi.mocked(getDnsRules).mockResolvedValue({ rules: [] });
  vi.mocked(getOutbounds).mockResolvedValue({ outbounds: ["proxy"] });
});
afterEach(() => {
  closeAllDialogs();
  wrapper?.unmount();
  vi.clearAllMocks();
});

async function mountPage() {
  wrapper = mountWithApp(
    defineComponent({
      setup: () => () =>
        h(VApp, null, () => [
          h(VMain, null, () => h(SettingsView)),
          h(DialogHost),
        ]),
    }),
  );
  useAppStore().version = {
    os: "linux",
    isRoot: true,
    tunSupported: true,
  } as VersionResponse;
  await flushPromises();
}

async function choose(label: string, option: string) {
  await wrapper.get(`button[aria-label^="${label}:"]`).trigger("click");
  await flushPromises();
  const item = [...document.querySelectorAll('[role="menuitemradio"]')].find(
    (entry) => entry.textContent?.trim() === option,
  );
  expect(item, `${label}: ${option}`).toBeDefined();
  await new DOMWrapper(item!).trigger("click");
  await flushPromises();
}

async function toggle(label: string, value: boolean) {
  await wrapper.get(`input[aria-label="${label}"]`).setValue(value);
  await flushPromises();
}

describe("settings list", () => {
  test("edits settings through the list and preserves the save request contract", async () => {
    await mountPage();
    await choose("Log Level", "Debug");
    await wrapper
      .get('input[aria-label="Update GFWList Regularly (Unit: hour)"]')
      .setValue("48");
    await wrapper.get('input[aria-label="Concurrency"]').setValue("16");
    // the dashboard's quick controls are here too, in the same form
    await toggle("Port Sharing", true);
    await choose("Transparent Proxy/System Proxy", "Off");
    expect(
      wrapper.find('input[aria-label="Excluded Interface Prefixes"]').exists(),
    ).toBe(false);
    await wrapper.get('button[type="submit"]').trigger("click");
    await flushPromises();
    expect(putSetting).toHaveBeenCalledExactlyOnceWith(
      {
        ...loaded,
        transparent: "close",
        portSharing: true,
        logLevel: "debug",
        pacAutoUpdateIntervalHour: 48,
        mux: 16,
      },
      { signal: expect.any(AbortSignal) },
    );
  });

  test("toggles global auto-pin for skip-cert-verify nodes", async () => {
    await mountPage();
    await toggle(
      "Auto-pin insecure TLS certificates (skip-cert-verify)",
      false,
    );
    await wrapper.get('button[type="submit"]').trigger("click");
    await flushPromises();
    expect(putSetting).toHaveBeenCalledWith(
      expect.objectContaining({
        autoPinSkipCertVerify: false,
      }),
      expect.anything(),
    );
  });

  test("saves a global proxy check URL and rejects invalid URLs", async () => {
    await mountPage();
    await choose("Node check mode", "Through proxy");
    const input = wrapper.get('input[aria-label="Test URL"]');
    await input.setValue("file:///tmp/test");
    await wrapper.get('button[type="submit"]').trigger("click");
    await flushPromises();
    expect(putSetting).not.toHaveBeenCalled();
    await input.setValue("https://example.com/probe");
    await wrapper.get('button[type="submit"]').trigger("click");
    await flushPromises();
    expect(putSetting).toHaveBeenCalledWith(
      expect.objectContaining({
        nodeProbeMode: "proxy",
        nodeProbeUrl: "https://example.com/probe",
      }),
      expect.anything(),
    );
  });

  test("keeps the custom URL when switching modes and accepts the default", async () => {
    await mountPage();
    expect(wrapper.find('input[aria-label="Test URL"]').exists()).toBe(false);
    await choose("Node check mode", "Through proxy");
    await wrapper
      .get('input[aria-label="Test URL"]')
      .setValue("https://example.com/probe");
    await choose("Node check mode", "To server");
    expect(wrapper.find('input[aria-label="Test URL"]').exists()).toBe(false);
    await choose("Node check mode", "Through proxy");
    expect(
      (wrapper.get('input[aria-label="Test URL"]').element as HTMLInputElement)
        .value,
    ).toBe("https://example.com/probe");
    await wrapper.get('input[aria-label="Test URL"]').setValue("");
    await wrapper.get('button[type="submit"]').trigger("click");
    await flushPromises();
    expect(putSetting).toHaveBeenCalledWith(
      expect.objectContaining({ nodeProbeMode: "proxy", nodeProbeUrl: "" }),
      expect.anything(),
    );
  });

  test("shows dependent rows and blocks saving invalid intervals", async () => {
    await mountPage();
    await choose("Sniffing", "Off");
    expect(wrapper.find('input[aria-label="RouteOnly"]').exists()).toBe(false);
    expect(wrapper.text()).not.toContain("Domains Excluded");
    await toggle("Multiplex", false);
    expect(wrapper.find('input[aria-label="Concurrency"]').exists()).toBe(
      false,
    );
    await wrapper
      .get('input[aria-label="Update GFWList Regularly (Unit: hour)"]')
      .setValue("0");
    await wrapper.get('button[type="submit"]').trigger("click");
    await flushPromises();
    expect(putSetting).not.toHaveBeenCalled();
    expect(wrapper.text()).toContain("Required");
    await wrapper
      .get('input[aria-label="Update GFWList Regularly (Unit: hour)"]')
      .setValue("12");
    await wrapper.get('button[type="submit"]').trigger("click");
    await flushPromises();
    expect(putSetting).toHaveBeenCalledOnce();
  });

  test("leaves the DNS mode to the DNS settings dialog", async () => {
    await mountPage();
    // the proxy section carries no DNS decision of its own; only the row that
    // opens the dialog mentions DNS
    expect(wrapper.findAll('button[aria-label*="DNS"]')).toHaveLength(0);
    const row = wrapper
      .findAll(".v-list-item")
      .find((item) => item.text().startsWith("DNS Settings"));
    expect(row).toBeDefined();
    await row!.trigger("click");
    await vi.dynamicImportSettled();
    await flushPromises();
    const dialog = new DOMWrapper(document.querySelector('[role="dialog"]')!);
    expect(
      dialog.findAllComponents({ name: "VSelect" })[0].props("modelValue"),
    ).toBe("service");
    closeAllDialogs();
    await toggle("Port Sharing", true);
    await wrapper.get('button[type="submit"]').trigger("click");
    await flushPromises();
    // a stale mode here would put back the decision the dialog has moved
    expect(putSetting).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ portSharing: true }),
      { signal: expect.any(AbortSignal) },
    );
    const body = vi.mocked(putSetting).mock.calls[0][0];
    expect(body).not.toHaveProperty("dnsMode");
    expect(body).not.toHaveProperty("dnsHijack");
  });

  test("opens the existing About content as a dismissible dialog", async () => {
    await mountPage();
    const about = wrapper
      .findAll(".v-list-item")
      .find((row) => row.find(".v-list-item-title").text() === "About");
    await about!.trigger("click");
    await vi.dynamicImportSettled();
    await flushPromises();
    const dialog = new DOMWrapper(document.querySelector('[role="dialog"]')!);
    expect(dialog.text()).toContain("Founded by @mzz2017");
    expect(dialog.find('a[href$="/discussions"]').exists()).toBe(true);
    const close = dialog
      .findAll("button")
      .find((button) => button.text() === "Close");
    await close!.trigger("click");
    await flushPromises();
    expect(document.querySelector('[role="dialog"]')).toBeNull();
  });

  test("shows the standard GeoSite date without treating it as a GFWList version", async () => {
    vi.mocked(getSetting).mockResolvedValue({
      setting: { ...loaded },
      localGFWListVersion: "",
      localGeositeVersion: "2026-09-16",
    });
    vi.mocked(getRemoteGFWListVersion).mockResolvedValue({
      remoteGFWListVersion: "2026-09-15",
    });
    await mountPage();
    expect(wrapper.text()).toContain("Local: 2026-09-16 (geosite)");
    expect(wrapper.text()).not.toContain(
      "Based on modified time of file which sometimes is after latest version online.",
    );
  });

  test("configures bounded startup auto-start policies and validates bounds", async () => {
    await mountPage();
    expect(
      wrapper.find('input[aria-label="Retry interval (s)"]').exists(),
    ).toBe(false);
    await choose(
      "Startup policy",
      "Recover (also after crash; keep manual stop)",
    );
    await wrapper.get('input[aria-label="Initial delay (s)"]').setValue("15");
    await wrapper.get('input[aria-label="Max retries"]').setValue("4");
    await flushPromises();
    expect(
      wrapper.find('input[aria-label="Retry interval (s)"]').exists(),
    ).toBe(true);
    await wrapper.get('input[aria-label="Retry interval (s)"]').setValue("10");
    await toggle("Exponential backoff", false);
    await wrapper
      .get('input[aria-label="Max retry duration (s)"]')
      .setValue("240");
    await wrapper.get('button[type="submit"]').trigger("click");
    await flushPromises();
    expect(putSetting).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        autoStartPolicy: "recover",
        autoStartDelay: 15,
        autoStartMaxRetries: 4,
        autoStartRetryInterval: 10,
        autoStartRetryBackoff: false,
        autoStartMaxDuration: 240,
      }),
      { signal: expect.any(AbortSignal) },
    );

    vi.mocked(putSetting).mockClear();
    await wrapper.get('input[aria-label="Max retries"]').setValue("25");
    await wrapper.get('button[type="submit"]').trigger("click");
    await flushPromises();
    expect(putSetting).not.toHaveBeenCalled();

    await choose("Startup policy", "Off (never auto-start on boot)");
    expect(wrapper.find('input[aria-label="Initial delay (s)"]').exists()).toBe(
      false,
    );
    expect(wrapper.find('input[aria-label="Max retries"]').exists()).toBe(
      false,
    );
  });

  test("shows scenario guidance for memory optimization modes and persists choice", async () => {
    await mountPage();
    expect(wrapper.text()).toContain("512 MiB+ RAM");

    await choose("Memory Optimization (GC)", "Balanced (GOGC=50)");
    expect(wrapper.text()).toContain("256–512 MiB");

    await wrapper.get('button[type="submit"]').trigger("click");
    await flushPromises();
    expect(putSetting).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ memoryMode: "balanced" }),
      { signal: expect.any(AbortSignal) },
    );

    await choose("Memory Optimization (GC)", "Low Memory (GOGC=25)");
    expect(wrapper.text()).toContain("under 256 MiB RAM");
  });

  test("toggles bridge-nf-call-iptables under TPROXY, shows Docker/sysctl guidance, and hides under Redirect", async () => {
    await mountPage();
    const label = "Disable bridge-nf-call-iptables in TPROXY";
    expect(wrapper.find(`input[aria-label="${label}"]`).exists()).toBe(true);

    await toggle(label, true);
    expect(wrapper.text()).toContain("privileged: true");
    expect(wrapper.text()).toContain(
      "- /proc/sys/net/bridge:/proc/sys/net/bridge:rw",
    );
    expect(wrapper.text()).toContain(
      "sysctl -w net.bridge.bridge-nf-call-iptables=0",
    );
    expect(wrapper.text()).toContain(
      "sysctl -w net.bridge.bridge-nf-call-ip6tables=0",
    );

    await wrapper.get('button[type="submit"]').trigger("click");
    await flushPromises();
    expect(putSetting).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ tproxyDisableBridgeNf: true }),
      { signal: expect.any(AbortSignal) },
    );

    await choose("Transparent Proxy/System Proxy Implementation", "redirect");
    expect(wrapper.find(`input[aria-label="${label}"]`).exists()).toBe(false);
  });

  test("shows direct whitelist IP groups summary chip on the settings row", async () => {
    vi.mocked(getTproxyWhiteIpGroups).mockResolvedValue({
      countryCodes: ["PRIVATE", "CLOUDFLARE"],
      customIps: ["172.30.0.0/16"],
    });
    await mountPage();
    expect(wrapper.text()).toContain("Private, Cloudflare, +1 custom");
  });
});
