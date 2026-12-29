// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { enableAutoUnmount, flushPromises } from "@vue/test-utils";
import { mountWithApp } from "@/test/mount";
import { closeAllNotices, noticeState } from "@/composables/useNotify";
import en from "@/locales/en";
import { parseLanClientInput } from "./lanClientsModel";

const api = vi.hoisted(() => ({
  getTproxyLanClients: vi.fn(),
  putTproxyLanClients: vi.fn(),
  getTproxyLanNeighbors: vi.fn(),
}));
vi.mock("@/api", () => api);

import TproxyLanClientsDialog from "./TproxyLanClients.vue";

enableAutoUnmount(afterEach);

beforeEach(() => {
  vi.resetAllMocks();
  closeAllNotices();
  api.getTproxyLanClients.mockResolvedValue({
    mode: "all",
    entries: [],
  });
  api.putTproxyLanClients.mockImplementation(async (body) => body);
  api.getTproxyLanNeighbors.mockResolvedValue({
    supported: true,
    neighbors: [
      {
        ip: "192.168.2.131",
        ipv6: "2408:824e:148:1e00::131",
        mac: "6A:07:6A:3D:14:C6",
        hostname: "Watch",
        iface: "br-lan",
        state: "reachable",
        source: "both",
      },
      {
        ip: "192.168.2.132",
        mac: "2A:ED:C2:3B:6E:61",
        hostname: "Mi-11",
        iface: "br-lan",
        state: "lease",
        source: "lease",
      },
    ],
  });
});

afterEach(() => {
  closeAllNotices();
});

function buttonByText(wrapper: ReturnType<typeof mountWithApp>, label: string) {
  const btn = wrapper
    .findAll("button")
    .find((candidate) => candidate.text().trim() === label);
  if (!btn) throw new Error(`button "${label}" not found`);
  return btn;
}

describe("lanClientsModel parser", () => {
  test("canonicalizes valid MAC, IPv4, CIDR, and IPv6 and rejects invalid inputs", () => {
    expect(parseLanClientInput("a4-83-e7-2b-91-04")).toEqual({
      value: "A4:83:E7:2B:91:04",
      type: "mac",
    });
    expect(parseLanClientInput("192.168.2.10")).toEqual({
      value: "192.168.2.10",
      type: "ipv4",
    });
    expect(parseLanClientInput("192.168.2.0/24")).toEqual({
      value: "192.168.2.0/24",
      type: "cidr",
    });
    expect(parseLanClientInput("2408:824E:148:1E00::1")).toEqual({
      value: "2408:824e:148:1e00::1",
      type: "ipv6",
    });
    expect(parseLanClientInput("00:00:00:00:00:00")).toBeNull();
    expect(parseLanClientInput("01:00:5e:00:00:01")).toBeNull();
    expect(parseLanClientInput("0.0.0.0/0")).toBeNull();
    expect(parseLanClientInput("192.168.2.1; whoami")).toBeNull();
  });
});

describe("the LAN device proxy control dialog", () => {
  test("switches to allowlist mode, picks a LAN neighbor by MAC, adds a manual IP, and saves", async () => {
    const w = mountWithApp(TproxyLanClientsDialog);
    await flushPromises();

    expect(api.getTproxyLanClients).toHaveBeenCalledOnce();
    expect(api.getTproxyLanNeighbors).toHaveBeenCalledOnce();

    // Switch to allowlist mode.
    const allowBtn = w
      .findAll('[role="radio"]')
      .find((el) => el.text().includes(en.tproxyLanClients.modes.allow));
    expect(allowBtn).toBeDefined();
    await allowBtn!.trigger("click");
    await flushPromises();

    // Allowlist mode defaults proxyLocal to false.
    const proxyLocalSwitch = w.get<HTMLInputElement>(
      `input[aria-label="${en.tproxyLanClients.proxyLocal.title}"]`,
    );
    expect(proxyLocalSwitch.element.checked).toBe(false);

    // Warning alert appears when allowlist has 0 enabled devices.
    expect(w.text()).toContain(en.tproxyLanClients.alerts.allowEmpty);

    // Open neighbor picker and add Watch by MAC.
    await buttonByText(w, en.tproxyLanClients.neighbors.show).trigger("click");
    await flushPromises();
    expect(w.text()).toContain("Watch");
    expect(w.text()).toContain("Mi-11");

    const addMacBtns = w
      .findAll("button")
      .filter((b) => b.text().trim() === en.tproxyLanClients.neighbors.addMac);
    expect(addMacBtns.length).toBe(2);
    await addMacBtns[0].trigger("click");
    await flushPromises();

    // Manually add an IPv4 entry and reject an invalid entry first.
    const textInputs = w.findAll<HTMLInputElement>(
      'input:not([type="checkbox"])',
    );
    await textInputs[0].setValue("bad-input");
    await buttonByText(w, en.tproxyLanClients.manualAdd.add).trigger("click");
    await flushPromises();
    expect(w.text()).toContain(en.tproxyLanClients.manualAdd.invalidAddress);

    await textInputs[0].setValue("192.168.2.50");
    await textInputs[1].setValue("FN-NAS");
    await buttonByText(w, en.tproxyLanClients.manualAdd.add).trigger("click");
    await flushPromises();

    // Save sends canonical entries + proxyLocal=false and emits close(true).
    await buttonByText(w, en.operations.save).trigger("click");
    await flushPromises();

    expect(api.putTproxyLanClients).toHaveBeenCalledWith({
      mode: "allow",
      proxyLocal: false,
      entries: [
        {
          value: "192.168.2.50",
          type: "ipv4",
          note: "FN-NAS",
          enabled: true,
        },
        {
          value: "6A:07:6A:3D:14:C6",
          type: "mac",
          note: "Watch",
          enabled: true,
        },
      ],
    });
    expect(noticeState.current?.text).toBe(en.tproxyLanClients.saved);
    expect(w.emitted("close")).toEqual([[true]]);
  });

  test("toggles proxyLocal explicitly and defaults deny mode to true", async () => {
    const w = mountWithApp(TproxyLanClientsDialog);
    await flushPromises();

    // Switch to deny mode -> proxyLocal defaults to true.
    const denyBtn = w
      .findAll('[role="radio"]')
      .find((el) => el.text().includes(en.tproxyLanClients.modes.deny));
    await denyBtn!.trigger("click");
    await flushPromises();

    const sw = w.get<HTMLInputElement>(
      `input[aria-label="${en.tproxyLanClients.proxyLocal.title}"]`,
    );
    expect(sw.element.checked).toBe(true);

    // Explicitly turn proxyLocal off and save.
    await sw.setValue(false);
    await flushPromises();
    await buttonByText(w, en.operations.save).trigger("click");
    await flushPromises();

    expect(api.putTproxyLanClients).toHaveBeenCalledWith({
      mode: "deny",
      proxyLocal: false,
      entries: [],
    });
  });

  test("disables save when initial load fails and recovers cleanly after retry", async () => {
    api.getTproxyLanClients
      .mockRejectedValueOnce(new Error("offline"))
      .mockResolvedValueOnce({
        mode: "allow",
        proxyLocal: false,
        entries: [
          {
            value: "6A:07:6A:3D:14:C6",
            type: "mac",
            note: "Watch",
            enabled: true,
          },
        ],
      });

    const w = mountWithApp(TproxyLanClientsDialog);
    await flushPromises();

    expect(w.text()).toContain("offline");
    const saveBtn = buttonByText(w, en.operations.save);
    expect(saveBtn.attributes("disabled")).toBeDefined();
    await saveBtn.trigger("click");
    await flushPromises();
    expect(api.putTproxyLanClients).not.toHaveBeenCalled();

    // Retrying loads the stored policy and re-enables saving without overwriting with defaults.
    await buttonByText(w, en.tproxyLanClients.retryLoad).trigger("click");
    await flushPromises();
    expect(api.getTproxyLanClients).toHaveBeenCalledTimes(2);
    expect(w.text()).toContain("6A:07:6A:3D:14:C6");

    await buttonByText(w, en.operations.save).trigger("click");
    await flushPromises();
    expect(api.putTproxyLanClients).toHaveBeenCalledWith({
      mode: "allow",
      proxyLocal: false,
      entries: [
        {
          value: "6A:07:6A:3D:14:C6",
          type: "mac",
          note: "Watch",
          enabled: true,
        },
      ],
    });
  });
});

