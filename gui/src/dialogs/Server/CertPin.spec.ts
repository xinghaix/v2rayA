// @vitest-environment happy-dom
import { afterEach, describe, expect, test, vi } from "vitest";
import { flushPromises, type VueWrapper } from "@vue/test-utils";
import type * as Api from "@/api";
import { getSharingAddress, postCertPinRefresh } from "@/api";
import { mountWithApp } from "@/test/mount";
import ServerDialog from "./index.vue";

vi.mock("@/api", async (original) => ({
  ...(await original<typeof Api>()),
  getSharingAddress: vi.fn(),
  postCertPinRefresh: vi.fn(),
  postImport: vi.fn().mockResolvedValue(undefined),
}));

let wrapper: VueWrapper;
afterEach(() => {
  wrapper?.unmount();
  vi.clearAllMocks();
});

describe("ServerDialog certificate pin actions", () => {
  test("displays autoPinnedCert for readonly subscription nodes and refreshes on click", async () => {
    const oldPin = "1".repeat(64);
    const newPin = "2".repeat(64);
    vi.mocked(getSharingAddress).mockResolvedValue({
      sharingAddress:
        "trojan://pw@iepl.example.com:10151?sni=m.ctrip.com&allowInsecure=1#IEPL-1",
    });
    vi.mocked(postCertPinRefresh).mockResolvedValue({
      certPin: {
        sha256: newPin,
        status: "pinned",
        systemValid: false,
        changed: true,
        reloaded: true,
      },
    });

    wrapper = mountWithApp(ServerDialog, {
      props: {
        which: { _type: "subscriptionServer", sub: 0, id: 1 },
        readonly: true,
        autoPinnedCert: oldPin,
        skipCertVerify: true,
      },
    });
    await flushPromises();
    expect(wrapper.text()).toContain(oldPin);

    const refreshBtn = wrapper
      .findAll("button")
      .find((b) => b.text().includes("Refresh certificate pin"))!;
    expect(refreshBtn).toBeDefined();
    await refreshBtn.trigger("click");
    await flushPromises();

    expect(postCertPinRefresh).toHaveBeenCalledWith({
      which: { _type: "subscriptionServer", sub: 0, id: 1 },
    });
    expect(wrapper.text()).toContain(newPin);
  });

  test("fetches peer certificate SHA-256 into standalone Trojan editor form", async () => {
    const fetchedPin = "a".repeat(64);
    vi.mocked(getSharingAddress).mockResolvedValue({
      sharingAddress:
        "trojan://pw@iepl.example.com:10151?sni=m.ctrip.com#Standalone-IEPL",
    });
    vi.mocked(postCertPinRefresh).mockResolvedValue({
      certPin: {
        sha256: fetchedPin,
        status: "pinned",
        systemValid: false,
      },
    });

    wrapper = mountWithApp(ServerDialog, {
      props: {
        which: { _type: "server", id: 1 },
        readonly: false,
      },
    });
    await flushPromises();

    const fetchBtn = wrapper
      .findAll("button")
      .find((b) => b.text().includes("Fetch certificate SHA-256"))!;
    expect(fetchBtn).toBeDefined();
    await fetchBtn.trigger("click");
    await flushPromises();

    expect(postCertPinRefresh).toHaveBeenCalledWith({
      protocol: "trojan",
      network: "tcp",
      address: "iepl.example.com",
      port: 10151,
      sni: "m.ctrip.com",
    });
    const pinInput = wrapper
      .findAll("input")
      .find((i) => (i.element as HTMLInputElement).value === fetchedPin);
    expect(pinInput).toBeDefined();
  });
});
