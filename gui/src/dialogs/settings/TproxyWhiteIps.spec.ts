// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { enableAutoUnmount, flushPromises } from "@vue/test-utils";
import { mountWithApp } from "@/test/mount";
import { closeAllNotices, noticeState } from "@/composables/useNotify";
import en from "@/locales/en";

const api = vi.hoisted(() => ({
  getTproxyWhiteIpGroups: vi.fn(),
  putTproxyWhiteIpGroups: vi.fn(),
}));
vi.mock("@/api", () => api);

import TproxyWhiteIpsDialog from "./TproxyWhiteIps.vue";

enableAutoUnmount(afterEach);

beforeEach(() => {
  vi.resetAllMocks();
  closeAllNotices();
  api.getTproxyWhiteIpGroups.mockResolvedValue({
    countryCodes: ["PRIVATE", "CLOUDFLARE"],
    customIps: ["172.30.0.0/16"],
  });
  api.putTproxyWhiteIpGroups.mockImplementation(async (body) => body);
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

describe("the direct whitelist IP groups dialog", () => {
  test("warns on CLOUDFLARE/US, rejects /0 CIDRs, and notifies after live save", async () => {
    const w = mountWithApp(TproxyWhiteIpsDialog);
    await flushPromises();

    expect(api.getTproxyWhiteIpGroups).toHaveBeenCalledOnce();
    // Initial CLOUDFLARE selection shows the overseas bypass warning.
    expect(w.text()).toContain(en.tproxyWhiteIpGroups.overseasBypassWarning);

    // Deselect CLOUDFLARE -> warning disappears.
    const cfChip = w
      .findAll(".v-chip")
      .find((c) => c.text().trim() === en.tproxyWhiteIpGroups.cloudflare);
    expect(cfChip).toBeDefined();
    await cfChip!.trigger("click");
    await flushPromises();
    expect(w.text()).not.toContain(
      en.tproxyWhiteIpGroups.overseasBypassWarning,
    );

    // Wildcard /0 CIDR is rejected client-side.
    const textarea = w.get<HTMLTextAreaElement>("textarea");
    await textarea.setValue("0.0.0.0/0");
    await flushPromises();
    expect(w.text()).toContain(en.tproxyWhiteIpGroups.invalidCustomIps);
    expect(
      buttonByText(w, en.operations.save).attributes("disabled"),
    ).toBeDefined();

    // Valid CIDR clears error and saves with live-apply toast.
    await textarea.setValue("172.30.0.0/16\nfd00:dead:beef::/48");
    await flushPromises();
    await buttonByText(w, en.operations.save).trigger("click");
    await flushPromises();

    expect(api.putTproxyWhiteIpGroups).toHaveBeenCalledWith({
      countryCodes: ["PRIVATE"],
      customIps: ["172.30.0.0/16", "fd00:dead:beef::/48"],
    });
    expect(noticeState.current?.text).toBe(en.tproxyWhiteIpGroups.saved);
    expect(w.emitted("close")).toEqual([[true]]);
  });

  test("sends NONE sentinel when all built-in groups are deselected", async () => {
    api.getTproxyWhiteIpGroups.mockResolvedValue({
      countryCodes: ["NONE"],
      customIps: [],
    });
    const w = mountWithApp(TproxyWhiteIpsDialog);
    await flushPromises();

    expect(w.text()).not.toContain(
      en.tproxyWhiteIpGroups.overseasBypassWarning,
    );
    await buttonByText(w, en.operations.save).trigger("click");
    await flushPromises();

    expect(api.putTproxyWhiteIpGroups).toHaveBeenCalledWith({
      countryCodes: ["NONE"],
      customIps: [],
    });
    expect(noticeState.current?.text).toBe(en.tproxyWhiteIpGroups.saved);
  });
});
