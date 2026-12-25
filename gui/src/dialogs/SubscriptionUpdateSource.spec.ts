// @vitest-environment happy-dom
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { flushPromises, type VueWrapper } from "@vue/test-utils";
import { VSelect } from "vuetify/components";
import type * as Api from "@/api";
import { getSetting, putSubscription } from "@/api";
import { closeAllDialogs } from "@/composables/useDialog";
import { closeAllNotices } from "@/composables/useNotify";
import { useAppStore } from "@/stores/app";
import { mountWithApp } from "@/test/mount";
import SubscriptionUpdateSource from "./SubscriptionUpdateSource.vue";

vi.mock("@/api", async (original) => ({
  ...(await original<typeof Api>()),
  getSetting: vi.fn(),
  putSubscription: vi.fn(),
}));

const subscription = {
  id: 2,
  _type: "subscription" as const,
  host: "example.test",
  address: "https://example.test/old",
  status: "",
  info: "",
  servers: [],
  autoSelect: false,
};

let wrapper: VueWrapper;
beforeEach(() => {
  vi.clearAllMocks();
  closeAllDialogs();
  closeAllNotices();
  vi.mocked(getSetting).mockResolvedValue({
    setting: {
      transparent: "close",
      transparentType: "tproxy",
      pacMode: "whitelist",
      logLevel: "info",
      proxyModeWhenSubscribe: "direct",
    },
    localGFWListVersion: "",
    localGeositeVersion: "",
  });
  vi.mocked(putSubscription).mockResolvedValue({
    fetchMeta: { route: "offline", nodeCount: 3 },
  } as never);
  wrapper = mountWithApp(SubscriptionUpdateSource, { props: { subscription } });
  useAppStore().setRunning("running");
});
afterEach(() => {
  wrapper.unmount();
  closeAllDialogs();
  closeAllNotices();
});

test("atomically replaces subscription URL and updates", async () => {
  await wrapper.get("textarea").setValue("https://example.test/new-token");
  await wrapper
    .findAll("button")
    .find((b) => b.text() === "Replace and update")!
    .trigger("click");
  await flushPromises();
  expect(putSubscription).toHaveBeenCalledWith(
    { _type: "subscription", id: 2 },
    expect.objectContaining({ address: "https://example.test/new-token" }),
  );
  expect(wrapper.emitted("close")).toEqual([[true]]);
});

test("updates subscription in place from pasted offline content", async () => {
  await wrapper
    .findAll("button")
    .find((b) => b.text() === "Local file / text")!
    .trigger("click");
  await flushPromises();
  await wrapper
    .get("textarea")
    .setValue(
      "proxies:\n  - {name: A, type: trojan, server: a.test, port: 443, password: p}",
    );
  await wrapper
    .findAll("button")
    .find((b) => b.text() === "Update offline")!
    .trigger("click");
  await flushPromises();
  expect(putSubscription).toHaveBeenCalledWith(
    { _type: "subscription", id: 2 },
    expect.objectContaining({
      content: expect.stringContaining("proxies:"),
    }),
  );
  expect(wrapper.emitted("close")).toEqual([[true]]);
});

test("explicitly sends empty userAgent when clearing saved UA back to follow global", async () => {
  wrapper.unmount();
  wrapper = mountWithApp(SubscriptionUpdateSource, {
    props: {
      subscription: { ...subscription, userAgent: "clash_meta" },
    },
  });
  useAppStore().setRunning("running");
  const selects = wrapper.findAllComponents(VSelect);
  selects[1].vm.$emit("update:modelValue", "");
  await flushPromises();
  await wrapper
    .findAll("button")
    .find((b) => b.text() === "Replace and update")!
    .trigger("click");
  await flushPromises();
  expect(putSubscription).toHaveBeenCalledWith(
    { _type: "subscription", id: 2 },
    expect.objectContaining({
      address: "https://example.test/old",
      userAgent: "",
    }),
  );
});
