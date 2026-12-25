// @vitest-environment happy-dom
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { flushPromises, type VueWrapper } from "@vue/test-utils";
import { VSelect, VSwitch } from "vuetify/components";
import type * as Api from "@/api";
import { getSetting, putSetting } from "@/api";
import { mountWithApp } from "@/test/mount";
import { defaultForm } from "@/views/settings/model";
import SubscriptionSettings from "./SubscriptionSettings.vue";

vi.mock("@/api", async (original) => ({
  ...(await original<typeof Api>()),
  getSetting: vi.fn(),
  putSetting: vi.fn(),
}));
vi.mock("@/api/connect", () => ({
  watchConnected: vi.fn((request: Promise<unknown>) => request),
}));
const loaded = {
  ...defaultForm(),
  transparent: "proxy",
  pacMode: "routingA",
  mux: 12,
  subscriptionAutoUpdateMode: "auto_update",
  subscriptionAutoUpdateIntervalHour: 6,
  proxyModeWhenSubscribe: "pac",
  subscriptionUserAgent: "",
  subscriptionAutoRetryUA: true,
};
let wrapper: VueWrapper;
beforeEach(async () => {
  vi.clearAllMocks();
  vi.mocked(getSetting).mockResolvedValue({
    setting: { ...loaded },
    localGFWListVersion: "",
    localGeositeVersion: "",
  });
  vi.mocked(putSetting).mockResolvedValue(undefined);
  wrapper = mountWithApp(SubscriptionSettings);
  await flushPromises();
});
afterEach(() => wrapper.unmount());
test("configures download route, User-Agent preset, and 403 compatibility retry", async () => {
  const selects = wrapper.findAllComponents(VSelect);
  expect(selects).toHaveLength(2);
  expect(selects[0].props("modelValue")).toBe("pac");
  expect(selects[0].props("items")).toHaveLength(5);
  expect(wrapper.findAll('input[type="number"]')).toHaveLength(0);
  selects[0].vm.$emit("update:modelValue", "auto_proxy");
  selects[1].vm.$emit("update:modelValue", "clash_meta");
  const retrySwitch = wrapper.findComponent(VSwitch);
  expect(retrySwitch.props("modelValue")).toBe(true);
  retrySwitch.vm.$emit("update:modelValue", false);
  await flushPromises();
  await wrapper
    .findAll("button")
    .find((b) => b.text() === "Save")!
    .trigger("click");
  await flushPromises();
  expect(putSetting).toHaveBeenCalledWith(
    {
      ...loaded,
      proxyModeWhenSubscribe: "auto_proxy",
      subscriptionUserAgent: "clash_meta",
      subscriptionAutoRetryUA: false,
    },
    expect.objectContaining({ signal: expect.any(AbortSignal) }),
  );
});
