// @vitest-environment happy-dom
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { flushPromises, type VueWrapper } from "@vue/test-utils";
import type * as Api from "@/api";
import { getSubscriptionSnapshots, postSubscriptionRollback } from "@/api";
import { closeAllNotices } from "@/composables/useNotify";
import { mountWithApp } from "@/test/mount";
import SubscriptionSnapshots from "./SubscriptionSnapshots.vue";

vi.mock("@/api", async (original) => ({
  ...(await original<typeof Api>()),
  getSubscriptionSnapshots: vi.fn(),
  postSubscriptionRollback: vi.fn(),
}));

const subscription = {
  id: 1,
  _type: "subscription" as const,
  host: "example.test",
  address: "https://example.test/sub",
  status: "",
  info: "",
  servers: [],
  autoSelect: false,
  snapshotCount: 1,
};

let wrapper: VueWrapper;
beforeEach(async () => {
  vi.clearAllMocks();
  closeAllNotices();
  vi.mocked(getSubscriptionSnapshots).mockResolvedValue({
    snapshots: [
      {
        id: 9,
        address: "https://example.test/sub",
        status: "2026-12-25T10:00:00Z",
        info: "Used 10 GiB / 100 GiB",
        serverCount: 42,
        createdAt: "2026-12-25T10:00:00Z",
      },
    ],
  });
  vi.mocked(postSubscriptionRollback).mockResolvedValue({} as never);
  wrapper = mountWithApp(SubscriptionSnapshots, { props: { subscription } });
  await flushPromises();
});
afterEach(() => {
  wrapper.unmount();
  closeAllNotices();
});

test("lists saved snapshots and restores the chosen one", async () => {
  expect(getSubscriptionSnapshots).toHaveBeenCalledWith(1);
  expect(wrapper.text()).toContain("42");
  await wrapper
    .findAll("button")
    .find((b) => b.text() === "Restore")!
    .trigger("click");
  await flushPromises();
  expect(postSubscriptionRollback).toHaveBeenCalledWith({
    id: 1,
    snapshotId: 9,
  });
  expect(wrapper.emitted("close")).toEqual([[true]]);
});
