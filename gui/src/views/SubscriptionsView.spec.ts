// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { flushPromises, type VueWrapper } from "@vue/test-utils";
import { VProgressLinear, VSwitch } from "vuetify/components";
import type * as Api from "@/api";
import { getTouch, patchSubscription, putSubscription } from "@/api";
import { mountWithApp } from "@/test/mount";
import {
  dialogState,
  closeAllDialogs,
  closeDialog,
} from "@/composables/useDialog";
import { closeAllNotices } from "@/composables/useNotify";
import DialogHost from "@/components/hosts/DialogHost.vue";
import ImportDialog from "@/dialogs/Import.vue";
import SubscriptionSettings from "@/dialogs/SubscriptionSettings.vue";
import SubscriptionsView from "./SubscriptionsView.vue";
import SubscriptionCard from "./proxies/SubscriptionCard.vue";
import { fixture } from "./proxies/fixture";
import dayjs from "dayjs";
import utc from "dayjs/plugin/utc";
import timezone from "dayjs/plugin/timezone";

vi.mock("@/api", async (original) => ({
  ...(await original<typeof Api>()),
  getTouch: vi.fn(),
  patchSubscription: vi.fn(),
  putSubscription: vi.fn(),
}));
dayjs.extend(utc);
dayjs.extend(timezone);
let wrapper: VueWrapper;
const button = (text: string) =>
  wrapper.findAll("button").find((b) => b.text() === text)!;
beforeEach(async () => {
  vi.clearAllMocks();
  closeAllNotices();
  vi.mocked(getTouch).mockImplementation(async () => fixture());
  vi.mocked(patchSubscription).mockImplementation(async () => fixture());
  vi.mocked(putSubscription).mockImplementation(async () => fixture());
  wrapper = mountWithApp(SubscriptionsView);
  await flushPromises();
});
afterEach(() => {
  wrapper.unmount();
  closeAllDialogs();
});

describe("subscriptions page", () => {
  test("shows each subscription with its quota", () => {
    expect(
      wrapper.findAllComponents(SubscriptionCard).map((c) => c.text()),
    ).toEqual(
      expect.arrayContaining([
        expect.stringContaining("feed-0.example"),
        expect.stringContaining("feed-1.example"),
      ]),
    );
    expect(
      wrapper
        .findAllComponents(VProgressLinear)
        .some((p) => p.props("modelValue") === 25),
    ).toBe(true);
  });
  test.each([
    ["Provider name", "", "Provider name", true],
    ["Provider name", "My name", "My name", true],
    ["", "", "feed-0.example", false],
    ["feed-0.example", "", "feed-0.example", false],
  ] as const)(
    "renders profile %j and remark %j",
    async (profileTitle, remarks, heading, showHost) => {
      wrapper.unmount();
      const data = fixture();
      Object.assign(data.touch.subscriptions[0], { profileTitle, remarks });
      vi.mocked(getTouch).mockResolvedValue(data);
      wrapper = mountWithApp(SubscriptionsView);
      await flushPromises();
      const card = wrapper.findComponent(SubscriptionCard);
      expect(card.get(".v-card-title").text()).toBe(heading);
      const host = card.find(".v-card-subtitle");
      expect(host.exists()).toBe(showHost);
      if (showHost) expect(host.text()).toBe("feed-0.example");
    },
  );
  test("its buttons open the settings and the import dialogs", async () => {
    const dialogs = mountWithApp(DialogHost);
    try {
      await button("Auto-update").trigger("click");
      await vi.dynamicImportSettled();
      await flushPromises();
      expect(dialogs.findComponent(SubscriptionSettings).exists()).toBe(true);
      closeAllDialogs();
      await flushPromises();
      await button("Import a subscription").trigger("click");
      await vi.dynamicImportSettled();
      await flushPromises();
      expect(dialogs.findComponent(ImportDialog).exists()).toBe(true);
      expect(dialogState.stack.at(-1)?.props).toMatchObject({
        kind: "subscription",
      });
    } finally {
      dialogs.unmount();
    }
  });
  test("with no subscriptions it offers to import one", async () => {
    wrapper.unmount();
    vi.mocked(getTouch).mockImplementation(async () => ({
      ...fixture(),
      touch: { ...fixture().touch, subscriptions: [] },
    }));
    wrapper = mountWithApp(SubscriptionsView);
    await flushPromises();
    expect(wrapper.findComponent(SubscriptionCard).exists()).toBe(false);
    expect(wrapper.text()).toContain("No subscriptions yet");
  });

  test("disabling a subscription with group members asks for confirmation and isolates state", async () => {
    const data = fixture();
    data.running = true;
    // feed-0 (sub index 0) has a connected node in "media"
    vi.mocked(getTouch).mockResolvedValue(data);
    const afterDisable = fixture();
    afterDisable.running = true;
    afterDisable.touch.subscriptions[0].disabled = true;
    afterDisable.touch.connectedServer =
      afterDisable.touch.connectedServer!.filter(
        (w) => !(w._type === "subscriptionServer" && w.sub === 0),
      );
    vi.mocked(patchSubscription).mockResolvedValueOnce(afterDisable);

    wrapper.unmount();
    wrapper = mountWithApp(SubscriptionsView);
    await flushPromises();

    const firstCard = wrapper.findAllComponents(SubscriptionCard)[0];
    const toggle = firstCard.getComponent(VSwitch);
    expect(toggle.props("modelValue")).toBe(true);
    toggle.vm.$emit("update:modelValue", false);
    await flushPromises();

    // Confirmation dialog lists affected group MEDIA; cancelling keeps switch checked.
    expect(dialogState.stack).toHaveLength(1);
    expect(dialogState.stack[0].props).toMatchObject({
      message: expect.stringContaining("MEDIA"),
    });
    closeDialog(dialogState.stack[0].id, false);
    await flushPromises();
    expect(patchSubscription).not.toHaveBeenCalled();
    expect(
      (
        wrapper
          .findAllComponents(SubscriptionCard)[0]
          .getComponent(VSwitch)
          .get("input").element as HTMLInputElement
      ).checked,
    ).toBe(true);

    // Confirming disables the subscription.
    wrapper
      .findAllComponents(SubscriptionCard)[0]
      .getComponent(VSwitch)
      .vm.$emit("update:modelValue", false);
    await flushPromises();
    expect(dialogState.stack).toHaveLength(1);
    closeDialog(dialogState.stack[0].id, true);
    await flushPromises();

    expect(patchSubscription).toHaveBeenCalledWith({
      subscription: expect.objectContaining({
        id: 1,
        disabled: true,
      }),
    });
    expect(wrapper.findAllComponents(SubscriptionCard)[0].text()).toContain(
      "Disabled",
    );
  });

  test("Update all skips disabled subscriptions and isolates single-subscription errors", async () => {
    const data = fixture();
    data.touch.subscriptions.push({
      ...data.touch.subscriptions[1],
      id: 3,
      host: "feed-2.example",
      address: "https://feed-2.example/sub",
      disabled: true,
    });
    vi.mocked(getTouch).mockResolvedValue(data);
    vi.mocked(putSubscription)
      .mockRejectedValueOnce(new Error("HTTP 502 Bad Gateway"))
      .mockResolvedValueOnce(data);

    wrapper.unmount();
    wrapper = mountWithApp(SubscriptionsView);
    await flushPromises();

    await button("Update all").trigger("click");
    await flushPromises();

    // Disabled feed-2 (id=3) is skipped; feed-0 fails while feed-1 still succeeds.
    expect(
      vi.mocked(putSubscription).mock.calls.map(([which]) => which.id),
    ).toEqual([1, 2]);
    const cards = wrapper.findAllComponents(SubscriptionCard);
    expect(cards[0].text()).toContain("Last update failed");
    expect(cards[0].text()).toContain("Retry");
    expect(cards[1].text()).not.toContain("Last update failed");
    expect(cards[2].text()).toContain("Disabled");
  });
});
