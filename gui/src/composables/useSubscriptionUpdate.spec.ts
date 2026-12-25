// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { defineComponent, h } from "vue";
import { flushPromises, type VueWrapper } from "@vue/test-utils";
import type * as Api from "@/api";
import { putSubscription } from "@/api";
import { ApiError } from "@/api/client";
import ConfirmDialog from "@/components/hosts/ConfirmDialog.vue";
import { closeAllDialogs, closeDialog, dialogState } from "./useDialog";
import {
  formatSubscriptionFetchMessage,
  useSubscriptionUpdate,
} from "./useSubscriptionUpdate";
import { mountWithApp } from "@/test/mount";

vi.mock("@/api", async (original) => ({
  ...(await original<typeof Api>()),
  putSubscription: vi.fn(),
}));

let wrapper: VueWrapper;
let updateWithGuard: ReturnType<
  typeof useSubscriptionUpdate
>["updateWithGuard"];

const Probe = defineComponent({
  setup() {
    updateWithGuard = useSubscriptionUpdate().updateWithGuard;
    return () => h("div");
  },
});

beforeEach(() => {
  vi.clearAllMocks();
  closeAllDialogs();
  wrapper = mountWithApp(Probe);
});

afterEach(() => {
  wrapper.unmount();
  closeAllDialogs();
});

describe("useSubscriptionUpdate", () => {
  test("prompts and retries with forceOverwrite on SUBSCRIPTION_SUSPICIOUS_UPDATE", async () => {
    const suspicious = new ApiError("http", "blocked", "subscription", {
      status: 200,
      body: {
        code: "FAIL",
        errorCode: "SUBSCRIPTION_SUSPICIOUS_UPDATE",
        params: {
          oldCount: 50,
          newCount: 1,
          sampleNames: ["Link expired"],
        },
        data: null,
      },
    });
    const ok = { running: false, networkPaused: false, touch: {} } as never;
    vi.mocked(putSubscription)
      .mockRejectedValueOnce(suspicious)
      .mockResolvedValueOnce(ok);

    const promise = updateWithGuard({ _type: "subscription", id: 1 }, {});
    await flushPromises();
    const dialog = dialogState.stack.at(-1)!;
    expect(dialog.component).toBe(ConfirmDialog);
    expect(dialog.props).toMatchObject({
      destructive: true,
      confirmText: "Overwrite anyway",
      cancelText: "Keep existing",
    });

    closeDialog(dialog.id, true);
    await expect(promise).resolves.toBe(ok);
    expect(putSubscription).toHaveBeenLastCalledWith(
      { _type: "subscription", id: 1 },
      { forceOverwrite: true },
    );
  });

  test("returns null when suspicious overwrite is declined", async () => {
    const suspicious = new ApiError("http", "blocked", "subscription", {
      status: 200,
      body: {
        code: "FAIL",
        errorCode: "SUBSCRIPTION_SUSPICIOUS_UPDATE",
        params: { oldCount: 20, newCount: 1, sampleNames: ["Expired"] },
        data: null,
      },
    });
    vi.mocked(putSubscription).mockRejectedValueOnce(suspicious);

    const promise = updateWithGuard({ _type: "subscription", id: 2 }, {});
    await flushPromises();
    closeDialog(dialogState.stack.at(-1)!.id, false);
    await expect(promise).resolves.toBeNull();
    expect(putSubscription).toHaveBeenCalledTimes(1);
  });

  test("formats fallback route and compatible UA messages", () => {
    const t = (key: string, named?: Record<string, unknown>) =>
      `${key}${named ? `:${JSON.stringify(named)}` : ""}`;
    expect(
      formatSubscriptionFetchMessage(
        t,
        {
          route: "direct",
          fallbackUsed: true,
          uaFallbackUsed: true,
          userAgentUsed: "clash_meta",
          nodeCount: 10,
          skippedNodes: 2,
        },
        "update",
      ),
    ).toContain("subscription.skippedInvalidNodes");
  });
});
