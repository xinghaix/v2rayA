// @vitest-environment happy-dom
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { flushPromises, type VueWrapper } from "@vue/test-utils";
import type * as Api from "@/api";
import { putPassword } from "@/api";
import { ApiError } from "@/api/client";
import { closeAllNotices, noticeState } from "@/composables/useNotify";
import type * as Session from "@/session";
import { resetSession, runOrDeferRevocation } from "@/session";
import { mountWithApp } from "@/test/mount";
import ChangePassword from "./ChangePassword.vue";

vi.mock("@/api", async (original) => ({
  ...(await original<typeof Api>()),
  putPassword: vi.fn(),
}));

vi.mock("@/session", async (original) => ({
  ...(await original<typeof Session>()),
  resetSession: vi.fn().mockResolvedValue(undefined),
}));

let wrapper: VueWrapper;

beforeEach(() => {
  vi.clearAllMocks();
  closeAllNotices();
});

afterEach(() => {
  wrapper?.unmount();
  closeAllNotices();
});

async function fillAndSubmit(
  w: VueWrapper,
  current: string,
  next: string,
  confirm: string,
) {
  await w.find('input[name="currentPassword"]').setValue(current);
  await w.find('input[name="newPassword"]').setValue(next);
  await w.find('input[name="confirmPassword"]').setValue(confirm);
  const confirmBtn = w
    .findAll("button")
    .find((b) => b.text().trim() === "Confirm");
  expect(confirmBtn).toBeTruthy();
  await confirmBtn!.trigger("click");
  await flushPromises();
}

test("rejects short, overlong UTF-8, same, and mismatched passwords client-side", async () => {
  wrapper = mountWithApp(ChangePassword);

  // Too short (< 6 bytes)
  await fillAndSubmit(wrapper, "old-pass", "12345", "12345");
  expect(putPassword).not.toHaveBeenCalled();

  // Over 32 UTF-8 bytes (11 CJK chars = 33 bytes)
  const overBytes = "密码测试长度超限十一字";
  await fillAndSubmit(wrapper, "old-pass", overBytes, overBytes);
  expect(putPassword).not.toHaveBeenCalled();

  // Same as current password
  await fillAndSubmit(wrapper, "same-pass", "same-pass", "same-pass");
  expect(putPassword).not.toHaveBeenCalled();

  // Confirm mismatch
  await fillAndSubmit(wrapper, "old-pass", "new-pass-1", "new-pass-2");
  expect(putPassword).not.toHaveBeenCalled();
});

test("shows backend error notice without signing out when current password is wrong", async () => {
  vi.mocked(putPassword).mockRejectedValue(
    new ApiError("http", "current password is incorrect", "password", {
      status: 200,
      body: {
        code: "FAIL",
        message: "current password is incorrect",
        errorCode: "WRONG_PASSWORD",
        data: null,
      },
    }),
  );

  wrapper = mountWithApp(ChangePassword);
  await fillAndSubmit(wrapper, "wrong-old", "new-pass-1", "new-pass-1");

  expect(putPassword).toHaveBeenCalledWith({
    currentPassword: "wrong-old",
    newPassword: "new-pass-1",
  });
  expect(resetSession).not.toHaveBeenCalled();
  expect(wrapper.emitted("close")).toBeUndefined();
  expect(noticeState.current?.kind).toBe("error");
  expect(noticeState.current?.text).toContain("current password is incorrect");
});

test("submits password change, clears fields, resets session, and notifies after reset", async () => {
  const events: string[] = [];
  const wsRevoke = vi.fn();
  vi.mocked(putPassword).mockImplementation(async () => {
    events.push("putPassword");
    // Simulate WS 4401 arriving before HTTP 200 finishes on this tab.
    runOrDeferRevocation(wsRevoke);
    return null;
  });
  vi.mocked(resetSession).mockImplementation(async () => {
    events.push("resetSession");
    // Simulate real resetSession clearing notices before the caller shows success.
    closeAllNotices();
  });

  wrapper = mountWithApp(ChangePassword);
  await fillAndSubmit(wrapper, "old-pass-1", "new-pass-2", "new-pass-2");

  expect(putPassword).toHaveBeenCalledWith({
    currentPassword: "old-pass-1",
    newPassword: "new-pass-2",
  });
  expect(wsRevoke).not.toHaveBeenCalled();
  expect(resetSession).toHaveBeenCalledTimes(1);
  expect(resetSession).toHaveBeenCalledWith({ token: "" });
  expect(events).toEqual(["putPassword", "resetSession"]);
  expect(wrapper.emitted("close")).toEqual([[true]]);
  expect(
    (wrapper.find('input[name="currentPassword"]').element as HTMLInputElement)
      .value,
  ).toBe("");
  expect(
    (wrapper.find('input[name="newPassword"]').element as HTMLInputElement)
      .value,
  ).toBe("");
  expect(
    (wrapper.find('input[name="confirmPassword"]').element as HTMLInputElement)
      .value,
  ).toBe("");
  expect(noticeState.current?.kind).toBe("success");
  expect(noticeState.current?.text).toContain("Password updated");
});

test("runs deferred WS revocation if putPassword fails after another device revoked the session", async () => {
  const wsRevoke = vi.fn();
  vi.mocked(putPassword).mockImplementation(async () => {
    runOrDeferRevocation(wsRevoke);
    throw new ApiError("http", "current password is incorrect", "password", {
      status: 200,
      body: {
        code: "FAIL",
        message: "current password is incorrect",
        errorCode: "WRONG_PASSWORD",
        data: null,
      },
    });
  });

  wrapper = mountWithApp(ChangePassword);
  await fillAndSubmit(wrapper, "old-pass-1", "new-pass-2", "new-pass-2");

  expect(wsRevoke).toHaveBeenCalledTimes(1);
});
