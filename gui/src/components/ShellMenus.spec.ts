// @vitest-environment happy-dom
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { flushPromises, type VueWrapper } from "@vue/test-utils";
import { closeAllDialogs, dialogState } from "@/composables/useDialog";
import { useAppStore } from "@/stores/app";
import { mountWithApp } from "@/test/mount";
import ShellMenus from "./ShellMenus.vue";

vi.mock("@/session", () => ({
  resetSession: vi.fn().mockResolvedValue(undefined),
}));

let wrapper: VueWrapper;

beforeEach(() => {
  localStorage.clear();
  closeAllDialogs();
});

afterEach(() => {
  wrapper?.unmount();
  closeAllDialogs();
  localStorage.clear();
});

test("shows Change Password when signed in, emits action, and opens dialog", async () => {
  localStorage.setItem("token", "header.eyJ1bmFtZSI6ImFkbWluIn0=.sig");
  wrapper = mountWithApp(ShellMenus, { props: { variant: "icons" } });
  const store = useAppStore();
  expect(store.loggedIn).toBe(true);

  const accountBtn = wrapper.find('button[aria-label="admin"]');
  expect(accountBtn.exists()).toBe(true);
  await accountBtn.trigger("click");
  await flushPromises();

  const items = Array.from(document.querySelectorAll(".v-list-item"));
  const changeItem = items.find((el) =>
    el.textContent?.includes("Change Password"),
  );
  expect(changeItem).toBeTruthy();

  (changeItem as HTMLElement).click();
  await flushPromises();

  expect(wrapper.emitted("action")).toEqual([[]]);
  expect(dialogState.stack).toHaveLength(1);
});

test("hides Change Password when signed out", async () => {
  wrapper = mountWithApp(ShellMenus, { props: { variant: "icons" } });
  const store = useAppStore();
  expect(store.loggedIn).toBe(false);

  const accountBtn = wrapper.find('button[aria-label="Not logged in"]');
  expect(accountBtn.exists()).toBe(true);
  await accountBtn.trigger("click");
  await flushPromises();

  const items = Array.from(document.querySelectorAll(".v-list-item"));
  expect(items.some((el) => el.textContent?.includes("Change Password"))).toBe(
    false,
  );
});
