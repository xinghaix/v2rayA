// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { defineComponent, h } from "vue";
import { flushPromises, type VueWrapper } from "@vue/test-utils";
import ConfirmDialog from "@/components/hosts/ConfirmDialog.vue";
import DialogHost from "@/components/hosts/DialogHost.vue";
import { useAppStore } from "@/stores/app";
import { mountWithApp } from "@/test/mount";
import { closeAllDialogs, closeDialog, dialogState } from "./useDialog";
import { useConfirmStopCore } from "./useCoreControl";

let wrapper: VueWrapper;
let confirmStopCore: ReturnType<typeof useConfirmStopCore>;

const Probe = defineComponent({
  setup() {
    confirmStopCore = useConfirmStopCore();
    return () => h(DialogHost);
  },
});

beforeEach(() => {
  closeAllDialogs();
  wrapper = mountWithApp(Probe);
});

afterEach(() => {
  wrapper.unmount();
  closeAllDialogs();
});

describe("useConfirmStopCore", () => {
  test("returns false without opening a dialog when the core is not running", async () => {
    const store = useAppStore();
    for (const state of ["stopped", "paused", "checking"] as const) {
      store.setRunning(state);
      await expect(confirmStopCore()).resolves.toBe(false);
      expect(dialogState.stack).toHaveLength(0);
    }
  });

  test("opens a destructive confirmation dialog and resolves true only on confirm", async () => {
    const store = useAppStore();
    store.setRunning("running");

    const promise = confirmStopCore();
    await flushPromises();

    expect(dialogState.stack).toHaveLength(1);
    const dialog = dialogState.stack[0];
    expect(dialog.component).toBe(ConfirmDialog);
    expect(dialog.width).toBe(440);
    expect(dialog.props).toMatchObject({
      title: "Stop the core?",
      confirmText: "Stop core",
      cancelText: "Cancel",
      destructive: true,
    });

    closeDialog(dialog.id, true);
    await expect(promise).resolves.toBe(true);
    expect(dialogState.stack).toHaveLength(0);
  });

  test("resolves false on cancel or scrim dismissal and prevents stacked duplicates", async () => {
    const store = useAppStore();
    store.setRunning("running");

    const first = confirmStopCore();
    const duplicate = confirmStopCore();
    await flushPromises();

    await expect(duplicate).resolves.toBe(false);
    expect(dialogState.stack).toHaveLength(1);

    // Dismissing without a value simulates ESC or scrim click.
    closeDialog(dialogState.stack[0].id);
    await expect(first).resolves.toBe(false);
  });

  test("auto-dismisses and resolves false if the core stops externally while open", async () => {
    const store = useAppStore();
    store.setRunning("running");

    const promise = confirmStopCore();
    await flushPromises();
    expect(dialogState.stack).toHaveLength(1);

    store.setRunning("stopped");
    await flushPromises();

    expect(dialogState.stack).toHaveLength(0);
    await expect(promise).resolves.toBe(false);
  });

  test("renders responsive wrapped title and actions inside ConfirmDialog", async () => {
    const store = useAppStore();
    store.setRunning("running");

    const promise = confirmStopCore();
    await flushPromises();

    const title = document.querySelector(".v-card-title");
    const actions = document.querySelector(".v-card-actions");
    expect(title?.textContent?.trim()).toBe("Stop the core?");
    expect(title?.classList.contains("text-wrap")).toBe(true);
    expect(actions?.classList.contains("flex-wrap")).toBe(true);
    expect(actions?.classList.contains("justify-end")).toBe(true);

    const buttons = Array.from(
      document.querySelectorAll<HTMLButtonElement>(".v-card-actions button"),
    );
    expect(buttons.map((b) => b.textContent?.trim())).toEqual([
      "Cancel",
      "Stop core",
    ]);

    buttons[0].click();
    await expect(promise).resolves.toBe(false);
  });
});
