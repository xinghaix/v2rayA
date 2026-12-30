import { watch } from "vue";
import { useI18n } from "vue-i18n";
import ConfirmDialog from "@/components/hosts/ConfirmDialog.vue";
import { useAppStore } from "@/stores/app";
import { dialogState, openDialog } from "./useDialog";

// Track the active dialog id against dialogState.stack so rapid clicks or
// multiple stop triggers (app bar / header / dashboard) never stack prompts.
let activeStopConfirmId: number | null = null;

/** Asks for explicit confirmation before stopping a running core. */
export function useConfirmStopCore() {
  const store = useAppStore();
  const { t } = useI18n();

  return async (): Promise<boolean> => {
    if (store.running !== "running") return false;
    if (
      activeStopConfirmId !== null &&
      dialogState.stack.some((entry) => entry.id === activeStopConfirmId)
    ) {
      return false;
    }

    const handle = openDialog<boolean>(
      ConfirmDialog,
      {
        title: t("v2ray.stopConfirmTitle"),
        message: t("v2ray.stopConfirmMessage"),
        confirmText: t("v2ray.stopConfirmAction"),
        cancelText: t("operations.cancel"),
        destructive: true,
      },
      { width: 440 },
    );
    activeStopConfirmId = handle.id;

    // Dismiss automatically if the core stops or pauses while the dialog is up.
    const stopWatch = watch(
      () => store.running,
      (running) => {
        if (running !== "running") handle.close(false);
      },
    );

    try {
      return (await handle.result) === true && store.running === "running";
    } finally {
      stopWatch();
      if (activeStopConfirmId === handle.id) activeStopConfirmId = null;
    }
  };
}
