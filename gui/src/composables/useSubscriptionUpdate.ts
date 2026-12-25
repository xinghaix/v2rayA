import { useI18n } from "vue-i18n";
import { putSubscription, type PutSubscriptionOptions } from "@/api";
import { ApiError } from "@/api/client";
import type { SubscriptionFetchMeta, TouchResponse, Which } from "@/api/types";
import { useConfirm } from "./useConfirm";

export function formatSubscriptionFetchMessage(
  t: (key: string, named?: Record<string, unknown>) => string,
  meta: SubscriptionFetchMeta | undefined,
  kind: "import" | "update",
): string {
  const base =
    kind === "import" ? t("import.success") : t("subscription.updated");
  if (!meta) return base;
  const notes: string[] = [];
  if (meta.fallbackUsed) {
    notes.push(
      meta.route === "direct"
        ? t("subscription.fallbackDirect")
        : t("subscription.fallbackProxy"),
    );
  }
  if (meta.uaFallbackUsed) {
    notes.push(
      t("subscription.fallbackUA", { ua: meta.userAgentUsed || "clash.meta" }),
    );
  }
  if (meta.skippedNodes && meta.skippedNodes > 0) {
    notes.push(
      t("subscription.skippedInvalidNodes", { count: meta.skippedNodes }),
    );
  }
  if (!notes.length) return base;
  return `${base} (${notes.join(" · ")})`;
}

function invokePutSubscription(which: Which, options: PutSubscriptionOptions) {
  const hasExtended = Boolean(
    options.fetchMode ||
    options.userAgent !== undefined ||
    options.forceOverwrite ||
    options.content ||
    options.address,
  );
  if (!hasExtended) {
    return putSubscription(which, Boolean(options.bypassProxy));
  }
  return putSubscription(which, options);
}

/**
 * Updates a subscription and, if the backend blocks a suspicious placeholder /
 * cliff-drop overwrite, asks the user whether to keep existing servers or force
 * overwrite. Returns null when the user cancels.
 */
export function useSubscriptionUpdate() {
  const { t } = useI18n();
  const confirm = useConfirm();

  async function updateWithGuard(
    which: Which,
    options: PutSubscriptionOptions = {},
  ): Promise<TouchResponse | null> {
    try {
      return await invokePutSubscription(which, options);
    } catch (err) {
      if (
        err instanceof ApiError &&
        err.body?.errorCode === "SUBSCRIPTION_SUSPICIOUS_UPDATE"
      ) {
        const params = err.body.params ?? {};
        const oldCount = Number(params.oldCount ?? 0);
        const newCount = Number(params.newCount ?? 0);
        const samples = Array.isArray(params.sampleNames)
          ? params.sampleNames.map(String).filter(Boolean)
          : [];
        const lines = [
          t("subscription.suspiciousMessage", { oldCount, newCount }),
          ...(samples.length
            ? [
                t("subscription.suspiciousSamples", {
                  samples: samples.join(", "),
                }),
              ]
            : []),
        ];
        const force = await confirm({
          title: t("subscription.suspiciousTitle"),
          message: lines.join("\n"),
          confirmText: t("subscription.forceOverwrite"),
          cancelText: t("subscription.keepExisting"),
          destructive: true,
        });
        if (!force) return null;
        return await invokePutSubscription(which, {
          ...options,
          forceOverwrite: true,
        });
      }
      throw err;
    }
  }

  return { updateWithGuard };
}
