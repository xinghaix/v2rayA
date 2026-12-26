import {
  onMounted,
  onScopeDispose,
  ref,
  shallowRef,
  watch,
  type Ref,
} from "vue";
import { getEgress } from "@/api";
import type { EgressResponse } from "@/api/types";
import { useAppStore } from "@/stores/app";

export const EGRESS_MASK_STORAGE_KEY = "v2raya.egressMasked";

const regionFormatterCache = new Map<string, Intl.DisplayNames | null>();

/** readEgressMasked defaults to hidden (true) unless the user explicitly revealed IPs. */
export function readEgressMasked(): boolean {
  try {
    return localStorage.getItem(EGRESS_MASK_STORAGE_KEY) !== "false";
  } catch {
    return true;
  }
}

export function writeEgressMasked(masked: boolean): void {
  try {
    localStorage.setItem(EGRESS_MASK_STORAGE_KEY, masked ? "true" : "false");
  } catch {
    // Ignore storage quota / private mode failures.
  }
}

/** maskEgressIp hides the host portion of a public IPv4 or IPv6 address for privacy. */
export function maskEgressIp(ip: string): string {
  const trimmed = ip.trim();
  if (!trimmed) return "";
  if (trimmed.includes(":")) {
    const parts = trimmed.split(":").filter(Boolean);
    if (parts.length >= 2) return `${parts[0]}:${parts[1]}:*:*`;
    if (parts.length === 1) return `${parts[0]}:*:*`;
    return "*:*:*";
  }
  const octets = trimmed.split(".");
  if (octets.length === 4) return `${octets[0]}.${octets[1]}.*.*`;
  return trimmed;
}

export function formatEgressIp(ip: string, masked: boolean): string {
  return masked ? maskEgressIp(ip) : ip;
}

function toBcp47Locale(locale: string): string {
  switch (locale.toLowerCase()) {
    case "zh":
      return "zh-CN";
    case "fa-ir":
      return "fa-IR";
    case "pt-br":
      return "pt-BR";
    default:
      return locale || "en";
  }
}

/** formatRegionName maps an ISO-3166-1 alpha-2 country code to a localized display name. */
export function formatRegionName(
  countryCode: string | undefined,
  locale: string,
): string {
  const cc = countryCode?.trim().toUpperCase() ?? "";
  if (!/^[A-Z]{2}$/.test(cc)) return "";
  const tag = toBcp47Locale(locale);
  if (!regionFormatterCache.has(tag)) {
    try {
      regionFormatterCache.set(
        tag,
        typeof Intl !== "undefined" && typeof Intl.DisplayNames === "function"
          ? new Intl.DisplayNames([tag], { type: "region" })
          : null,
      );
    } catch {
      regionFormatterCache.set(tag, null);
    }
  }
  const formatter = regionFormatterCache.get(tag);
  if (!formatter) return cc;
  try {
    return formatter.of(cc) || cc;
  } catch {
    return cc;
  }
}

export function useEgress(nodeInUseKey: Ref<string>) {
  const store = useAppStore();
  const data = shallowRef<EgressResponse | null>(null);
  const loading = ref(false);
  const masked = ref(readEgressMasked());

  let seq = 0;
  let controller: AbortController | undefined;
  let inFlight: Promise<void> | undefined;
  let inFlightOutbound = "";
  let debounceTimer: ReturnType<typeof setTimeout> | undefined;
  let mounted = false;

  function clearTimer() {
    if (debounceTimer !== undefined) {
      clearTimeout(debounceTimer);
      debounceTimer = undefined;
    }
  }

  function abortInFlight() {
    controller?.abort();
    controller = undefined;
    inFlight = undefined;
    inFlightOutbound = "";
  }

  onScopeDispose(() => {
    clearTimer();
    abortInFlight();
  });

  function toggleMasked() {
    masked.value = !masked.value;
    writeEgressMasked(masked.value);
  }

  async function refresh(force = false) {
    clearTimer();
    const targetOutbound = store.outboundName;
    if (!force && inFlight && inFlightOutbound === targetOutbound) {
      return inFlight;
    }
    abortInFlight();
    const requestId = ++seq;
    const nextController = new AbortController();
    controller = nextController;
    inFlightOutbound = targetOutbound;
    loading.value = true;
    const promise = (async () => {
      try {
        const result = await getEgress(
          { outbound: targetOutbound, refresh: force },
          { signal: nextController.signal },
        );
        if (requestId === seq) data.value = result;
      } catch {
        // Egress probe is supplemental; keep prior data and avoid noisy alerts on transient abort/network errors.
      } finally {
        if (requestId === seq) {
          loading.value = false;
          if (controller === nextController) {
            controller = undefined;
            inFlight = undefined;
            inFlightOutbound = "";
          }
        }
      }
    })();
    inFlight = promise;
    return promise;
  }

  function scheduleRefresh(delayMs: number) {
    if (!mounted) return;
    clearTimer();
    debounceTimer = setTimeout(() => {
      debounceTimer = undefined;
      void refresh(false);
    }, delayMs);
  }

  watch(
    [
      () => store.running,
      () => store.activeOutbound,
      () => store.effectiveOutbound,
      () => store.outboundRev,
    ],
    () => {
      scheduleRefresh(250);
    },
  );

  watch(nodeInUseKey, (next, prev) => {
    if (!mounted || next === prev || store.running !== "running") return;
    scheduleRefresh(1200);
  });

  onMounted(() => {
    mounted = true;
    void refresh(false);
  });

  return {
    data,
    loading,
    masked,
    toggleMasked,
    refresh,
  };
}
