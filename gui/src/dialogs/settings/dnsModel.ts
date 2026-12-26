// What the DNS dialog owns: the mode, which decides both whether the module
// runs and whether the system's queries are pointed at it, and the rules the
// module follows. The two are saved together but through two requests the
// service applies separately, so saveDnsSettings reports which of them
// reached the store instead of pretending the pair is one write.
import { putDnsRules, putSetting } from "@/api";
import { errorText } from "@/api/errors";
import type { DnsMode, DnsRule, Setting } from "@/api/types";

export const MAX_DNS_UPSTREAMS = 5;

export type MultiDnsPolicy = "fallback" | "parallel";

export const dnsModeItems = (t: (key: string) => string) => [
  { value: "off", title: t("dns.modeOff") },
  { value: "service", title: t("dns.modeService") },
  { value: "hijack", title: t("dns.modeHijack") },
];

/** what each mode means, shown under the choice */
export const dnsModeHelp = (t: (key: string) => string) => ({
  off: t("dns.modeOffHelp"),
  service: t("dns.modeServiceHelp"),
  hijack: t("dns.modeHijackHelp"),
});

export const dnsPolicyItems = (t: (key: string) => string) => [
  { value: "fallback" as const, title: t("dns.policyFallback") },
  { value: "parallel" as const, title: t("dns.policyParallel") },
];

export const dnsPolicyHelp = (
  t: (key: string) => string,
): Record<MultiDnsPolicy, string> => ({
  fallback: t("dns.policyFallbackHelp"),
  parallel: t("dns.policyParallelHelp"),
});

export function rulePolicy(rule: Pick<DnsRule, "policy">): MultiDnsPolicy {
  return rule.policy === "parallel" ? "parallel" : "fallback";
}

export function isMultiUpstream(rule: Pick<DnsRule, "upstreams">): boolean {
  return Array.isArray(rule.upstreams) && rule.upstreams.length > 1;
}

export function moveItem<T>(list: T[], from: number, to: number): boolean {
  if (
    from === to ||
    from < 0 ||
    to < 0 ||
    from >= list.length ||
    to >= list.length
  ) {
    return false;
  }
  const [item] = list.splice(from, 1);
  list.splice(to, 0, item);
  return true;
}

/** The mode a service stores, mirroring configure.ResolveDnsMode: a mode it does
 *  not know is read as off rather than silently turning interception on, and a
 *  service that predates the mode answers through the opt-out it does have. */
export function resolveDnsMode(setting: Setting | undefined): DnsMode {
  const mode = setting?.dnsMode;
  if (mode === "off" || mode === "service" || mode === "hijack") return mode;
  if (mode) return "off";
  return setting?.dnsHijack === "no" ? "off" : "hijack";
}

export const defaultDnsRules: DnsRule[] = [
  { server: "localhost", domains: "geosite:private", outbound: "direct" },
  { server: "223.5.5.5", domains: "geosite:cn", outbound: "direct" },
  { server: "8.8.8.8", domains: "", outbound: "proxy" },
];

export const cloneDnsRules = (rules: DnsRule[]): DnsRule[] =>
  rules.map((rule) =>
    Array.isArray(rule.upstreams)
      ? { ...rule, upstreams: [...rule.upstreams] }
      : { ...rule },
  );

function deduplicateUpstreams(entries: string[]): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const entry of entries) {
    const trimmed = entry.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

/** The form shape. Fields set outside the dialog (the DNS module's matchers)
 *  survive a save; `upstream` and `domain` are the migrated aliases of the two
 *  edited fields and the generator prefers them, so they fold into the form and
 *  are not sent back. */
export function normalizeDnsRules(
  stored: Partial<DnsRule>[] | null | undefined,
): DnsRule[] {
  if (!stored?.length) return cloneDnsRules(defaultDnsRules);
  return stored.map(({ upstream, domain, upstreams, policy, ...rule }) => {
    const rawSingle = (upstream as string) || rule.server || "";
    const domains = (domain as string) || rule.domains || "";
    const outbound = rule.outbound || "direct";

    let ordered: string[] = [];
    if (Array.isArray(upstreams) && upstreams.length > 0) {
      ordered = deduplicateUpstreams(
        upstreams.filter((entry): entry is string => typeof entry === "string"),
      );
    } else if (rawSingle.includes("\n")) {
      ordered = deduplicateUpstreams(rawSingle.split("\n"));
    }

    if (ordered.length > 1) {
      return {
        ...rule,
        server: ordered[0],
        upstreams: ordered,
        policy: rulePolicy({ policy }),
        domains,
        outbound,
      };
    }

    return {
      ...rule,
      server: ordered[0] ?? rawSingle,
      domains,
      outbound,
    };
  });
}

/** a rule without a server is a row the user has not filled in yet */
export function dnsRulesPayload(rules: DnsRule[]): DnsRule[] {
  const out: DnsRule[] = [];
  for (const rule of rules) {
    if (Array.isArray(rule.upstreams)) {
      const raw = rule.upstreams.filter((entry) => entry.trim() !== "");
      if (!raw.length) continue;
      const ordered = deduplicateUpstreams(raw);
      const base: DnsRule = { ...rule };
      delete base.upstreams;
      delete base.policy;
      if (ordered.length === 1) {
        out.push({ ...base, server: raw[0] });
      } else {
        out.push({
          ...base,
          server: ordered[0],
          upstreams: ordered,
          policy: rulePolicy(rule),
        });
      }
      continue;
    }
    if (rule.server.trim() === "") continue;
    out.push(rule);
  }
  return out;
}

export type DnsSaveResult =
  /** both writes the dialog owed succeeded; the flags say which those were */
  | { status: "saved"; rules: boolean; mode: boolean }
  /** the rules are stored, the mode was refused: the retry owes only the mode */
  | { status: "partial"; error: string }
  /** nothing was stored; the form stays as it was */
  | { status: "failed"; error: string };

/** The rules go first and the mode last: the write that makes DNS active is the
 *  one that must not be left standing over a rejected one. A service that
 *  refuses the mode has then already stored the rules, which the caller records
 *  so the retry does not send them again. */
export async function saveDnsSettings(input: {
  mode: DnsMode;
  storedMode: DnsMode;
  rules: DnsRule[];
  rulesDirty: boolean;
}): Promise<DnsSaveResult> {
  const { mode, storedMode, rules, rulesDirty } = input;
  // An off mode keeps the rules: nothing would read them, and dropping them
  // would make turning the module back on a different configuration.
  const writeRules = mode !== "off" && rulesDirty;
  if (writeRules) {
    try {
      await putDnsRules(dnsRulesPayload(rules));
    } catch (err) {
      return { status: "failed", error: errorText(err) };
    }
  }
  if (mode !== storedMode) {
    try {
      await putSetting({ dnsMode: mode });
    } catch (err) {
      return writeRules
        ? { status: "partial", error: errorText(err) }
        : { status: "failed", error: errorText(err) };
    }
  }
  return { status: "saved", rules: writeRules, mode: mode !== storedMode };
}
