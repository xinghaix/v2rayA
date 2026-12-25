// The choice lists two pages share: the transparent proxy mode and the
// rule port's splitting mode, as Vuetify select items.
export type T = (key: string) => string;

export const transparentModes = (t: T) => {
  const on = (label: string) => `${t("setting.options.on")}: ${label}`;
  return [
    { value: "close", title: t("setting.options.off") },
    { value: "proxy", title: on(t("setting.options.global")) },
    { value: "whitelist", title: on(t("setting.options.whitelistCn")) },
    { value: "gfwlist", title: on(t("setting.options.gfwlist")) },
    { value: "pac", title: on(t("setting.options.sameAsPacMode")) },
  ];
};

export const pacModes = (t: T) => [
  { value: "whitelist", title: t("setting.options.whitelistCn") },
  { value: "gfwlist", title: t("setting.options.gfwlist") },
  { value: "routingA", title: "RoutingA" },
];

export const subscriptionUpdateModes = (t: T) => [
  { value: "none", title: t("setting.options.off") },
  { value: "auto_update", title: t("setting.options.updateSubWhenStart") },
  {
    value: "auto_update_at_intervals",
    title: t("setting.options.updateSubAtIntervals"),
  },
];

/** the proxy an update runs through; "direct" reads as "follows the transparent proxy" when one is on */
export const updateProxyModes = (t: T, transparentOff: boolean) => [
  {
    value: "auto_proxy",
    title: t("setting.options.autoProxyFirst"),
  },
  {
    value: "auto_direct",
    title: t("setting.options.autoDirectFirst"),
  },
  {
    value: "direct",
    title: transparentOff
      ? t("setting.options.direct")
      : t("setting.options.dependTransparentMode"),
  },
  { value: "proxy", title: t("setting.options.global") },
  { value: "pac", title: t("setting.options.pac") },
];

export const importFetchModes = (t: T) => [
  { value: "", title: t("subscription.fetchModes.followGlobal") },
  { value: "auto_proxy", title: t("setting.options.autoProxyFirst") },
  { value: "auto_direct", title: t("setting.options.autoDirectFirst") },
  { value: "direct", title: t("setting.options.direct") },
  { value: "proxy", title: t("setting.options.global") },
  { value: "pac", title: t("setting.options.pac") },
];

export const knownUserAgentPresets = new Set([
  "",
  "default",
  "clash_meta",
  "clash_verge",
  "chrome",
]);

export const subscriptionUserAgentItems = (
  t: T,
  includeFollowGlobal = false,
) => [
  ...(includeFollowGlobal
    ? [{ value: "", title: t("subscription.ua.followGlobal") }]
    : []),
  {
    value: includeFollowGlobal ? "default" : "",
    title: t("subscription.ua.default"),
  },
  { value: "clash_meta", title: "clash.meta" },
  { value: "clash_verge", title: "clash-verge" },
  { value: "chrome", title: "Chrome" },
  { value: "custom", title: t("subscription.ua.custom") },
];

export function splitUserAgentValue(
  raw: string | undefined,
  includeFollowGlobal: boolean,
): { preset: string; custom: string } {
  const val = (raw ?? "").trim();
  if (!val) return { preset: "", custom: "" };
  if (val === "default")
    return { preset: includeFollowGlobal ? "default" : "", custom: "" };
  if (val === "clash_meta" || val === "clash_verge" || val === "chrome")
    return { preset: val, custom: "" };
  return { preset: "custom", custom: val };
}

export function resolveUserAgentValue(preset: string, custom: string): string {
  if (preset === "custom") return custom.trim();
  return preset;
}

export const subscriptionAutoPinItems = (t: T) => [
  { value: "", title: t("subscription.autoPinCert.followGlobal") },
  { value: "on", title: t("subscription.autoPinCert.on") },
  { value: "off", title: t("subscription.autoPinCert.off") },
];

/** what the transparent proxy can be implemented with on this instance */
export const transparentTypes = (
  t: T,
  host: { lite: boolean; os: string; isRoot: boolean; tunSupported: boolean },
) => {
  const items: {
    value: string;
    title: string;
    props?: { disabled: boolean };
  }[] = [];
  if (!host.lite && host.os === "linux")
    items.push(
      { value: "redirect", title: "redirect" },
      { value: "tproxy", title: "tproxy" },
    );
  if (!host.lite)
    items.push({
      value: "tun",
      title: host.tunSupported
        ? "tun"
        : `tun — ${t("setting.options.tunUnsupported")}`,
      props: { disabled: !host.tunSupported },
    });
  if (!(host.isRoot && (host.os === "linux" || host.os === "darwin")))
    items.push({
      value: "system_proxy",
      title: t("setting.options.systemProxy"),
    });
  return items;
};
