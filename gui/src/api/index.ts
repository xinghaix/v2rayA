// One function per backend operation (method + path), 40 in all, named
// <method><Path>. Bodies and queries are what the old components sent, so
// the recorded requests match byte for byte; types narrow them where the
// backend's Go types are known (types.ts) and stay open elsewhere.
import { apiRoot, call, client, timeouts } from "./client";

/** What a caller may attach to a request: the connect watcher aborts through `signal`, its poll shortens `timeout`. */
export interface RequestOptions {
  signal?: AbortSignal;
  timeout?: number;
  silent?: boolean;
}
import type {
  CertPinRefreshResponse,
  CustomInbound,
  Param,
  DnsRule,
  DnsRulesResponse,
  EgressResponse,
  LanNeighborsResponse,
  OutboundsResponse,
  Ports,
  RequestCloseResponse,
  RequestConfigPatch,
  RequestConfigResponse,
  RequestsResponse,
  Setting,
  SettingResponse,
  SubscriptionSnapshotMeta,
  TouchResponse,
  TproxyLanClients,
  VersionResponse,
  Which,
} from "./types";

// ---- account and session ----------------------------------------------
export const getAccount = () =>
  call<{ hasAnyAccounts: boolean }>({ url: "account", method: "get" });
export const postAccount = (body: { username: string; password: string }) =>
  call<{ token: string }>({ url: "account", method: "post", data: body });
export const postLogin = (body: { username: string; password: string }) =>
  call<{ token: string }>({ url: "login", method: "post", data: body });
export const putPassword = (body: {
  currentPassword: string;
  newPassword: string;
}) => call<null>({ url: "password", method: "put", data: body });
export const getVersion = () =>
  call<VersionResponse>({ url: "version", method: "get" });
export const getParams = () =>
  call<{ params: Param[] }>({ url: "params", method: "get" });

// ---- nodes and subscriptions ---------------------------------------------
export const getTouch = (o: RequestOptions = {}) =>
  call<TouchResponse>({ url: "touch", method: "get", ...o });
export const deleteTouch = (touches: Which[]) =>
  call<TouchResponse>({ url: "touch", method: "delete", data: { touches } });
// The editor sends `which: null` for a new node, as the old page did; the
// key stays in the body. Saving one node has no time limit, a batch has.
export interface PutSubscriptionOptions {
  bypassProxy?: boolean;
  fetchMode?: string;
  userAgent?: string;
  forceOverwrite?: boolean;
  content?: string;
  address?: string;
}

export const postImport = (
  body: {
    url?: string;
    kind?: string;
    which?: Which | null;
    bypassProxy?: boolean;
    fetchMode?: string;
    userAgent?: string;
    content?: string;
    remarks?: string;
    temporary?: boolean;
  },
  timeout: number = timeouts.import,
) =>
  call<TouchResponse>({ url: "import", method: "post", data: body, timeout });
export const getSharingAddress = (touch: Which) =>
  call<{ sharingAddress: string }>({
    url: "sharingAddress",
    method: "get",
    params: { touch },
  });
export const putSubscription = (
  which: Which,
  options: boolean | PutSubscriptionOptions = false,
) => {
  const opts: PutSubscriptionOptions =
    typeof options === "boolean"
      ? options
        ? { bypassProxy: true }
        : {}
      : options;
  const data: Record<string, unknown> = { ...which };
  if (opts.bypassProxy) data.bypassProxy = true;
  if (opts.fetchMode) data.fetchMode = opts.fetchMode;
  if (opts.userAgent !== undefined) data.userAgent = opts.userAgent;
  if (opts.forceOverwrite) data.forceOverwrite = true;
  if (opts.content) data.content = opts.content;
  if (opts.address) data.address = opts.address;
  return call<TouchResponse>({
    url: "subscription",
    method: "put",
    data,
  });
};
export const patchSubscription = (body: Record<string, unknown>) =>
  call<TouchResponse>({ url: "subscription", method: "patch", data: body });
export const getSubscriptionSnapshots = (id: number) =>
  call<{ snapshots: SubscriptionSnapshotMeta[] }>({
    url: "subscription/snapshots",
    method: "get",
    params: { id },
  });
export const postSubscriptionRollback = (body: {
  id: number;
  snapshotId?: number;
}) =>
  call<TouchResponse>({
    url: "subscription/rollback",
    method: "post",
    data: body,
  });
export interface PostCertPinRefreshBody {
  which?: Which;
  address?: string;
  port?: number;
  sni?: string;
  protocol?: string;
  network?: "tcp" | "quic";
  alpn?: string;
  obfs?: string;
  obfsPassword?: string;
}
export const postCertPinRefresh = (body: PostCertPinRefreshBody) =>
  call<CertPinRefreshResponse>({
    url: "certPin/refresh",
    method: "post",
    data: body,
  });
export const getNodeLatency = (whiches: Which[], signal?: AbortSignal) =>
  call<{ whiches: Which[] }>({
    url: "nodeLatency",
    signal,
    method: "get",
    params: { whiches },
    timeout: timeouts.none,
  });
export const getHttpLatency = (whiches: Which[]) =>
  call<{ whiches: Which[] }>({
    url: "httpLatency",
    method: "get",
    params: { whiches },
    timeout: timeouts.none,
  });

// ---- connections and the core ---------------------------------------------
export const putOutboundConnections = (body: {
  outbound: string;
  touches: Which[];
}) =>
  call<TouchResponse>({
    url: "outboundConnections",
    method: "put",
    data: body,
  });
/** the member a group routes through alone; null returns it to balancing */
export const putOutboundSelection = (body: {
  outbound: string;
  which: Which | null;
}) =>
  call<TouchResponse>({
    url: "outboundSelection",
    method: "put",
    data: body,
  });
export const postV2ray = (o: RequestOptions = {}) =>
  call<TouchResponse>({ url: "v2ray", method: "post", ...o });
export const deleteV2ray = () =>
  call<TouchResponse>({ url: "v2ray", method: "delete" });

// ---- outbound groups ---------------------------------------------------------
export const getOutbounds = () =>
  call<OutboundsResponse>({ url: "outbounds", method: "get" });
export interface StickyLeastPingSetting {
  toleranceMs?: number;
  consecutiveWins?: number;
  minDwellMinutes?: number;
}
export type FailoverRecoveryMode = "keep" | "return" | "faster";
export interface FailoverRecoverySetting {
  mode?: FailoverRecoveryMode;
  consecutiveSuccesses?: number;
  minDwellMinutes?: number;
  latencyAdvantageMs?: number;
}
export interface StickyFailoverSetting {
  preferredNode?: string;
  consecutiveFailures?: number;
  autoRecovery?: FailoverRecoverySetting;
  manualRecovery?: FailoverRecoverySetting;
}
export interface OutboundMemberOption {
  link: string;
  name: string;
  address: string;
  net: string;
}
export interface OutboundSetting {
  probeURL: string;
  probeInterval: string;
  type: string;
  /** the share link of the member routed through alone; empty balances */
  selected?: string;
  stickyLeastPing?: StickyLeastPingSetting;
  stickyFailover?: StickyFailoverSetting;
}
export const getOutbound = (outbound: string) =>
  call<{ setting: OutboundSetting; members?: OutboundMemberOption[] }>({
    url: "outbound",
    method: "get",
    params: { outbound },
  });
export const postOutbound = (
  body: Record<string, unknown>,
  o: RequestOptions = {},
) =>
  call<OutboundsResponse>({
    url: "outbound",
    method: "post",
    data: body,
    ...o,
  });
export const putOutbound = (body: {
  outbound: string;
  setting: OutboundSetting;
}) => call<unknown>({ url: "outbound", method: "put", data: body });
export const putOutboundActive = (
  body: { outbound: string },
  o: RequestOptions = {},
) =>
  call<OutboundsResponse>({
    url: "outboundActive",
    method: "put",
    data: body,
    ...o,
  });
export const deleteOutbound = (
  body: Record<string, unknown>,
  o: RequestOptions = {},
) =>
  call<OutboundsResponse>({
    url: "outbound",
    method: "delete",
    data: body,
    ...o,
  });
export const getEgress = (
  params: { outbound?: string; refresh?: boolean } = {},
  o: RequestOptions = {},
) =>
  call<EgressResponse>({
    url: "egress",
    method: "get",
    silent: true,
    params: {
      ...(params.outbound ? { outbound: params.outbound } : {}),
      ...(params.refresh ? { refresh: 1 } : {}),
    },
    ...o,
  });

// ---- settings ------------------------------------------------------------------
export const getSetting = () =>
  call<SettingResponse>({ url: "setting", method: "get" });
// The service decodes the body over the stored setting, so a caller that owns
// one decision may send only that field; the rest keeps its stored value.
export const putSetting = (setting: Partial<Setting>, o: RequestOptions = {}) =>
  call<unknown>({ url: "setting", method: "put", data: setting, ...o });
export const getPorts = () => call<Ports>({ url: "ports", method: "get" });
export const putPorts = (ports: Ports) =>
  call<unknown>({ url: "ports", method: "put", data: ports });
export const getCustomInbound = () =>
  call<{ inbounds: CustomInbound[] }>({ url: "customInbound", method: "get" });
export const postCustomInbound = (body: CustomInbound) =>
  call<unknown>({ url: "customInbound", method: "post", data: body });
export const deleteCustomInbound = (body: { tag: string }) =>
  call<unknown>({ url: "customInbound", method: "delete", data: body });
export const getRoutingA = () =>
  call<{ routingA: string; source: RoutingASource }>({
    url: "routingA",
    method: "get",
  });
export interface RoutingASource {
  url: string;
  directUpdate: boolean;
  intervalHours: number;
}
export const importRoutingAFromURL = (source: RoutingASource) =>
  call<{ routingA: string }>({
    url: "routingA/import",
    method: "post",
    data: source,
  });
export const putRoutingA = (body: {
  routingA: string;
  source?: RoutingASource;
}) => call<unknown>({ url: "routingA", method: "put", data: body });
export const getDnsRules = () =>
  call<DnsRulesResponse>({ url: "dnsRules", method: "get" });
export const putDnsRules = (body: DnsRule[]) =>
  call<unknown>({ url: "dnsRules", method: "put", data: body });
export const getDomainsExcluded = () =>
  call<{ domains: string }>({ url: "domainsExcluded", method: "get" });
export const putDomainsExcluded = (body: { domains: string }) =>
  call<unknown>({ url: "domainsExcluded", method: "put", data: body });
export const getTproxyWhiteIpGroups = () =>
  call<{ countryCodes: string[]; customIps: string[] }>({
    url: "tproxyWhiteIpGroups",
    method: "get",
  });
export const putTproxyWhiteIpGroups = (body: {
  countryCodes: string[];
  customIps: string[];
}) =>
  call<{ countryCodes: string[]; customIps: string[] }>({
    url: "tproxyWhiteIpGroups",
    method: "put",
    data: body,
  });
export const getTproxyLanClients = () =>
  call<TproxyLanClients>({ url: "tproxyLanClients", method: "get" });
export const putTproxyLanClients = (body: TproxyLanClients) =>
  call<TproxyLanClients>({
    url: "tproxyLanClients",
    method: "put",
    data: body,
  });
export const getTproxyLanNeighbors = () =>
  call<LanNeighborsResponse>({
    url: "tproxyLanClients/neighbors",
    method: "get",
  });
export const getRemoteGFWListVersion = () =>
  call<{ remoteGFWListVersion: string }>({
    url: "remoteGFWListVersion",
    method: "get",
  });
export const getGfwList = () =>
  call<{ downloadLink: string }>({ url: "gfwList", method: "get" });
export const putGfwList = (body: {
  downloadLink: string;
  saveOnly?: boolean;
}) =>
  call<{
    localGFWListVersion?: string;
    alreadyUpToDate?: boolean;
    downloadLink?: string;
  }>({
    url: "gfwList",
    method: "put",
    data: body,
    timeout: timeouts.none,
  });
export const deleteGfwList = () =>
  call<unknown>({ url: "gfwList", method: "delete" });

export type GeoAssetKind = "geoip" | "geosite";
export type GeoAssetAutoUpdateMode =
  "none" | "auto_update" | "auto_update_at_intervals";
export interface GeoAssetStatus {
  url: string;
  autoUpdate: GeoAssetAutoUpdateMode;
  intervalHours: number;
  localVersion: string;
  customInstalled: boolean;
  hasBuiltin: boolean;
}
export const getGeoAssets = () =>
  call<Record<GeoAssetKind, GeoAssetStatus>>({
    url: "geoAssets",
    method: "get",
  });
export const putGeoAsset = (body: {
  asset: GeoAssetKind;
  url: string;
  autoUpdate: GeoAssetAutoUpdateMode;
  intervalHours: number;
  saveOnly?: boolean;
}) =>
  call<{ asset: GeoAssetKind; status: GeoAssetStatus }>({
    url: "geoAssets",
    method: "put",
    data: body,
    timeout: timeouts.none,
  });
export const deleteGeoAsset = (asset: GeoAssetKind) =>
  call<{ asset: GeoAssetKind; status: GeoAssetStatus }>({
    url: "geoAssets",
    method: "delete",
    params: { asset },
  });

// ---- logs ------------------------------------------------------------------------
/** GET /logger answers plain text from the byte offset `skip`, not the envelope. */
export const getLogger = async (params: { skip: number }): Promise<string> => {
  const res = await client.get<string>(`${apiRoot()}/logger`, {
    params,
    responseType: "text",
    transformResponse: (data) => data,
  });
  return typeof res.data === "string" ? res.data : "";
};

// ---- requests --------------------------------------------------------------------
export const getRequests = (
  params: { sinceSeq?: number; limit?: number } = {},
  o: RequestOptions = {},
) =>
  call<RequestsResponse>({
    url: "requests",
    method: "get",
    silent: true,
    params: {
      ...(params.sinceSeq ? { sinceSeq: params.sinceSeq } : {}),
      ...(params.limit ? { limit: params.limit } : {}),
    },
    ...o,
  });

export const putRequestsConfig = (
  patch: RequestConfigPatch,
  o: RequestOptions = {},
) =>
  call<RequestConfigResponse>({
    url: "requests/config",
    method: "put",
    data: patch,
    ...o,
  });

export const deleteRequests = (o: RequestOptions = {}) =>
  call<RequestConfigResponse>({
    url: "requests",
    method: "delete",
    ...o,
  });

export const postCloseRequests = (
  body: { id?: number; all?: boolean },
  o: RequestOptions = {},
) =>
  call<RequestCloseResponse>({
    url: "requests/close",
    method: "post",
    data: body,
    ...o,
  });
