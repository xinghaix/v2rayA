// Shapes the backend sends and accepts, named after the Go types they come
// from (service/kernel/touch, service/db/configure). Fields the redo does
// not read are left out on purpose; a widening is a one-line change here.

export type TouchType = "server" | "subscription" | "subscriptionServer";

/** configure.Which — how the backend addresses one node or subscription. */
export interface Which {
  _type: TouchType;
  id: number;
  /** subscription index, only for subscriptionServer */
  sub?: number;
  pingLatency?: string;
  Link?: string;
  outbound?: string;
  /** in a touch's connectedServer: the member its group routes through alone */
  selected?: boolean;
}

/** touch.Server; `sub` and `connected` are the page's own marks on a row */
export interface TouchServer {
  id: number;
  _type: TouchType;
  name: string;
  address: string;
  net: string;
  pingLatency: string;
  isolatedReason?: string;
  skipCertVerify?: boolean;
  autoPinnedCert?: string;
  sub?: number;
  connected?: boolean;
}

/** touch.Subscription */
export interface TouchSubscription {
  id: number;
  _type: TouchType;
  remarks?: string;
  profileTitle?: string;
  host: string;
  address: string;
  status: string;
  info: string;
  servers: TouchServer[];
  autoSelect: boolean;
  updateMode?: "disabled" | "on_start" | "at_interval" | "interval_failsafe";
  updateIntervalMinutes?: number;
  failureIntervalMinutes?: number;
  allowDirectRecovery?: boolean;
  userAgent?: string;
  temporary?: boolean;
  disabled?: boolean;
  autoPinCert?: "" | "on" | "off";
  isLocal?: boolean;
  snapshotCount?: number;
  lastError?: string;
  lastErrorAt?: string;
  nodeDns?: string;
}

export interface SubscriptionFetchMeta {
  route: string;
  fallbackUsed?: boolean;
  uaFallbackUsed?: boolean;
  userAgentUsed?: string;
  nodeCount: number;
  prevNodeCount?: number;
  skippedNodes?: number;
}

export interface SubscriptionSnapshotMeta {
  id: number;
  address: string;
  profileTitle?: string;
  status: string;
  info: string;
  serverCount: number;
  createdAt: string;
}

export interface CertPinRefreshResult {
  sha256: string;
  chainSha256?: string;
  status: "pinned" | "system_valid" | string;
  systemValid: boolean;
  subject?: string;
  issuer?: string;
  notAfter?: string;
  changed?: boolean;
  reloaded?: boolean;
}

export type CertPinRefreshResponse = Partial<TouchResponse> & {
  certPin: CertPinRefreshResult;
};

/** touch.Touch */
export interface Touch {
  servers: TouchServer[];
  subscriptions: TouchSubscription[];
  connectedServer: Which[] | null;
}

/** GET /touch */
export interface TouchResponse {
  running: boolean;
  networkPaused: boolean;
  touch: Touch;
  activeOutbound?: string;
  effectiveOutbound?: string;
  outboundRev?: number;
  fetchMeta?: SubscriptionFetchMeta;
}

/** GET /outbounds, POST /outbound, PUT /outboundActive, DELETE /outbound */
export interface OutboundsResponse {
  outbounds: string[];
  activeOutbound?: string;
  effectiveOutbound?: string;
  outboundRev?: number;
}

/** GET /egress */
export interface EgressEndpoint {
  ip: string;
  countryCode?: string;
}

export interface EgressGroupResult {
  ipv4?: EgressEndpoint;
  ipv6?: EgressEndpoint;
}

export interface ProxyEgressResult {
  running: boolean;
  activeOutbound: string;
  effectiveOutbound: string;
  group: string;
  fallback?: boolean;
  ipv4?: EgressEndpoint;
  ipv6?: EgressEndpoint;
  unavailableReason?: string;
}

export interface EgressResponse {
  direct: EgressGroupResult;
  proxy: ProxyEgressResult;
  checkedAt: number;
}

/** GET /version */
export interface VersionResponse {
  version: string;
  foundNew: boolean;
  remoteVersion: string;
  serviceValid: boolean;
  v5: boolean;
  /** 0 or 1: the backend sends its lite flag as a number */
  lite: number;
  loadBalanceValid: boolean;
  variant: string;
  /** the core binary's version; empty when it could not be asked */
  coreVersion?: string;
  os: string;
  isRoot: boolean;
  tunSupported: boolean;
  coreVersionValid: boolean;
  coreVersionErr: string;
  hasAccounts: boolean;
  lastKernelExit: unknown;
  docker?: boolean;
}

/** configure.DnsMode — whether the DNS module runs, and whether the system's queries reach it */
export type DnsMode = "off" | "service" | "hijack";

/** configure.Setting — kept as the backend's own keys; the settings dialog owns the full list. */
export type Setting = Record<string, unknown> & {
  transparent: string;
  transparentType: string;
  pacMode: string;
  logLevel: string;
  /**
   * the mode as the wire carries it: a value this build does not know is
   * resolved, never trusted, and dnsHijack carries the decision when a
   * service predates the mode
   */
  dnsMode?: string;
  dnsHijack?: string;
  autoStartPolicy?: string;
  autoStartDelay?: number;
  autoStartMaxRetries?: number;
  autoStartRetryInterval?: number;
  autoStartRetryBackoff?: boolean;
  autoStartMaxDuration?: number;
  subscriptionUserAgent?: string;
  subscriptionAutoRetryUA?: boolean;
  autoPinSkipCertVerify?: boolean;
  tproxyDisableBridgeNf?: boolean;
  memoryMode?: string;
};

/** GET /setting */
export interface SettingResponse {
  setting: Setting;
  localGFWListVersion: string;
  localGeositeVersion: string;
}

/** configure.Ports */
export interface Ports {
  socks5: number;
  http: number;
  socks5WithPac: number;
  httpWithPac: number;
  vmess: number;
  vmessLink?: string;
  api: { port: number; services: string[] };
}

/** configure.CustomInbound */
export interface CustomInbound {
  tag: string;
  protocol: "socks" | "http";
  port: number;
  outbound: string;
  outboundType: "direct" | "routingA" | string;
  routingARules: string;
  username: string;
  password: string;
}

export type DnsPolicy = "single" | "fallback" | "parallel";

export interface DnsRule {
  server: string;
  upstreams?: string[];
  policy?: DnsPolicy | string;
  domains: string;
  outbound: string;
  // matchers the DNS module reads and only the API sets; kept on save
  [extra: string]: unknown;
}

export interface DnsRulesResponse {
  rules?: Partial<DnsRule>[] | null;
}

/** The WebSocket frames on /api/message: the ones the interface reads, and any other the backend may add. */
export interface RunningStateMessage {
  type: "running_state";
  body: { running: boolean; networkPaused?: boolean };
}
/** kernel/v2ray OutboundStatus: what the core's observatory saw of one connected node */
export interface OutboundStatus {
  alive: boolean;
  delay: number;
  outbound_tag: string;
  which: Which;
  last_seen_time: number;
  last_try_time: number;
}
/** kernel/v2ray BalancerStatePayload: live active target & sticky metadata */
export interface BalancerState {
  strategy?: string;
  selectedTag?: string;
  primaryWhich?: Which | null;
  failoverActive?: boolean;
  stickySince?: number;
}
export interface ObservatoryMessage {
  type: "observatory";
  body: {
    outboundName: string;
    outboundStatus: OutboundStatus[];
    selectedWhich?: Which | null;
    balancerState?: BalancerState;
  };
}
export interface TrafficMessage {
  type: "traffic";
  body: {
    up: number;
    down: number;
    upTotal: number;
    downTotal: number;
  };
}
export type WsMessage = { type: string; body?: unknown };

/** one command-line flag of the service, from GET params */
export interface Param {
  flag: string;
  short: string;
  env: string;
  default: string;
  desc: string;
}

export type LanClientFilterMode = "all" | "allow" | "deny";
export type LanClientMatchType = "mac" | "ipv4" | "cidr" | "ipv6";

export interface LanClientEntry {
  value: string;
  type: LanClientMatchType;
  note?: string;
  enabled: boolean;
}

export interface TproxyLanClients {
  mode: LanClientFilterMode;
  proxyLocal?: boolean;
  entries: LanClientEntry[];
}

export interface LanNeighbor {
  ip: string;
  ipv6?: string;
  mac: string;
  hostname?: string;
  iface?: string;
  state: "reachable" | "stale" | "lease";
  source: "neighbor" | "lease" | "both";
}

export interface LanNeighborsResponse {
  neighbors: LanNeighbor[];
  supported: boolean;
}

export type RequestKind = "tls" | "http" | "quic" | "dns" | "tcp" | "udp";
export type RequestStatus = "active" | "closed" | "blocked" | "error";

export interface RequestChainHop {
  tag: string;
  label: string;
  proto?: string;
  role: string;
  inferred?: boolean;
}

export interface RequestRecord {
  id: number;
  seq: number;
  timestampMs: number;
  kind: RequestKind | string;
  network: string;
  protocol: string;
  method?: string;
  host: string;
  port: number;
  path?: string;
  originalTarget?: string;
  sniffed?: boolean;
  status: RequestStatus | string;
  httpStatus?: number;
  dnsRcode?: string;
  ttfbMs?: number | null;
  durationMs: number;
  upBytes: number;
  downBytes: number;
  inboundTag: string;
  inboundProto?: string;
  sourceAddr?: string;
  ruleTag?: string;
  ruleDesc?: string;
  group?: string;
  strategy?: string;
  outboundTag?: string;
  effectiveNode?: string;
  effectiveProto?: string;
  chain?: RequestChainHop[];
  resolved?: string;
  fallbackNote?: string;
  error?: string;
}

export interface RequestState {
  enabled: boolean;
  capacity: number;
  maxActive: number;
  includeDns: boolean;
  preciseTraffic: boolean;
  idleTimeoutSec: number;
  activeCount: number;
  totalCount: number;
  evictedCount: number;
  latestSeq: number;
  estMemoryBytes: number;
}

export interface RequestConfigPatch {
  enabled?: boolean;
  capacity?: number;
  includeDns?: boolean;
  preciseTraffic?: boolean;
  idleTimeoutSec?: number;
}

export interface RequestsResponse {
  running: boolean;
  state: RequestState;
  records: RequestRecord[];
  fullSync: boolean;
}

export interface RequestConfigResponse {
  running: boolean;
  state: RequestState;
}

export interface RequestCloseResponse {
  running: boolean;
  closed: number;
}
