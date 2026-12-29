# Quick start

This page in the browser configures v2rayA and shows its state; the service runs as root (as an administrator on Windows; unprivileged with `--lite`) and starts `v2raya_core` itself.

## Sign in

The first account registered is the administrator; there is no other account. Registration asks for a username and a password of 6 to 32 characters and needs no existing credentials, so on a shared network restrict who can reach port 2017 before you register, or run the service with `--address 127.0.0.1:2017` for local use only.

Once signed in, you can change the password from the account menu (**Change Password**). You must enter the current password and a different new password of 6 to 32 bytes; changing the password rotates the session signing key, disconnects active WebSockets, and signs out all sessions so you sign in again with the new password.

A forgotten password is reset from the command line, with the service stopped:

```sh
v2raya --reset-password
```

Run it with the account and the `--config` directory the service uses (`--lite` too in lite mode); on Windows the service runs as SYSTEM and its directory differs from an elevated user's. Start the service again and register a new account.

## Import nodes

On the **Proxies** page, **Import** takes share links or a subscription: choose **Server link** for `vmess://`, `vless://`, `ss://`, `trojan://`, `hysteria2://`, `tuic://`, `juicity://`, `anytls://`, `wireguard://`, `socks5://`, `http://` and `https://` links, one per line, or a QR code image; choose **Subscription address** for a subscription. ShadowsocksR links are refused, and so are Shadowsocks links with a stream cipher (`rc4-md5`, `aes-*-cfb`, `chacha20-ietf`) or `none`: the core accepts the AEAD ciphers and the 2022-blake3 methods only. `allow_insecure` in a link is ignored: v2rayA never skips certificate verification; for a self-signed server, pin its certificate SHA-256 in the node's form.

A subscription card shows the provider’s profile title with the host below it. A name you enter yourself takes precedence. If neither name is available, the card shows only the host. Refresh an existing subscription to fetch its title.

VLESS links with TLS keep their `ech` parameter when imported, edited and shared. If an older version imported the node without it, update its subscription or import the original link again.

Subscriptions have their own page, **Subscriptions** (on a phone the docs move to the app bar's menu to make room for it). They keep their nodes together and can be updated by hand or on a schedule (**Settings → Automatically Update Subscriptions**). The mode setting next to it decides whether the update goes through the proxy.

**Node DNS** in a subscription's **Configure** dialog controls how the subscription's node hostnames are resolved by the built-in DNS module: `auto` keeps the existing order, or enter a pure-IP UDP, TCP, TLS or HTTPS endpoint. Shared active hostnames should use the same DNS. If saved endpoints conflict, configuration generation logs a warning and uses the first endpoint for that hostname without changing the saved values. It applies when the system resolver is routed through the DNS module (DNS mode hijack); with the module off or in service mode, node resolution keeps using the system resolver. For DoH, enter a full URL with the endpoint path, for example `https://1.1.1.1/dns-query`. If a saved endpoint becomes invalid under the current settings, configuration generation logs a warning and temporarily uses `auto`; the saved value is kept.
**Test latency** measures the listed nodes, and **Sort** orders them by the result, lowest or highest latency first; nodes not yet tested, still testing or failed stay at the end either way. **Select failed** selects the listed nodes whose last test failed or timed out, so you can review them and remove them with **Delete**. Subscription nodes cannot be deleted individually.

## Groups

Nodes are used through proxy groups. The group `proxy` always exists; more are created, renamed, configured and deleted from the group button in the app bar, the only place for that. A node joins a group from its menu, or select several on the Proxies page and pick the group under **Add to proxy group**. By default, a group with several connected members uses the one with the lowest measured latency (**Auto (group strategy)**); the node menu on the dashboard pins one member so the group uses it alone, **Add or remove nodes** changes the members, and the group settings set the probe address and interval.

The group **Type** selects Xray’s native `leastping`, `leastload`, `roundrobin`, or `random` strategy, or v2rayA’s sticky strategies `stickyleastping` (**Sticky Least Ping**, recommended for daily use) and `stickyfailover` (**Sticky Failover**), without changing group membership. All strategies use health checks. **Sticky Least Ping** stays on the current healthy member until the minimum dwell time (default 10 min) has elapsed and the same candidate leads by more than the switch tolerance (default 30 ms) for consecutive checks (default 3), while failing over immediately when the current node becomes unreachable. **Sticky Failover** keeps a single active node (auto-selected fastest or a chosen preferred member) regardless of latency drift, fails over after consecutive failures (default 3), and follows the configured recovery policy (`keep`, `return`, or `faster`, with independent defaults for auto vs. manual preferred mode). Both sticky strategies remember the last active member across core restarts and subscription updates when it remains present and healthy, and report the live selected node to the dashboard. If a strategy cannot select a member (for example, the probe URL fails through every member), it tries the group's fallback member. Group traffic never falls back to direct access or another group's default outbound. Health checks continue, and normal selection resumes when usable results return. Detection follows the core's sampling window, not an immediate per-request test.

Selecting a group in the proxy group menu persists it on the service as the active default proxy group across restarts and devices. All splitting modes (whitelist, GFWList, global transparent proxy, default ports, and `proxy` targets in global RoutingA) route through the active group; if the active group is deleted or currently has no connected members, routing falls back safely to `proxy` (or the first group with connected members). Explicit multi-group RoutingA rules (such as `-> PROXY_US`, using letters, digits, or underscores) and custom inbound bindings continue to target their named groups independently.

## Start the core

**Start** on the dashboard, or the status button at the top of the page, starts `v2raya_core` with the current configuration. Changes on the Settings page take effect with **Save and Apply**: a running core is restarted with them, a stopped core picks them up on the next start.

Once the core runs, applications reach it through the local inbounds:

| Inbound         | Address           | Routing                                             |
| --------------- | ----------------- | --------------------------------------------------- |
| SOCKS5          | `127.0.0.1:20170` | everything through `proxy`                          |
| HTTP            | `127.0.0.1:20171` | everything through `proxy`                          |
| HTTP with rules | `127.0.0.1:20172` | the **Traffic Splitting Mode of Rule Port** setting |

The ports are changed under **Settings → Address and Ports**; 0 closes an inbound. To cover applications without configuring each, turn on the transparent proxy.

## Routing

**Settings → Traffic splitting** picks how the rule port and the transparent proxy split traffic: proxy everything except Chinese sites, proxy only the GFWList, or your own RoutingA rules. RoutingA is described in its own section.

## Keyboard

- Proxies, list view: `Ctrl`+`A` selects every listed node, `Esc` clears the selection; `/` goes to the search on the Proxies and Logs pages.
- Settings: `Ctrl`+`S` saves. RoutingA editor: `Ctrl`+`S` saves, `Tab` indents.
- Dialogs with a text area (import, subscription, route scripts, lists): `Ctrl`+`Enter` submits; `Esc` closes any dialog.
- Logs: `Home`, `End`, `PgUp`, `PgDn` move through the log once it has focus.

On macOS `Cmd` stands for `Ctrl`.

## Automatic subscription updates

Each subscription has its own update mode:

- **Disabled:** update only when requested manually.
- **On service start:** update once whenever v2rayA starts.
- **At an interval:** update on startup and then after the configured number of minutes.
- **At an interval with fail-safe recovery:** use the regular schedule and also check the saved servers at the failure interval. When none works, refresh at that interval until at least one becomes available.

Failed or empty downloads keep the saved server list. A failure retry does not postpone the regular schedule, and a slow pass never overlaps another pass. On Linux, permitted recovery downloads outside the proxy use marked sockets so transparent proxying cannot route them back into a failed proxy. This bypass is not guaranteed for TUN mode on macOS or Windows. Candidate checks may start temporary core processes. With the legacy **Auto-select** option disabled, automatic updates leave a manually stopped main core stopped. In this release, enabling legacy **Auto-select** can still start the main core after an update; automatic group membership in the follow-up change removes this legacy behavior.

On upgrade, the previous global **update on start** mode is assigned to every existing subscription as **On service start**. The previous interval mode becomes **At an interval** with the same interval converted from hours to minutes. Fail-safe recovery is never enabled during migration; select it explicitly where needed.

An enabled schedule restarts immediately when the subscription address, update mode or intervals change. In particular, selecting **On service start** while v2rayA is running performs one update immediately, then waits until the next service start. Changing only the remarks does not reset the schedule.

Manual imports, manual updates and scheduled updates follow **Mode when updating subscriptions**. The saved proxy/PAC route never changes silently. If proxy/PAC is selected while the main core is stopped, a manual import or update asks whether to bypass the proxy and download directly for that request only; declining cancels the request. Scheduled updates keep the configured route. Only a fail-safe recovery attempt after an all-server outage can retry directly if the configured download route fails. Every such bypass is logged; the network can see the subscription service address. This requires the separate **Ignore subscription download routing during recovery** switch, which defaults to off for new and upgraded subscriptions. With it off, recovery keeps retrying through the configured proxy/PAC. With it on, the exception applies only to the subscription download, not to other traffic.

Plugin-managed candidates cannot be checked safely by the isolated probe worker. If any saved candidate cannot be probed, its health is unknown: fail-safe recovery is suspended for that subscription and a warning is logged once until the catalog becomes probeable again. Regular updates continue. Cancelling a health check or recovery request leaves a future deadline, so a dashboard latency test does not disable recovery.

## Subscription resilience, User-Agent compatibility & temporary links

In **Subscriptions → Auto-update**, you can choose **Auto (Proxy first, fallback Direct)** or **Auto (Direct first, fallback Proxy)** so imports and updates automatically fall back to the other route on failure (skipping proxy attempts when the core is stopped). You can also configure a default or per-subscription **User-Agent** (`clash.meta`, `clash-verge`, `Chrome`, or custom) and keep **Retry with compatible User-Agent on HTTP 403** enabled so providers or Cloudflare WAF rules blocking the default `v2rayA` User-Agent succeed automatically.

For providers whose subscription links expire after a short window (e.g. 1 hour):

- Mark the subscription as **Temporary / expiring link** so **Update all** and background schedules skip it while keeping manual updates available.
- Suspicious updates that drop abruptly to 1–2 nodes or return expired-link placeholder notices are blocked automatically in the background and require confirmation during manual updates.
- Before each update, v2rayA automatically saves up to 3 local **Snapshots** per subscription for one-click rollback.
- You can import a local `.yaml` / `.txt` / `.json` file or pasted content directly as a subscription, or use **Replace link / Offline update** on an existing subscription to swap in a rotated URL or local file in place without losing proxy group assignments.
- Individual subscriptions can be **disabled** directly from their card switch, menu, or configuration dialog: disabled subscriptions pause automatic updates, are excluded from **Update all**, remove their nodes from all proxy groups, and stay hidden from the Proxies list and source filter while preserving their saved update policy until re-enabled. Fetch, parse, or operation errors on one subscription or malformed individual node entries are isolated so other subscriptions and valid nodes continue updating normally.
