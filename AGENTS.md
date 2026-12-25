# AGENTS.md

Instructions for a coding assistant working in this repository. A human owns every change you produce: your output is a draft until they have read it, run it, and can answer for it. [CONTRIBUTING.md](CONTRIBUTING.md) applies to you as written.

## What the repository is

`service/` is the Go service (API, settings database, transparent proxy, the core config it generates). `core/` is `v2raya_core`, a fork of xray-core carrying the DNS module, the in-core TUN and the extra protocols. `gui/` is the web interface: Vue 3, Vuetify 4 on Material 3, vue-i18n, Vitest. `install/` is packaging. The service embeds the built web files.

## Before you change anything

Read the code you are about to change and the code that calls it. Reuse the components and helpers that exist and follow the neighbouring file's conventions. Do not introduce a parallel implementation or a second convention.

If you cannot tell whether existing behaviour is intentional, ask the human before you change it.

## What the change must satisfy

```sh
(cd gui     && yarn lint && yarn typecheck && yarn i18n-check && yarn test && yarn build)
(cd service && go build ./... && go vet ./... && go test ./...)
(cd core    && go build ./... && go vet ./...)
```

CI runs only the `gui` line and builds the binaries, so run all three yourself, from the repository root, and then exercise the change: for the service, start `v2raya` and use the feature; for the interface, open the page and use what changed. A description of behaviour you did not observe is worth nothing to the review. `TestResolvHijackerConcurrentResetRemove` fails for a non-root user; that one is known.

Visible text lives in `gui/src/locales/`: update all six locales together. `yarn i18n-check` compares key sets, not whether a translation followed a wording change. The in-app documentation under `gui/src/docs/` has the same six.

## Traps that cost a review round

- `go build ./...` in `service/` fails with `pattern web: no matching files found` while `service/server/router/web` is empty. `yarn --cwd gui build` writes to `web/` at the root; `./build.sh` copies it across.
- The locale files are `en, zh, fa-ir, ko, pt-br, ru`; the documentation directories are `en, zh, fa, ko, pt, ru`. The names differ. Both sets change together.
- A literal `@` in a locale string must be written `{'@'}`; vue-i18n reads a bare one as a linked message.
- A key that `i18n-check` cannot see statically belongs to a prefix listed in `gui/scripts/i18n-check.mjs`; add the prefix rather than the key.
- Colours come from the Material scheme: `rgb(var(--v-theme-<role>))`. Do not write a hex literal in a component; it cannot follow the theme.
- Type comes from the scale in `gui/src/theme/typography.scss` (`md3-title-large` and the rest), which uses weights 400 and 500; do not add 700.
- `core/` is a fork of xray-core. v2rayA's own code is `core/dns`, `core/hint` and `core/main`; leave the rest to upstream. After editing a `.proto` under `core/hint/proxy`, regenerate from the module root (`protoc --go_out=. --go_opt=paths=source_relative hint/proxy/<name>/config.proto`) so the descriptor keeps its path.
- Read a command's exit code; do not infer success from the end of its output. `eslint` prints its errors above the summary line.
- A check that ran nothing proves nothing: `no test files`, a `-run` pattern that matched no test, a search over no files. Say what ran.

## Code in this repository

Match the file you are editing: its comment density, its naming, its idiom. Comments state what is not evident from the code — a reason, a constraint, a protocol quirk — and stop there; no comment repeats what the next line says.

Reach for what is already there before adding anything: a dependency the module already has, a helper in `service/common` or `gui/src/lib`, a Vuetify component before a hand-written one. A new dependency needs a reason a reviewer would accept.

## What not to do

- Do not sign your work: no model `Co-Authored-By` trailer, no AI signature, no generated-by marker, in a comment, a commit message or pull request text.
- Do not touch code the change does not require: no reformatting, no renaming, no regenerated lockfiles.
- Do not present a guess as a result. If you did not run it, say so.
- Do not open or comment on an issue or a pull request on your own. Leave the "Submitted and answered for by" line and the boxes about what the human did or understands as the template has them, and tell the human to fill them in before submitting. The human submits, and answers for what is submitted.

---

## Fork contract (`xinghaix/v2rayA` vs `upstream/main`)

This repository is a maintained fork of `v2rayA/v2rayA`. Both gates below are mandatory.

### Gate 1 — Syncing or merging `upstream/main`
1. **Audit touchpoints**: inspect every file under **Upstream touchpoints** in the registry below so upstream changes do not silently drop or alter fork wiring, defaults, precedence, or CI/Docker parity.
2. **Static, build & unit checks** (mirroring `.github/workflows/ci_guard.yml`): run GUI checks (`cd gui && yarn lint && yarn typecheck && yarn i18n-check && yarn test`), build embedded web + runnable binaries via `./build.sh`, then run Service (`cd service && V2RAYA_NFTABLES_SUPPORT=off go build ./... && go vet ./... && go test -skip '^(TestResolvHijackerConcurrentResetRemove|TestDnsHijackModeKeepsTheRedirectLandingAddresses)$' ./...`) and Core (`cd core && go build ./... && go vet ./...`).
3. **Full live regression**: execute the **Real regression** for **every feature in the registry** against the built `./v2raya` and `./v2raya_core` (isolated `-c` dir, live API/GUI actions, real process restarts, observed outputs).
4. **Done criterion**: every feature in the registry passes build/lint, automated tests, and observed live runtime verification; report any untested path explicitly. Passing unit tests alone is not done.

### Gate 2 — Adding, changing, or removing fork-only features
- Update the **Fork feature registry** below in the same commit/PR: append new features, revise changed invariants/touchpoints/tests/regression steps, and remove retired entries (including when upstream adopts a feature).
- **Done criterion**: `git log --no-merges upstream/main..HEAD` maps 1:1 to the registry below with current invariants, touchpoints, tests, and real regression steps.

### Fork feature registry

#### 1. Bounded startup auto-start policy
- **Behaviour & invariants**:
  - Policies: `default` (upstream behaviour; clears stale `running` flag after crash), `recover` (restores after running or crash; respects `LastKernelExitStopped`), `always` (starts every boot), `off` (never auto-starts); unrecognized stored values fail safe to `off`.
  - Flags / `V2RAYA_*` env vars: `--auto-start-policy`, `--auto-start-delay` (0–600s), `--auto-start-max-retries` (0–20), `--auto-start-retry-interval` (1–300s, default 5), `--auto-start-retry-backoff` (`on`/`off`, default `true`, exponential cap 120s), `--auto-start-max-duration` (0–3600s, default 120, `0` = unlimited).
  - Precedence: env/flags seed `system/setting` on startup only while `system/autoStartUserModified` is `false`. Any auto-start change saved via `PUT /api/setting` sets `autoStartUserModified=true` so persisted DB values override env on later restarts (and rolls back the flag if `ApplyCoreConfig` fails).
  - `GetSettingNotNil()` must preserve explicit zero values (`autoStartDelay`, `autoStartMaxRetries`, `autoStartMaxDuration`) and default missing `autoStartRetryBackoff` to `true` despite `common.FillEmpty`.
  - Non-retryable errors halt retries immediately: `context.Canceled`, `context.DeadlineExceeded`, `v2ray.NoConnectedServerErr`, `ErrAssetsMissing`, `where.NotFoundErr`, and coded `NO_SERVER_SELECTED`, `GFWLIST_MISSING`, `CORE_NOT_FOUND`.
  - `StartStartupAutoStart` runs asynchronously under `ConfigurationMu` per attempt; `CancelStartupAutoStart()` aborts pending delay/retries immediately on manual start/stop/connect/disconnect/outbound mutation, switching policy to `off`, or shutdown (`stopAutoStart()`).
  - Failed `NewProcess` attempts (including startup timeout and immediate core exit) and `NewTemplate` validation errors always run `Template.Close()` (idempotently) and cancel/mark expected-stop on the timed-out core context so failed startup retries never leak `ObservatoryProducer`/`TrafficProducer` goroutines or zombie core processes.
  - UI & docs: Settings page (`SettingsView.vue`), all 6 `gui/src/locales/*`, all 6 `gui/src/docs/*/parameters.md`.
- **Upstream touchpoints**: `service/conf/environmentConfig.go`, `service/db/configure/{configure,const,migrate_dns,setting}.go`, `service/kernel/v2ray/{api,process,template_core}.go`, `service/pre_database.go`, `service/pre_run.go`, `service/server/controller/{connection,outbound,setting}.go`, `service/server/service/{connect,setting}.go`, `gui/src/api/types.ts`, `gui/src/views/SettingsView.vue`, `gui/src/views/settings/model.ts`.
- **Tests**: `service/conf/autostart_test.go`, `service/db/configure/autostart_test.go`, `service/kernel/v2ray/lifecycle_regression_test.go`, `service/server/controller/setting_autostart_test.go`, `service/server/service/startup_autostart_test.go`, `gui/src/views/settings/SettingsView.spec.ts`.
- **Real regression**: Start `./v2raya` with `V2RAYA_AUTO_START_*` in a fresh `-c` dir and confirm seeded values in `GET /api/setting` + Settings UI; edit & save in UI, restart with different env vars, and confirm DB wins; verify `off` prevents boot start, `recover`/`always` with delay cancels immediately on manual core control, and out-of-range values return HTTP 400.

#### 2. Persistent custom GFWList, GeoIP & GeoSite links and assets
- **Behaviour & invariants**:
  - Asset write priority: `XRAY_LOCATION_ASSET` > `-c` (`Config` dir, e.g. Docker `/etc/v2raya`) > `GetV2rayLocationAsset`; `GetV2rayLocationAssetOverride()` honors `V2rayAssetsDirectory` > `XRAY_LOCATION_ASSET` > `V2RAY_LOCATION_ASSET` > runtime/config dir so core runtime lookups agree when `XRAY_LOCATION_ASSET` is set directly. On non-Windows, a regular file in `Config` overrides XDG and image-bundled `/usr/local/share/v2raya`, `/usr/share/v2raya`. `RefreshRuntimeAsset` syncs runtime symlinks after install/delete/rollback; `download()` preserves HTTP `Last-Modified` (>= 2000) via `os.Chtimes`.
  - GFWList (`LoyalsoldierSite.dat`): custom `http(s)://` link persisted in `system/gfwListCustomLink`. `GET/PUT/DELETE /api/gfwList`; `PUT` supports `saveOnly: true` (persists link without downloading) and normal update (persists link only on success or `ErrGFWListUpToDate`). Custom links download directly without hitting GitHub API; boot/interval auto-updates (`service/pre_update.go`) pass the saved link. `GfwList.vue` preloads the link and offers Save Link Only.
  - GeoIP & GeoSite (`geoip.dat`, `geosite.dat`): per-asset `{url, autoUpdate: none|auto_update|auto_update_at_intervals, intervalHours: 1–8760 (default 24)}` persisted in `system/geoAssetsConfig`. `GET/PUT/DELETE /api/geoAssets` (`DELETE ?asset=geoip|geosite` removes the persisted copy to fall back to built-in and refuses when no built-in fallback exists). Managed in Settings -> `GeoAssets.vue`.
  - Validation & rollback (`geo_custom.go`): downloaded GeoIP/GeoSite files are protobuf-validated (`GeoIPList` non-empty valid IPv4/IPv6 CIDRs; `GeoSiteList` non-empty with >=1 domain) before atomic rename. Prior regular file or symlink is backed up; if reloading the running core fails, backup (or built-in symlink) is restored and the core is reloaded automatically.
  - Boot & auto-update (`pre_database.go`, `pre_update_geoassets.go`): first-boot downloads of missing `geoip.dat`/`geosite.dat` honor saved custom URLs; background updater runs `auto_update` on boot and `auto_update_at_intervals` on a 1-min ticker (enabling interval mode or editing URL schedules next run from `now` rather than downloading immediately on Save).
- **Upstream touchpoints**: `service/kernel/v2ray/asset/asset.go` (lookup priority & `download()`), `service/kernel/v2ray/asset/dat/gfwlist.go` (write path, symlink refresh, no GitHub API on custom link), `service/pre_database.go`, `service/pre_update.go`, `service/server/controller/gfwlist.go`, `service/server/router/index.go`, `gui/src/api/index.ts`, `gui/src/dialogs/settings/GfwList.vue`, `gui/src/views/SettingsView.vue`, all 6 `gui/src/locales/*`.
- **Tests**: `service/db/configure/{gfwlist_source,geo_assets_source}_test.go`, `service/kernel/v2ray/asset/asset_persistence_test.go`, `service/kernel/v2ray/asset/dat/{gfwlist_persistence,geo_custom}_test.go`, `service/server/controller/{gfwlist,geoassets}_test.go`, `gui/src/dialogs/settings/{GfwList,GeoAssets}.spec.ts`.
- **Real regression**: Start `./v2raya` with an isolated `-c` dir, a built-in fallback asset dir, and a local HTTP server serving valid and corrupt `.dat` files. Verify GFWList `saveOnly` persistence across reload/restart, custom download into `-c` + runtime symlink update, and delete; verify GeoIP/GeoSite `saveOnly` + schedule persistence, valid update overriding built-in, corrupt file rejection keeping prior file intact, reset to built-in (and refusal without built-in), and running-core reload/rollback.

#### 3. Fork CI Gate, GHCR multi-arch release, CodeQL & governance
- **Behaviour & invariants**:
  - `.github/workflows/ci_guard.yml`: required `CI Gate` on `main`/PRs running GUI checks+build, Service build/vet/test (`V2RAYA_NFTABLES_SUPPORT=off`, skipping only the two privileged Linux tests), and Core build/vet.
  - `.github/workflows/release_ghcr.yml` + `install/docker/Dockerfile.ghcr`: triggered by fork tags `vX.Y.Z-N` (or `workflow_dispatch`); builds GUI + Linux `amd64/arm64/armv7/riscv64` `v2raya` & `v2raya_core`, bundles Loyalsoldier `geoip.dat`/`geosite.dat`/`LoyalsoldierSite.dat` under `/usr/share/v2raya`, publishes GitHub Release + SHA256s + multi-arch GHCR image (`provenance: mode=max`, `sbom: true`).
  - `.github/workflows/codeql.yml` (Go manual build using stub `service/server/router/web/index.html` + JS/TS), `.github/dependabot.yml`, `.github/CODEOWNERS` (`* @xinghaix`), `SECURITY.md`, `CODE_OF_CONDUCT.md`.
- **Upstream touchpoints**: Go/Node versions (`service/go.mod`, `core/go.mod`, `gui/package.json`), build ldflags & web embed path, `install/docker/{Dockerfile.Action,docker_helper.sh,iptables.sh,ip6tables.sh}`, upstream `.github/workflows/*`.
- **Real regression**: Verify Go/Node versions, ldflags, and `Dockerfile.ghcr` dependencies match upstream (`go.mod`, `package.json`, `install/docker/`); run Gate 1 build/test commands locally (and build `Dockerfile.ghcr` when Docker/release paths change).

#### 4. Persistent active proxy group, one-click switching & node group pills
- **Behaviour & invariants**:
  - Persists user's active default proxy group in SQLite `outbounds/active` (default `"proxy"`). `GetActiveOutbound()` falls back to `"proxy"` if unset or deleted; `RemoveOutbound()` explicitly resets persisted active outbound to `"proxy"` when removing the active group; `AddOutbound()` rejects case-variant reserved names (`proxy`/`direct`/`block`) while keeping hyphenated names (e.g. `PROXY-JP`) valid for default switching and non-RoutingA modes.
  - Greenfield blank state (`IsBlankOutboundState()`: no stored active preference, no connected servers, only default `proxy`): creating the first custom group via `POST /api/outbound` auto-activates it; subsequent group creation or membership edits never steal the active group.
  - Two-level runtime resolution (`Template.EffectiveOutbound` resolved once per `NewTemplate()` via key-presence over `proxyOutboundSet()`, never map `bool` truthiness): active group (if it has ≥1 connected member) → `"proxy"` (if it has ≥1 connected member) → first populated group in template order → `""`. Logs fallback at most once per config build.
  - Unified routing coverage across all modes: Whitelist (including `geosite:google` and `geoip:hk/mo`), GFWList, Global Transparent, catch-all `Port: "0-65535"` (covering 20170/20171 and built-in DNS `proxy_map`), and global RoutingA (`default:` omitted, `default: proxy`, `-> proxy` map to `EffectiveOutbound`, while explicit named groups such as `-> PROXY_US` stay independent and `outbound:` definitions conflicting with existing groups/reserved names are rejected). Custom `routingA` inbounds append a bound-group fallback rule (`OutboundTag: ci.Outbound`) and reject empty bound groups so custom inbounds stay isolated from global active switching.
  - API & concurrency: `PUT /api/outboundActive` runs under `beginMutation` (without cancelling pending startup auto-start so subsequent auto-start attempts use the newly persisted active group), skips unnecessary core reloads when stopped or `runningTmpl.EffectiveOutbound == nextEffective`, shields lockless `GET /api/outbounds` & `GET /api/touch` via `inFlightSnapshot` during reload, increments monotonic `outboundRev` on committed changes, and rolls back via `ApplyCoreConfig`. `DeleteOutbound` keeps `activeOutbound` intact during `Disconnect` and restores DB snapshot + running core on failure.
  - GUI: `OutboundMenu.vue` (on Dashboard) performs one-click `PUT /api/outboundActive` with `outboundRev` stale-response guard and transient TUN/transparent disconnect recovery; Dashboard shows `In use` only while running and fallback badge when empty; `ProxiesView.vue` replaces the switcher with a multi-select proxy group filter (`groupFilter`, default empty = all, deduplicated union, never switches active outbound); `NodeGroups.vue` replaces bare `✓` in `NodeListItem`/`NodeCard` with space-aware borderless M3 tonal pills (active-first ordering, definite single/pinned egress dot only while running, `+N` overflow menu, right-aligned latency column). Updated all 6 locales and 6 `quick-start.md` / `routing.md` docs.
- **Upstream touchpoints**: `service/db/configure/configure.go`, `service/kernel/v2ray/{template_core,template_routing,template_inbound}.go`, `service/server/controller/{outbound,touch,connection}.go`, `service/server/router/index.go`, `gui/src/api/{index,types}.ts`, `gui/src/stores/app.ts`, `gui/src/AppShell.vue`, `gui/src/composables/useOutboundGroups.ts`, `gui/src/components/OutboundMenu.vue`, `gui/src/views/{DashboardView,ProxiesView}.vue`, `gui/src/views/dashboard/model.ts`, `gui/src/views/nodes/model.ts`, `gui/src/views/proxies/{model,NodeListItem,NodeCard}.vue`, all 6 `gui/src/locales/*`, all 6 `gui/src/docs/*/{quick-start,routing}.md`.
- **Tests**: `service/db/configure/active_outbound_test.go`, `service/kernel/v2ray/template_active_outbound_test.go`, `service/server/controller/outbound_active_test.go`, `gui/src/components/OutboundMenu.spec.ts`, `gui/src/views/proxies/NodeGroups.spec.ts`.
- **Real regression**: Start `./v2raya` + `./v2raya_core` in an isolated `-c` dir with two local upstream proxy servers (`PROXY-JP`, `PROXY_US`) and a third group (`PROXY`). Switch active group via `PUT /api/outboundActive` and verify real HTTP proxy traffic arrives at `PROXY-JP` then `PROXY_US`, while explicit RoutingA `-> PROXY_US` stays on `PROXY_US`; restart `./v2raya` and confirm active group persists across restart and fresh browser load without `localStorage`; empty the active group to verify fallback to `proxy` and automatic recovery when re-populated; delete active group and confirm reset to `proxy`; inspect Dashboard & Proxies (list/card, wide/narrow, light/dark) in browser for pills, `+N` popover, and aligned latency column.

#### 5. Dashboard domestic & active proxy egress IP/region card
- **Behaviour & invariants**:
  - Backend read-only endpoint `GET /api/egress?outbound=<optional>&refresh=1` probes host direct (domestic) IPv4/IPv6 and active proxy IPv4/IPv6 public egress IPs in parallel with per-attempt/per-stack timeouts, 30 s cache keyed by `(running, paused, active/effective outbound, inbound URL, group member/selection fingerprint)`, and concurrent flight deduplication.
  - Direct probes force `tcp4` / `tcp6` over `httpClient.DirectDialer` with `Proxy: nil` so transparent proxy / TUN and environment proxy variables cannot hijack domestic detection; local unreachable IPv6 stacks short-circuit immediately.
  - Proxy probes follow the active/effective outbound group (never fall back to direct when the core is stopped or network-paused), preferring the live running core's `socks`/`http` default inbound (or matching direct custom inbound) and falling back to an ephemeral probe core (`startProbeCore`) when all default proxy ports are disabled; dedicated pure-A / pure-AAAA endpoints + literal IP traces probe the remote exit node's IPv4 and IPv6 independently even when the host lacks IPv6.
  - Strict public-IP filter (`IsPublicAddr`) rejects loopback, RFC 1918/ULA private, link-local, multicast, CGNAT (`100.64.0.0/10`), FakeIP (`198.18.0.0/15`), documentation, and reserved ranges; stacks without a public IP are omitted rather than showing private addresses.
  - Country-level GeoIP (`parseGeoIP.LookupCountries`) streams `geoip.dat` in one pass with longest-prefix match, strict ISO-3166-1 alpha-2 filtering (skipping `PRIVATE`/`CLOUDFLARE`/etc.), and file-metadata-invalidated bounded caching, falling back to `cdn-cgi/trace` `loc=` hints when `geoip.dat` is missing or unmatched; GUI localizes country codes via `Intl.DisplayNames`.
  - Dashboard Row 1 uses proportional desktop columns (`1.22fr minmax(200px, 0.78fr) 1fr 1fr` on `>= 1020px`, `2×2` on `536px–1019px`, `1fr` below `536px`) keeping Network Speed wider, Core Status compact with single-line actions, and Proxy Group / Network Egress equal width aligned with Row 2. `EgressCard.vue` defaults IP display to masked/hidden (`v2raya.egressMasked` persisted in `localStorage`), toggles via header eye icon, copies full real IP on click, hides unavailable IPv4/IPv6 rows, and refreshes automatically on core/group/active-node changes. Updated all 6 `gui/src/locales/*`.
- **Upstream touchpoints**: `service/common/parseGeoIP/`, `service/server/router/index.go`, `gui/src/api/{index,types}.ts`, `gui/src/views/DashboardView.vue`, all 6 `gui/src/locales/*`.
- **Tests**: `service/common/parseGeoIP/lookup_test.go`, `service/server/service/egress_test.go`, `service/server/controller/egress_test.go`, `gui/src/views/dashboard/EgressCard.spec.ts`.
- **Real regression**: Start built `./v2raya` + `./v2raya_core` in an isolated `-c` dir with `geoip.dat`; verify `GET /api/egress` while core is stopped (returns direct public IP + country code, proxy `running=false` with no proxy IP); configure and start two proxy groups (e.g. local SOCKS5 upstreams or real nodes), verify `GET /api/egress` reflects active proxy group and switches cleanly on `PUT /api/outboundActive` and `?refresh=1`; open Dashboard in browser (wide/narrow, light/dark) to confirm Row 1 `1.22 : 0.78 : 1 : 1` alignment, default-masked IP display, eye toggle persistence, click-to-copy full IP, and omitted missing v4/v6 rows.

#### 6. Dual-repository (fork + upstream) GitHub links in About and update banner
- **Behaviour & invariants**:
  - Centralizes upstream (`https://github.com/v2rayA/v2rayA`) and current repository (`DEFAULT_REPO_URL = "https://github.com/xinghaix/v2rayA"`, overridable via `VITE_REPO_URL` / `VITE_UPSTREAM_REPO_URL`) in `gui/src/lib/repo.ts`. URLs are HTTP(S)-validated with credentials, query/hash, trailing slashes, and `.git` stripped.
  - Self-adaptive fork detection: when `current` and `upstream` differ (`isFork`), `AboutView.vue` displays the header provenance label (`<currentSlug> ← <upstreamSlug>`) and direct tonal buttons for both Current Repo (`mdiSourceFork`, `color="primary"`) and Upstream GitHub (`mdiGithub`), while `AppShell.vue`'s new-version banner exposes both Fork Releases and Upstream Releases links via `BannerHost.vue`'s multi-action `href` support (`target="_blank" rel="noreferrer"`). When `current` matches `upstream`, both views collapse cleanly back to upstream's single `GitHub` button without provenance text.
  - Discussions link in `AboutView.vue` stays pointed at upstream (`https://github.com/v2rayA/v2rayA/discussions`) since `xinghaix/v2rayA` disables Discussions/Issues; existing `a[href$="/discussions"]` tests continue to hold.
  - Build parity: `build.sh` derives `VITE_REPO_URL` from `git remote get-url origin` (stripping credentials and normalizing SSH/HTTPS remotes) when unset; `.github/workflows/release_ghcr.yml` injects `VITE_REPO_URL="https://github.com/${{ github.repository }}"` during `yarn build`.
  - Updated all 6 `gui/src/locales/*` with `about.{currentRepo,upstreamRepo,currentReleases,upstreamReleases}`.
- **Upstream touchpoints**: `gui/src/views/AboutView.vue`, `gui/src/AppShell.vue`, `gui/src/composables/useBanner.ts`, `gui/src/components/hosts/BannerHost.vue`, `gui/src/locales/*`, `build.sh`, `.github/workflows/release_ghcr.yml`.
- **Tests**: `gui/src/lib/repo.spec.ts`, `gui/src/views/AboutView.spec.ts`, `gui/src/components/hosts/BannerHost.spec.ts`, `gui/src/views/settings/SettingsView.spec.ts`.
- **Real regression**: Build with `./build.sh`, start `./v2raya` in an isolated `-c` dir, open the live UI in a browser across light/dark and desktop/narrow viewports, inspect About dialog from both the sidebar version footnote (`NavDrawer`) and Settings → About (`AboutDialog`) to verify the `xinghaix/v2rayA ← v2rayA/v2rayA` provenance label, Current Repo / Upstream GitHub / Upstream Discussions `href` targets, and verify the new-version banner renders both Fork Releases and Upstream Releases links cleanly when `foundNew` is true.

#### 7. Dashboard & Proxies failed-latency layout, observatory dead-state accuracy & 3-strike failover
- **Behaviour & invariants**:
  - `MultiObservatory` (`core/hint/app/observatory/multiobservatory/multi.go`) sets `burst.HealthPingConfig.SamplingCount = 3` instead of xray-core's default 10, so dead nodes flip `Alive` to `false` after 3 consecutive failed probes (preserving 1 probe per `ProbeInterval`, transient jitter tolerance, and ≥2 samples for `leastload` standard deviation) instead of lingering `Alive: true` for up to 10 probe intervals.
  - `useAppStore.setRunning("stopped")` clears `store.observatory = {}` so stopped/restarted cores never leave stale observatory entries on Dashboard or Proxies.
  - Dashboard (`gui/src/views/dashboard/model.ts`): ignores `status.delay` whenever `status.alive === false` (preventing xray-core `burst`'s `delay: 0` on dead nodes from showing `0 ms` or clobbering progress bars to `0%`), derives `latency` and `ms` from the exact same source (measured probe > alive observatory delay > observatory failure `common.fail` > saved `row.pingLatency` > `"—"`), zeroes progress bars on non-numeric/failed probes, and marks failed or observatory-dead members via `failed` (`text-error` / `color="error"`).
  - Dashboard (`gui/src/views/DashboardView.vue`) & Proxies (`gui/src/views/proxies/NodeLatency.vue`): long latency/error strings (such as DNS lookup errors) truncate cleanly with single-line ellipsis (`max-width: 45%` on Dashboard latency rows, `max-width: 140px` in `NodeLatency`, `max-width="360"` on Dashboard's node picker menu) and expose full text via `title`, so node names (`flex: 1 1 0; min-width: 0`) are never crushed vertically and card/list layouts never overflow.
- **Upstream touchpoints**: `core/hint/app/observatory/multiobservatory/multi.go`, `gui/src/stores/app.ts`, `gui/src/views/dashboard/model.ts`, `gui/src/views/DashboardView.vue`, `gui/src/views/proxies/NodeLatency.vue`.
- **Tests**: `core/hint/app/observatory/multiobservatory/balancer_test.go`, `gui/src/views/dashboard/model.spec.ts`, `gui/src/views/proxies/NodeLatency.spec.ts`.
- **Real regression**: Build with `./build.sh`, start `./v2raya` + `./v2raya_core` in an isolated `-c` dir with a proxy group containing an NXDOMAIN node alongside local reachable/broken nodes; trigger latency test on Dashboard and Proxies and verify in browser (wide/narrow, light/dark) that long DNS errors truncate with `text-error` + hover `title` without crushing node names, failed probes render 0% error progress bars, dead observatory nodes never display `0 ms`, and stopping the core clears observatory state.
