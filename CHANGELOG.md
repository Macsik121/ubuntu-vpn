# Changelog

All notable changes to `ubuntu-vpn` are documented in this file.

## [3.1.0] - Unreleased

### Security (Stage 2 — `D1–D6` P0/P1 Hardening)
- **Strict `vpnstatus` Isolation (`D4`):** removed `systemd-journal` membership and `clash_secret` access; added `InaccessiblePaths=-/etc/host-vpn -/var/lib/host-vpn`. Dashboard reads strictly `0640 root:vpnstatus` `/run/host-vpn/status-snapshot.json`, `0644` `/run/host-vpn/status.env` & `/run/host-vpn/nodes.metrics.json` (when synced under `/run/host-vpn/`), and `0640 root:vpnstatus` `/var/log/host-vpn/sing-box.log`.
- **2-Step `VPN_SUB_SEND_HWID=auto` & Neutral Device Model (Red Line #5):** plain `https://` URLs try step 1 without `x-hwid`, retrying step 2 with `Happ/...` + `x-hwid` + `Linux-Desktop` only on Happ challenge, UA rejection, or 0 valid nodes (`happ://...` links start at step 2; `nekobox` never receives HWID).
- **Atomic `iptables-restore` & 6 Hard-Blocked Cloud/Host Metadata CIDRs:** rejects `169.254.169.254/32`, `169.254.170.2/32`, `169.254.169.250/32`, `169.254.169.253/32`, `fd00:ec2::254/128`, and `100.100.100.200/32` strictly above `fwmark 0xff`, `bootstrap`, `captive-portal`, LAN, and Tailscale (and subtracts them from `route_exclude_address` and `route.rules`).
- **Fail-Closed Defaults (`D1`/`D2`):** `VPN_IPV6_MODE=block` default (`ipv4_only` + `ip_version: 6 -> reject` + kernel IPv6 REJECT), `VPN_PROBE_NODES=0` default (no direct `SO_MARK=255` pre-probing), `VPN_ALLOW_HTTP_SUB=0`, and `OnFailure=host-vpn-killswitch-failclosed.service` (no `ExecStop=teardown`).
- **Polkit & Redaction Hardening:** `vpn-emergency-bypass.sh` enforces `EUID == 0` unconditionally and strips caller overrides; expanded `OBS-05` secret redaction and prevented `vpn-ctl diag --out <path>` from modifying parent directory ownership/permissions.

### Added (Stage 3 — `locale_sync`, Full-Tunnel DNS/IP Sync & Cross-Distro Backends)
- **Tunnel-Only OS Timezone & Locale Sync (`lib/ubuntu_vpn/locale_sync.py`):** `sudo vpn-ctl locale-sync [apply|revert|status]` with `VPN_SYNC_TIMEZONE=1`, opt-in `VPN_SYNC_LOCALE=0`, HTTPS-only SSRF-checked `VPN_GEOIP_API_URL=https://ipinfo.io/json` queried strictly via `socks5h://127.0.0.1:${VPN_MIXED_PORT}` (fail-soft), once-only `0600` `locale_sync.orig.json` backup with auto-revert on `stop`/`direct`/`teardown`/`uninstall`, `timedatectl`/`localectl` + `/etc/localtime` & `locale.env` fallback, and GNOME Automatic Time Zone warning.
- **Full-Tunnel DNS/IP Synchronization & Loop-Free Bootstrap Invariant:** enforced `route.final = "proxy-select"`, `dns.final = "dns-remote"`, `route.default_domain_resolver = "dns-remote"`, and `hijack-dns`; attached `domain_resolver: "dns-direct"` strictly to hostname-addressed proxy/detour/upstream outbounds (omitted on literal IPs to avoid direct DNS queries); added opt-in `VPN_TUN_AUTO_REDIRECT=0`.
- **Bounded Captive Portal (`sudo vpn-ctl captive-portal [sec|off|status]`):** default `180s`, max `600s`, IMDS still hard-blocked above captive portal, actively reaped by `vpn-watchdog.sh` on TTL expiry/skew/malformed/orphaned rules.
- **Native Atomic `nftables` & Non-`systemd` Templates:** shipped `table inet host_vpn` backend, `init/openrc/*`, `init/runit/*`, `init/supervisor/host-vpn.conf`, and `elogind` sleep hook deployment in `install.sh`.

### Added (Stage 4A — Browser Consistency Verification & Documentation)
- **Consistency Verifier (`scripts/check-browser-consistency.sh` & `vpn-ctl consistency [--json|--dry-run]`):** tunnel-only `socks5h` check validating alignment of exit-IP timezone/country, host timezone/locale, `default_domain_resolver`, and `VPN_IPV6_MODE`.
- **Documentation (`README.md`, `SECURITY.md`, `docs/ARCHITECTURE.md`, `docs/ARCHITECTURE.ru.md`):** documented Full-Tunnel & DNS/IP Sync, `locale_sync` + GNOME conflict warning, Browser Consistency layer & profile/extension boundary, Public Wi-Fi/Host-VM/Cross-Distro ops, hardened `D4` `vpnstatus` isolation, 6 IMDS CIDRs, and shipped `nftables`/`openrc`/`runit`/`supervisor`/`elogind` support.

### Changed (Stage 4B — `D7` Namespace Isolation & Zero-Config Legacy Upgrade)
- **D7 Namespace Isolation (`devinfra` -> `host-vpn` / `HOSTVPN_*` / `table inet host_vpn`) & Zero-Config Legacy Upgrade Migration:** renamed runtime units, init templates, hooks, Polkit policy (`io.hostvpn.vpn.policy`), paths (`/etc/host-vpn`, `/var/lib/host-vpn`, `/usr/local/lib/host-vpn`, `/run/host-vpn`, `/var/log/host-vpn`), env prefixes (`HOST_VPN_*` / `HOSTVPN_*`), firewall chains (`HOSTVPN_*`), and `nftables` table (`table inet host_vpn`). `install.sh` automatically migrates legacy `/etc/devinfra-vpn` and `/var/lib/devinfra-vpn` files with symlink refusal (`O_NOFOLLOW`), exact `0600`/`0644` permissions, and `cache.db` path rewriting while retiring old `devinfra-*` units/hooks/policies and cleaning legacy `DEVINFRA_*` / `table inet devinfra_vpn` rules; `uninstall.sh` cleans both `table inet host_vpn` / `HOSTVPN_*` and legacy `table inet devinfra_vpn` / `DEVINFRA_*` rules.
- **Fail-Closed `nftables` Support:** added native `nftables` (`table inet host_vpn`) fallback branch to `systemd/host-vpn-killswitch-failclosed.service` alongside `iptables*`/`ip6tables*` (`HOSTVPN_OUT`/`HOSTVPN_OUT6`), recording `KILLSWITCH_ERROR` and exiting non-zero when neither firewall tool is available.

## [3.0.2] - 2026-12-16

### Fixed & Improved
- **Filter Unsupported Xray VLESS Native Encryption (`mlkem768x255...`) & Sanitize REALITY uTLS:**
  - Rejects `vless` outbounds with non-empty `encryption != "none"` (e.g. Xray v25.8+ `mlkem768x25519plus...`, unsupported by pinned `sing-box 1.12.8`) across `XRAY_JSON`, `vless://` URIs, and `singbox-json` with a dedicated `skipped_vless_enc` counter (`vpn-ctl update` summary) so permanently broken nodes do not pollute the catalog as `TCP-OK?`.
  - Strips redundant `encryption: "none"` in native `singbox-json` VLESS outbounds and maps TLS 1.2-only uTLS fingerprints (`android`, `360`) to `chrome` when `security=reality`.
- **Real `sing-box` Error Diagnosis in `preflight_catalog_node` (`diag-mixed-in` Fallback):**
  - Because `sing-box 1.12.8` Clash API `/proxies/{alias}/delay` suppresses outbound dial errors from `stderr` and returns a generic HTTP 503, single-node `preflight` now runs one short diagnostic dial through an ephemeral loopback `mixed` inbound (`diag-mixed-in`) only after both `gstatic` and `cloudflare` delay checks fail, surfacing real `stderr` causes (`Reality verification failed (Xray v26.9.8+ X25519MLKEM768 / clock skew / key mismatch)`, `x509`, `EOF`, `TLS handshake rejected`).
  - Checks `os.access(RUN_VPN_DIR, os.W_OK)` before placing ephemeral `prober` temp configs in `RUN_VPN_DIR` so non-root runs fall back cleanly to `/tmp` when `/run/devinfra-vpn` is `0755 root:root`.
- **VirtualBox / VM Clock Drift Hardening for REALITY & TLS:**
  - `hooks/devinfra-vpn-sleep` (`post`) triggers `systemctl --no-block try-restart systemd-timesyncd.service` after `vpn-ctl restart` so resumed VMs do not linger in multi-minute NTP backoff.
  - `lib/vpn-diag.sh` adds a parallel non-blocking `timedatectl show -p NTPSynchronized` check in `[7/7]` without affecting the `--fast` `<= 5s` SLO.
- **Clear Non-Root UX for `vpn-ctl list`:**
  - `lib/vpn-ctl.sh` (`cmd_list`) checks `$STATE_DIR` traversal/read permissions before falling through to the legacy Clash API path, reporting `Full server catalog (/var/lib/devinfra-vpn/nodes.catalog.json) requires root. Run: sudo vpn-ctl list ...` (preserving original arguments and `0700`/`0600` permissions) instead of the misleading `Clash API secret not readable` error.

## [3.0.1] - 2026-12-16

### Fixed & Improved
- **URLTest VM NAT saturation guard no longer drops healthy servers:** timeouts from a wave that triggered the concurrency step-down (e.g. `14 -> 8`) are re-tested once at the reduced concurrency instead of being persisted as `TIMEOUT` / `TCP-OK?`; the step-down now persists across 40-node batches and the progress line shows the effective concurrency.
- **Happ `XRAY_JSON` Multi-Hop `sockopt.dialerProxy` Chaining & Full Deduplication Signature:**
  - Natively translates intra-document Xray `streamSettings.sockopt.dialerProxy` transit chains into helper `sing-box 1.12` `detour` outbounds outside `proxy-select` / `auto-proxy` (fixing foreign exit servers in Happ-only subscriptions that require a domestic transit bridge, and eliminating false `skipped_dup` drops caused by shared transit outbounds).
  - Expanded wire-level deduplication and `compute_node_id` hashing to include `reality.public_key` (`pbk`), `reality.short_id` (`sid`), `flow`, `transport.type`, `Host` headers, `max_early_data`, `tls.insecure`, `utls.fingerprint`, and `detour_chain` while preserving `node_id` stability across tag renames.
- **TLS / RFC 6066 Bare-IP SNI & Xray v26 URI Parity:**
  - Stopped injecting raw IPv4/IPv6 literals into `tls.server_name` (SNI) when `serverName` / `sni` is empty on bare-IP TLS servers.
  - Added Xray v26 `pcs` / `vcn` pinned-TLS compatibility, `flow` preservation on `type=raw` (`xtls-rprx-vision-udp443` normalization), uTLS `fp=` alias normalization, and WebSocket `/path?ed=2048` Early-Data conversion across `vless://`, `trojan://`, `vmess://`, and `XRAY_JSON`.
- **Resilient 2-Attempt `preflight` / `urltest`, Exact `sing-box` Error Diagnosis & `TCP-OK?` Badge:**
  - Entry-hop TCP pre-probe (`2.2–2.5s`, 2 attempts across A-records in `preflight`) absorbs single dropped `TCP SYN` packets; ephemeral `sing-box` uses fast marked UDP DNS (`1.1.1.1` + `8.8.8.8`), retries failed `gstatic.com/generate_204` probes automatically via `cp.cloudflare.com/generate_204`, extracts exact `x509` / `reality` / `H3_NO_ERROR` failure reasons from `sing-box` `stderr`, and distinguishes TCP-alive / L7-blocked nodes as `TCP-OK?` instead of `TIMEOUT`.
- **Manual `sudo vpn-ctl select <num|tag> --force`, 2-Step Post-Switch Verification & Watchdog Anti-Flapping:**
  - Added `--force` (`--no-preflight`) and `VPN_SELECT_SOFT_PREFLIGHT=0|1` to switch to nodes blocking synthetic `generate_204` while still enforcing `sing-box check -c` and daemon liveness (`select direct --force` remains blocked); upgraded post-switch `probe-egress` to a 2-attempt 3-endpoint parallel check and always resets `/run/devinfra-vpn/state` to `UP` on successful switch.
  - Hardened `vpn-watchdog.sh` to skip checks via non-blocking `flock` while `ctl.lock` is held, require `FAIL_STREAK >= 2` before flipping `UP` to `DEGRADED_NO_EGRESS`, and send `"Connection Restored"` desktop popups only after an actual sustained-outage alert (`FAIL_STREAK >= 4`) was sent.

## [3.0.0] - 2026-12-15

### Added
- **First-Class Multi-Subscription Engine (`subscriptions.conf` & `VPN_SUBSCRIPTION_URLS`):** supports multiple simultaneous subscription sources (e.g., Happ/Remnawave + NekoBox) via `/etc/devinfra-vpn/subscriptions.conf` (`0600`, `name|url|profile|options`) or `VPN_SUBSCRIPTION_URLS`, while preserving 100% zero-config backward compatibility with single-URL `VPN_SUBSCRIPTION_URL` in `/etc/devinfra-vpn/vpn.env`.
- **Per-Source Profiles & Strict `x-hwid` Isolation:** independent per-source settings (`profile=auto|happ|nekobox|singbox|xray`, `hwid=on|off`, `pinned_tls_compat=on|off`, `allow_insecure=0|1`). Device headers (`x-hwid`, `x-device-*`) are strictly isolated to `happ` / `hwid=on` sources and are never leaked to `nekobox`, arbitrary `auto` domains on initial contact, or cross-domain HTTP redirects.
- **Deterministic Catalog Model (`node_id`, `[source]`, `--source`) & Portable URI Export:** assigns stable 12-hex-char `node_id`s and `[source]` badges with automatic cross-source tag collision disambiguation; adds `--source <name>` filtering across `vpn-ctl list`, `urltest`, `select`, and `export-uris`; logs detailed rejection breakdowns (`skipped_xhttp`, `skipped_insecure`, `skipped_ssrf`, `skipped_invalid`, `skipped_unsupported`); synthesizes portable NekoBox-ready share URIs from all catalog protocols (`vless`, `hysteria2`, `trojan`, `ss`, `vmess`, `tuic`, `wireguard`).
- **TUIC & WireGuard (`sing-box 1.12` `endpoints`) Support:** added `tuic://` and `wireguard://` parsers alongside `vless`, `hysteria2`/`hy2`, `trojan`, `ss`, `vmess`, `XRAY_JSON`, and native `sing-box JSON`.
- **Auto-Saving Two-Layer Redacted `vpn-ctl diag` & Unified `vpn-ctl logs`:**
  - `vpn-ctl diag` defaults to `--fast` (`≤ 5s` parallel HTTPS/DNS probes; `--full` runs parallel `ping -c 4`; `--no-save` / `--out <path>` supported) and auto-saves a single attachable bundle in `/var/log/devinfra-vpn/diag/diag-YYYYMMDD-HHMMSS/diag-report.txt` (+ `latest` symlink, keep-last-10 rotation, `O_NOFOLLOW`, `0600`, safe `$SUDO_USER` read access; `~/.local/state/ubuntu-vpn/diag/` without `sudo`) with 7-step checks, `journalctl` tails for all 4 systemd units, and redacted snapshots of `vpn.env`, `config.active.json`, `active_node.json`, routes, and `DEVINFRA_*` chains.
  - Added `vpn-ctl logs [sing-box|updater|watchdog|status|all] [-n N] [-f] [--save] [--out <path>]` piped through the unified structural + regex secret redactor.
- **Smart Best-Node Selection (`vpn-ctl select --best`):** added `sudo vpn-ctl select --best [--no-lte] [--clean] [--source <name>]` to rank catalog servers by `CLEAN` IP reputation and latency and L7-verify the top live server before switching.

### Improved
- **Sub-300ms Offline `vpn-ctl status` & Live `status --refresh`:** `vpn-ctl status` now reads strictly local runtime/catalog/cached-reputation metadata (`< 0.3s`, zero blocking external GeoIP requests); `vpn-ctl status --refresh` performs a live parallel exit-IP and reputation refresh (`≤ 4s`).
- **2-Phase VM-Safe `vpn-ctl urltest` & Disk TTL IP Reputation Cache:**
  - Phase 1 runs a fast `1.2s` parallel TCP+DNS filter (passing UDP/QUIC protocols through) before Phase 2 benchmarks reachable nodes via ephemeral no-TUN `sing-box` with VM-NAT-safe concurrency (`VPN_URLTEST_CONCURRENCY=14` default and automatic `14 -> 8 -> 4` step-down on timeout bursts), live progress in `stderr`, and graceful `SIGINT` (`Ctrl+C`) saving partial metrics.
  - Added persistent TTL cache `/var/lib/devinfra-vpn/ip_reputation_cache.json` (`0644`, `schema_version: 1`) strictly separating `kind: "entry_ip"` (TTL 24h) from `kind: "exit_ip"` (TTL 72h, verified `*` badge).
- **Resilient Parallel Multi-Source Fetch & Single-Process `select`:** fetches all subscriptions in parallel inside one batched `bootstrap-allow` window, caches `(User-Agent, format)` per domain in `sources.state.json`, falls back to per-source last-good cache (`sources.cache.json`) on upstream 5xx/timeouts, and merges `--preflight` + `--activate` into a single Python invocation.
- **Parallel Watchdog Backoff & Offline `:9099` Dashboard Metrics:** `vpn-watchdog.sh` uses parallel `--connect-timeout 2 --max-time 4` probes with exponential failure backoff (`15 -> 30 -> 60 -> 120s`); `vpn-status-server.py` (`:9099`) surfaces `[source]` badges and cached `urltest`/reputation metrics without extra network calls.

### Architecture & Security
- **Modular `lib/ubuntu_vpn/` Package & Inter-Process `flock` Synchronization:** decomposed the 5100-line updater monolith and 12 inline Bash heredocs into a 15-module Python 3.10+ stdlib-only package (`lib/ubuntu_vpn/`) behind a backward-compatible `lib/vpn-sub-updater.py` shim, coordinated by `fcntl.flock` (`/run/devinfra-vpn/ctl.lock` and `/run/devinfra-vpn/metrics.lock`) and versioned state schemas (`schema_version: 1`).
- **Safe Upgrade-in-Place with Automatic Rollback & Cache Hygiene:** `install.sh` reuses SHA256-verified existing `sing-box 1.12.8`, snapshots `lib/` and state files prior to upgrade, and automatically rolls back both code and state if post-install `sing-box check` or `vpn-ctl init` fails; hardened sleep/NetworkManager roaming hooks, dynamic bridge `rp_filter=2`, and `16 MiB` `cache.db` rotation.
- **V2 Automated Verification Gate (`scripts/verify-all.sh`):** enforces LF-only, `+x` bits, `bash -n`/`shellcheck`, `py_compile`/`ruff`/stdlib-only AST audit, Anti-Regression Red Lines, 78 unit/integration tests (including golden fixtures, canary redaction test, and `< 250ms` 1000-node multi-subscription benchmark), and real `sing-box 1.12.8 check -c` validation.

## [2.1.4] - 2026-12-14

### Improved
- **Zero-Downtime Preflight Before `vpn-ctl select <num>`:** tests the target server first via fast 1.5s TCP + 3.5s ephemeral no-TUN `sing-box` L7 check (`--preflight`) BEFORE touching `config.active.json` or restarting `devinfra-sing-box.service`. Dead nodes are rejected in ~1–3.5s (down from 18–25s), automatically marked `TIMEOUT` in `nodes.metrics.json`, and leave the currently running VPN tunnel completely uninterrupted (0ms downtime, zero rollback churn).
- **3–4x Faster Working Server Switches:** tightened `wait_for_clash_api` polling (`0.15s` vs `0.5s`), parallelized `probe_live_egress` (`4s` worst-case vs `12s`), parallelized post-switch `generate_204` + `api.ipapi.is` + `ipinfo.io` checks via `ThreadPoolExecutor`, and moved the `:9099` dashboard cache bust to an async background call.
- **Fixed `vpn-ctl retest` Endpoint:** switched `cmd_retest` from unsupported `/group/auto-proxy/delay` to native `/proxies/auto-proxy/delay`.

## [2.1.3] - 2026-12-14

### Fixed
- **Fixed `vpn-ctl urltest` 404/TIMEOUT Bug on `sing-box 1.12.8`:** replaced unsupported `/group/bench-all/delay` calls with parallel native `GET /proxies/{alias}/delay` requests using safe ASCII alias tags (`n0`, `n1`, ...), fixing both `sing-box 1.12` 404 failures and node tags containing `/` or Cyrillic characters (`HelmProxy / ...`). Also resolves domain hostnames first and uses smaller batches (`40`) to stay friendly with VM NAT tables.
- **Fixed `UNCHECKED` IP Reputation Fallback:** increased `ip-api.com/batch` timeout to 12s with retry and added automatic HTTPS fallback to `https://api.ipapi.is/?q=<ip>` whenever `ip-api.com` times out, is blocked on port 80, or returns HTTP 429; displays `IP checked: X/Y` in the `urltest` summary.
- **Resilient `install.sh` Downloads on Throttled GitHub CDNs:** replaced the hard 60s `--max-time` cutoff with resumable `curl -C -` retries (`--speed-time 30 --speed-limit 1024`) and added `--singbox-tarball <path>`, `--singbox-url <mirror>`, and `--proxy <url>` flags (all SHA256-verified).

## [2.1.2] - 2026-12-14

### Fixed
- **Xray-core v26+ / Happ `XRAY_JSON` TLS Certificate-Pinning Compatibility (`VPN_ALLOW_PINNED_TLS_COMPAT=1`):** fixed `x509: certificate is valid for <name>.home.arpa, not <decoy-sni>` handshake failures on Remnawave/Happ `XRAY_JSON` subscriptions that pair decoy SNIs with self-signed certs verified via `pinnedPeerCertSha256`, `pinnedPeerCertificateChainSha256`, `pinnedPeerCertificatePublicKeySha256`, `verifyPeerCertByName`, `verifyPeerCertInNames`, or custom `certificates`. Unpinned `allowInsecure: true` nodes remain strictly rejected when `VPN_ALLOW_INSECURE=0`.
- **Xray uTLS Alias Normalization & Portable Share URI Export:** normalized Xray-only uTLS fingerprint aliases (`chrome_auto` -> `chrome`, `none` -> omitted) to `sing-box 1.12` supported values, and preserved `allowInsecure=1` in synthesized VLESS/Trojan URIs (`vpn-ctl export-uris`) for NekoBox compatibility.
- **L7-Verified Cold-Start Single-Node Selection:** upgraded `vpn-ctl update` cold-start picking from TCP-only to TCP top-20 pre-probe followed by real end-to-end L7 HTTPS `generate_204` verification via an ephemeral `sing-box` instance, preventing dead-TLS nodes from being pinned automatically.
- **Fast-Fail `vpn-ctl check-ip` When Tunnel Is Down:** tightened curl timeouts (`--connect-timeout 3 --max-time 5`), skipped redundant 3rd API probe when DNS/egress is already timing out, and added an actionable recovery hint.

## [2.1.1] - 2026-12-14

### Fixed & Added
- **Remnawave / Happ `XRAY_JSON` & `sing-box JSON` Subscription Support:** natively parses both Xray JSON (single object or array of configs with `remarks`) and native sing-box JSON responses returned by Remnawave Response Rules (also synthesizes portable share URIs for `vpn-ctl export-uris`).
- **Fixed False `total=1 catalog=0` Parsing Bug:** restricted proxy URI extraction to real proxy schemes (`vless`, `hysteria2`, `hy2`, `trojan`, `ss`, `vmess`, `tuic`, `wireguard`, `happ`) so embedded `https://` URLs inside JSON/HTML no longer hijack parsing, and stripped leading `#...` metadata lines before base64 decoding.
- **Broader Protocol Support:** added `trojan://`, `ss://` (SIP002 + legacy), `vmess://`, and VLESS `http`/`h2` transport parsers.
- **Automatic HWID-Preserving User-Agent Fallback & Clear Diagnostics:** if the default `Happ/2.4.0` UA yields 0 usable nodes, automatically retries with `sing-box/1.12.8`, `v2rayNG/1.10.0`, `Happ/3.7.0`, and `HiddifyNext/2.5.7` (preserving `x-hwid` headers inside the same `bootstrap-allow` window) and logs exact non-secret payload diagnostics (`format`, `bytes`, `skipped_invalid`, `skipped_unsupported`, redacted notice fragments).

## [2.1.0] - 2026-12-14

### Added & Changed
- **Happ / Remnawave HWID Subscription Support:** automatically sends `User-Agent: Happ/2.4.0` alongside `x-hwid`, `x-device-os`, `x-ver-os`, and `x-device-model` with a stable per-host HWID persisted in `/var/lib/devinfra-vpn/hwid` (`0600`), unwraps `happ://add/...` deep links, supports VLESS `httpupgrade` transport, and surfaces clear diagnostics on HWID placeholder notices (`0.0.0.0:1`) or device-limit headers (`x-hwid-max-devices-reached`).
- **Full-Catalog URLTest + Explicit VPN/Proxy IP Flag Verification (`vpn-ctl urltest`):** runs batched L7 HTTPS `generate_204` URLTest via an ephemeral no-TUN `sing-box` instance (without interrupting the active VPN) combined with bulk IP reputation checking (`ip-api.com/batch`) and optional `--deep-ip N` true exit-IP verification through `api.ipapi.is`.
- **Inline Latency & IP Flag Columns in `vpn-ctl select` / `vpn-ctl list`:** persists non-secret metrics in `/var/lib/devinfra-vpn/nodes.metrics.json` (`0644`) and prints **both latency (`ms`/`TIMEOUT`) and explicit IP reputation flag (`CLEAN`, `VPN`, `VPN/PROXY`, `VPN/HOSTING`, `MOBILE/LTE`, `TOR/VPN`, `*` = live exit IP verified)** right next to every server name, with `--clean` and `--sort` filters.
- **Live Post-Switch Verification & Export Helpers:** `vpn-ctl select <num>` verifies live L7 latency + `api.ipapi.is` exit-IP flags immediately on switch; upgraded `vpn-ctl check-ip` with `api.ipapi.is`; added `sudo vpn-ctl hwid` and `sudo vpn-ctl export-uris [file|-]` for importing HWID-fetched subscriptions into legacy clients like NekoBox.

## [2.0.0] - 2026-12-05

### Changed & Fixed
- **Full 500+ Server Catalog + Single-Node Pinning (`VPN_SINGLE_NODE_MODE=1`):** persists every valid subscription server to `/var/lib/devinfra-vpn/nodes.catalog.json` (`sudo vpn-ctl list [filter] [--no-lte]`) while running strictly 1 pinned outbound in `sing-box`.
- **Eliminated Unwanted Silent Server Switching (`VPN_AUTO_FAILOVER=0` default):** persisted pinned node in reboot-safe `/var/lib/devinfra-vpn/selected_node`, disabled silent watchdog failover/restarts by default, relaxed opt-in `auto-proxy` `urltest` to `interval: 10m` / `tolerance: 200`, and removed background subscription refresh from `90-devinfra-vpn`.
- **LTE/Mobile Node Protection (`VPN_EXCLUDE_LTE=1`):** tags `[LTE]` nodes in the catalog and excludes them from automatic cold-start and `auto-proxy` pools while keeping them manually selectable.
- **Rich Server Card & IP Reputation Check:** upgraded `vpn-ctl status`, status dashboard (`:9099`), and added read-only `vpn-ctl check-ip` displaying protocol/flow/uTLS/SNI, endpoint `host:port`, `sing-box` uptime, TUN IP/MTU, IP reputation (`hosting`/`proxy`/`mobile`), and Host-vs-IP timezone comparison (`whoerip.com` readiness).
- **Hard Clean Session Reset on Switch:** flushes Clash connections, `cache.db`, and host DNS cache (`resolvectl flush-caches`) on every `vpn-ctl select`.
- **Honest Ubuntu-First Documentation:** added Verified (`V3`: Ubuntu) / Compatible (`V1`: Debian/Fedora/Arch) / Out-of-scope support matrix.

## [1.0.0] - 2026-12-04

### Added
- Native Linux host VPN stack powered by pinned `sing-box 1.12.8` (`stack: "mixed"` + `dns-in` on `127.0.0.1:1053`).
- Distro-agnostic OS adapters (`systemd`/`openrc`/`runit`, `systemd-resolved`/`resolvconf`/`nat-redirect`, `iptables-nft`/`iptables-legacy`, `dbus-notify`).
- Host-safe dedicated-chain kill-switch (`DEVINFRA_OUT`, `DEVINFRA_OUT6`, `DEVINFRA_BS`, `DEVINFRA_FWD`, `DEVINFRA_DNS_NAT`, `DEVINFRA_MASQ`) with `Before=network-pre.target` boot ordering and zero host `OUTPUT` flushing.
- Dynamic VLESS Reality / Hysteria2 / VMess / Trojan / Shadowsocks subscription parser, TCP pre-prober, SSRF guard, roaming auto-healer, and Android SFA export.
- Read-only unprivileged status dashboard (`http://127.0.0.1:9099`, `vpnstatus` user) with direct `https://ipinfo.io/json` link, strict CSP headers, and instant 0ms short-circuit when stopped in strict mode.
- Sequential 7-step diagnostic suite (`vpn-ctl diag`), L7 HTTPS watchdog with rate-limited desktop alerts, NetworkManager/systemd-sleep roaming hooks, and Polkit `auth_admin` emergency bypass.
- Full automated unit test suite and GitHub Actions CI.
