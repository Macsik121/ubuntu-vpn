# Changelog

All notable changes to `ubuntu-vpn` are documented in this file.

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
