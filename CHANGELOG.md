# Changelog

All notable changes to `ubuntu-vpn` are documented in this file.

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
