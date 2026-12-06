# `ubuntu-vpn` — Native Ubuntu / Linux Host VPN Daemon (`sing-box 1.12.8`)

[![CI](https://github.com/Macsik121/ubuntu-vpn/actions/workflows/ci.yml/badge.svg)](https://github.com/Macsik121/ubuntu-vpn/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Standalone native Linux host VPN daemon built and **verified on Ubuntu** (`systemd` + `sing-box 1.12.8`, `stack: "mixed"`), structured with pluggable OS adapters for broader Linux compatibility.

### Key Architecture Highlights (v2)
- **Full 500+ Server Catalog + Single-Node Pinning (`VPN_SINGLE_NODE_MODE=1`):** saves every valid server from your subscription into `/var/lib/devinfra-vpn/nodes.catalog.json` (`sudo vpn-ctl list [filter] [--no-lte]`) while running **strictly 1 selected server** in `sing-box` — no 30-node cap and no background `urltest` noise.
- **Zero Silent Auto-Switching (`VPN_AUTO_FAILOVER=0` default):** your pinned server is persisted in `/var/lib/devinfra-vpn/selected_node` (survives reboots & 6h subscription refreshes) and is **never** switched behind your back on transient network jitter.
- **0ms Boot Leak Window & Host-Safe Kill-Switch:** `Before=network-pre.target` + dedicated chains (`DEVINFRA_OUT`, `DEVINFRA_OUT6`, `DEVINFRA_DNS_NAT`, `DEVINFRA_FWD`, `DEVINFRA_MASQ`) that never flush UFW, firewalld, Docker, or Tailscale rules.
- **Rich Server Card & IP Reputation Check:** `vpn-ctl status` and `vpn-ctl check-ip` show protocol/flow/uTLS/SNI, endpoint `host:port`, `sing-box` uptime, TUN IP/MTU, live exit IP, **IP reputation (`hosting`/`proxy`/`mobile`)**, and **Host vs IP timezone mismatch** (`whoerip.com` readiness).
- **LTE/Mobile Node Protection (`VPN_EXCLUDE_LTE=1`):** tags `[LTE]` nodes in the catalog and excludes them from automatic cold-start / `auto-proxy` pools (while keeping them manually selectable).

### OS Support Matrix

| Tier | Platforms | Verification |
|---|---|---|
| **Primary / Verified** | **Ubuntu** (`systemd` + `systemd-resolved` + `iptables-nft` + NetworkManager) | **V3** — live Ubuntu VM tested (`vpn-ctl diag`, `whoerip.com`, `ipinfo.io/json`, `ipleak.net`, `dnsleaktest.com`) |
| **Compatible (by design)** | Debian, Fedora, Arch Linux (`systemd` + `iptables-nft`) | **V1** — pluggable adapters & CI tests |
| **Out of scope** | OpenRC / runit / pure `nftables` without `iptables-nft` | Not shipped as native units |

---

## Quick Start (Ubuntu)

```bash
git clone https://github.com/Macsik121/ubuntu-vpn.git
cd ubuntu-vpn

# 1. Inspect preflight & environment conflicts without modifying the host
./install.sh --dry-run

# 2. Install pinned sing-box 1.12.8 (SHA256 verified), systemd units, Polkit & hooks
sudo ./install.sh

# 3. Configure your dynamic subscription URL (file is enforced 0600 root:root)
sudo nano /etc/devinfra-vpn/vpn.env

# 4. Start the host VPN stack
sudo vpn-ctl start

# 5. Inspect detailed server card, IP reputation & full 7-step diagnostics
vpn-ctl status
vpn-ctl check-ip
sudo vpn-ctl diag
```

Open the local status dashboard in any browser: **`http://127.0.0.1:9099`** (includes direct links to **`https://ipinfo.io/json`**, **`https://whoerip.com`**, and **`https://ipleak.net`**).

---

## Repository Layout

```text
ubuntu-vpn/
├── install.sh                       # Preflight + pinned sing-box 1.12.8 (SHA256) + systemd/hooks/Polkit installer
├── uninstall.sh                     # Clean teardown (preserves host UFW/Docker; --purge deletes /etc/devinfra-vpn)
├── config/
│   ├── vpn.env.example              # Host configuration template -> /etc/devinfra-vpn/vpn.env (0600 root:root)
│   └── config.json.example          # Static sing-box 1.12 fallback config (stack=mixed, dns-in :1053)
├── lib/
│   ├── adapters.sh                  # 4 pluggable OS adapters (Init, Dns, Firewall, Notify) + coexistence detectors
│   ├── vpn-sub-updater.py           # Full 500+ catalog parser, single-node pinner, LTE filter, roaming healer, SFA export
│   ├── vpn-ctl.sh                   # Control CLI, rich status card, check-ip & host-safe dedicated-chain kill-switch
│   ├── vpn-watchdog.sh              # L7 HTTPS watchdog (auto-failover OFF by default) + rate-limited desktop alerts
│   ├── vpn-emergency-bypass.sh      # Fixed-action Polkit pkexec emergency bypass helper
│   ├── vpn-status-server.py         # Unprivileged read-only status dashboard on 127.0.0.1:9099
│   └── vpn-diag.sh                  # Sequential 7-step network diagnostic script (ping, dig, ipinfo.io/json, leaks)
├── polkit/
│   └── io.devinfra.vpn.policy       # Strict auth_admin Polkit policy for pkexec emergency bypass
├── systemd/
│   ├── devinfra-vpn.target          # Umbrella stack target
│   ├── devinfra-vpn-killswitch.service # Before=network-pre.target (0ms boot leak window)
│   ├── devinfra-sing-box.service    # sing-box 1.12.8 service with cold-start updater & post-start hooks
│   ├── devinfra-vpn-updater.service/.timer # Periodic 6h catalog refresh (never drops pinned server)
│   ├── devinfra-vpn-watchdog.service # L7 watchdog daemon
│   └── devinfra-vpn-status.service  # Hardened unprivileged (vpnstatus) loopback dashboard
├── hooks/
│   ├── 90-devinfra-vpn              # NetworkManager dispatcher hook (re-arms firewall/DNS on roaming)
│   └── devinfra-vpn-sleep           # systemd-sleep hook (clean recovery after suspend/hibernate)
├── tests/
│   └── test_host_vpn.py             # Standalone automated unit & security regression test suite
└── .github/workflows/ci.yml         # Syntax, LF, unit test & dry-run CI pipeline
```

---

## Core CLI Commands (`vpn-ctl`)

| Command | Description |
|---|---|
| `vpn-ctl status` | Read-only detailed server card: mode, pinning, protocol/SNI/uTLS, endpoint, uptime, TUN IP/MTU, exit IP, reputation & TZ check |
| `vpn-ctl check-ip` | Live non-cached IP reputation (`hosting`/`proxy`/`mobile`) & Host-vs-IP timezone check (`whoerip.com` readiness) |
| `sudo vpn-ctl diag` | Sequential 7-step diagnostics (`ping -c 4`, `dig`, `curl https://ipinfo.io/json`, IPv6/DNS leak, routes, Docker, MTU) |
| `sudo vpn-ctl list [filter] [--no-lte]` | Browse & search **all 500+ servers** in your subscription catalog (original `#index` preserved for `select`) |
| `sudo vpn-ctl select <num\|tag>` | Pin strictly 1 server cleanly (flushes sockets, `cache.db`, and DNS cache; auto-rolls back dead nodes) |
| `sudo vpn-ctl auto` | Opt in to automatic non-LTE `auto-proxy` urltest pool (`interval: 10m`, `tolerance: 200`) |
| `sudo vpn-ctl strict` | Enforce fail-closed IPv4 + IPv6 + DNS kill-switch (default) |
| `sudo vpn-ctl direct` | Intentionally stop VPN and switch to direct ISP egress (sends desktop alert) |
| `sudo vpn-ctl proxy` | Disable TUN; expose local HTTP/SOCKS5 mixed proxy on `127.0.0.1:2080` only |
| `sudo vpn-ctl update` | Refresh full 500+ server catalog immediately (preserves your pinned server across refreshes) |
| `sudo vpn-ctl restart` | Cleanly restart `sing-box`, dashboard, and watchdog after upgrades |
| `sudo vpn-ctl export-sfa out.json` | Export Android `sing-box` (SFA) compatible configuration |

### Password-Protected Emergency Bypass (`pkexec`)

If your pinned server or VPN goes down in `strict` mode, traffic stays strictly blocked to prevent IP leaks and a critical desktop alert appears. Switch manually (`sudo vpn-ctl select <num>`) or bypass intentionally to direct ISP internet after entering your administrator password:

```bash
pkexec /usr/local/lib/devinfra-vpn/vpn-emergency-bypass.sh
```

To re-enable full VPN protection afterwards:

```bash
sudo vpn-ctl strict
```

---

## Coexistence with Docker, Foreign VPNs & System Proxies

- **Docker / Podman (`VPN_DOCKER_MODE=auto`):** automatically detects `docker0`, `br-*`, `podman*`, `virbr*`, excludes bridge subnets from TUN hijack (`route_exclude_address`), sets loose `rp_filter=2`, and routes container egress cleanly through `sing-tun` (`DEVINFRA_FWD` + `MASQUERADE`).
- **Double-VPN (e.g., inside a VM whose host already runs VPN):** if you experience TLS timeouts under nested VPNs, set `VPN_MTU=1200` in `/etc/devinfra-vpn/vpn.env` and run `sudo vpn-ctl update && sudo vpn-ctl restart`.
- **Tailscale / WireGuard (`VPN_COEXIST_VPN=safe`):** automatically excludes `100.64.0.0/10` when `tailscale*` is detected.
- **Pre-existing system proxy:** internal scripts strip ambient `HTTP_PROXY`/`HTTPS_PROXY` to prevent proxy loops. Set `VPN_UPSTREAM_PROXY=http://...` or `socks5://...` in `/etc/devinfra-vpn/vpn.env` to chain `sing-box` over a corporate proxy.

---

## Upgrading & Running Tests

```bash
git pull
sudo ./install.sh
sudo vpn-ctl restart
```

Run the standalone unit test suite locally:

```bash
python3 -m unittest discover -s tests -v
```

---

## Uninstall

```bash
sudo ./uninstall.sh          # removes services/chains/binaries, preserves /etc/devinfra-vpn/vpn.env
sudo ./uninstall.sh --purge  # removes everything including configs & state
```

---

## License

[MIT](LICENSE)
