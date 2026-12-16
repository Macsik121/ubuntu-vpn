# `ubuntu-vpn` — Native Ubuntu / Linux Host VPN Daemon (`sing-box 1.12.8`)

[![CI](https://github.com/Macsik121/ubuntu-vpn/actions/workflows/ci.yml/badge.svg)](https://github.com/Macsik121/ubuntu-vpn/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Standalone native Linux host VPN daemon built and **verified on Ubuntu** (`systemd` + `sing-box 1.12.8`, `stack: "mixed"`), structured with a modular Python 3.10+ stdlib-only control plane (`lib/ubuntu_vpn/`) and pluggable OS adapters for broader Linux compatibility.

### Key Architecture Highlights (v3.0)
- **First-Class Multi-Subscription Engine (Happ + NekoBox Simultaneously):** run multiple subscriptions side-by-side via `/etc/devinfra-vpn/subscriptions.conf` (`0600`) or `VPN_SUBSCRIPTION_URLS` with per-source profiles (`auto|happ|nekobox|singbox|xray`), parallel resilient fetching, domain `(UA, format)` caching, per-source fallback cache on upstream outages, and **100% zero-config upgrade compatibility** with single-URL `VPN_SUBSCRIPTION_URL`.
- **Strict Per-Source `x-hwid` Isolation & Broad Protocol Matrix:** persistent per-host `x-hwid` (`/var/lib/devinfra-vpn/hwid`, `0600`) and `x-device-*` headers are sent **only** to `happ` / `hwid=on` sources and never leaked to `nekobox` or arbitrary domains. Natively parses `XRAY_JSON` (with decoy-SNI `pinnedPeerCertSha256` bridge), `sing-box JSON`, `happ://add/...`, `vless`, `hysteria2`/`hy2`, `trojan`, `ss`, `vmess`, `tuic`, and `wireguard` (`sing-box 1.12` `endpoints`).
- **2-Phase VM-Safe `vpn-ctl urltest` + Disk TTL IP Reputation Cache:** Phase 1 runs a `1.2s` parallel TCP+DNS pre-filter before Phase 2 benchmarks live servers via ephemeral no-TUN `sing-box` (`generate_204`) with VM-NAT-safe adaptive concurrency (`14 -> 8 -> 4`), live `stderr` progress, `Ctrl+C` partial-metrics save, and a disk TTL cache (`ip_reputation_cache.json`: 24h `entry_ip` vs 72h verified `exit_ip*`).
- **Full 500+ Server Catalog, Deterministic `node_id` & Smart `select --best`:** stores every server with a stable `node_id` and `[source]` badge in `/var/lib/devinfra-vpn/nodes.catalog.json` while running **strictly 1 selected server** in `sing-box` (`VPN_SINGLE_NODE_MODE=1`). Switch cleanly via zero-downtime preflight (`sudo vpn-ctl select <num>`) or auto-pick the top verified server (`sudo vpn-ctl select --best --no-lte --clean`).
- **Instant Offline `status` (`< 0.3s`) & Auto-Saving Redacted Diagnostics (`vpn-ctl diag`, `vpn-ctl logs`):** `vpn-ctl status` never blocks on external GeoIP APIs (`vpn-ctl status --refresh` for live checks); `vpn-ctl diag` runs in `≤ 5s` (`--fast` default) and saves an `O_NOFOLLOW` `0600` diagnostic bundle scrubbed by a two-layer structural + regex secret redactor.
- **Zero Silent Auto-Switching, `flock` Concurrency & Host-Safe Kill-Switch:** `VPN_AUTO_FAILOVER=0` default, inter-process `fcntl.flock` (`ctl.lock` + `metrics.lock`), `Before=network-pre.target` 0ms boot leak protection, dedicated `DEVINFRA_*` chains (never flushing host `OUTPUT`), and `install.sh` pre-upgrade backup + automatic rollback.

### OS Support Matrix

| Tier | Platforms | Verification |
|---|---|---|
| **Primary / Verified** | **Ubuntu** (`systemd` + `systemd-resolved` + `iptables-nft` + NetworkManager) | **V3** — live Ubuntu VM tested (`vpn-ctl diag`, `whoerip.com`, `ipinfo.io/json`, `ipleak.net`, `dnsleaktest.com`) |
| **Compatible (by design)** | Debian, Fedora, Arch Linux (`systemd` + `iptables-nft`) | **V1** — pluggable adapters & CI tests |
| **Out of scope** | OpenRC / runit / pure `nftables` without `iptables-nft` / Clash YAML | Not shipped as native units |

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) ([Русская версия](docs/ARCHITECTURE.ru.md)) for the portable cross-Linux architectural blueprint and [`docs/ROADMAP.md`](docs/ROADMAP.md) for the v3.0 architecture and SLO contract.

---

## Quick Start (Ubuntu)

```bash
git clone https://github.com/Macsik121/ubuntu-vpn.git
cd ubuntu-vpn

# 1. Inspect preflight & environment conflicts without modifying the host
./install.sh --dry-run

# 2. Install pinned sing-box 1.12.8 (SHA256 verified), systemd units, Polkit & hooks
sudo ./install.sh

# 3. Configure single subscription in vpn.env OR multiple sources in subscriptions.conf (0600 root:root)
sudo nano /etc/devinfra-vpn/vpn.env
# Optional multi-subscription registry (Happ + NekoBox simultaneously):
# sudo cp config/subscriptions.conf.example /etc/devinfra-vpn/subscriptions.conf
# sudo chmod 600 /etc/devinfra-vpn/subscriptions.conf && sudo nano /etc/devinfra-vpn/subscriptions.conf

# 4. Start the host VPN stack
sudo vpn-ctl start

# 5. Inspect offline server card (<0.3s), live IP reputation & redacted diagnostic bundle
vpn-ctl status
vpn-ctl status --refresh
sudo vpn-ctl diag
```

Open the local status dashboard in any browser: **`http://127.0.0.1:9099`** (displays `[source]` badges, cached `urltest` metrics, and direct links to **`https://ipinfo.io/json`**, **`https://whoerip.com`**, and **`https://ipleak.net`**).

### Multi-Subscription Setup (`Happ` + `NekoBox`)

Existing `/etc/devinfra-vpn/vpn.env` (`VPN_SUBSCRIPTION_URL=...`) continues to work after `sudo ./install.sh` with zero edits. To combine Happ/Remnawave and NekoBox subscriptions simultaneously, create `/etc/devinfra-vpn/subscriptions.conf` (`root:root`, `0600`):

```ini
# Format: name|url|profile|options
happ|https://panel.example.com/sub/TOKEN|happ|hwid=on,pinned_tls_compat=on,allow_insecure=0
neko|https://neko.example.net/api/v1/client/subscribe?token=TOKEN|nekobox|hwid=off,allow_insecure=0
```

Then refresh, benchmark, and select across all sources (or filter with `--source happ` / `--source neko`):

```bash
sudo vpn-ctl update
sudo vpn-ctl urltest --no-lte
sudo vpn-ctl select --best --no-lte --clean
```

---

## Repository Layout

```text
ubuntu-vpn/
├── install.sh                       # Preflight + SHA256 sing-box 1.12.8 reuse + backup/rollback installer
├── uninstall.sh                     # Clean teardown (preserves host UFW/Docker; --purge deletes /etc/devinfra-vpn)
├── scripts/
│   ├── verify-all.sh                # Mandatory V2 verification gate (LF, +x, lint, Red Lines, tests, sing-box check)
│   └── ensure-singbox.sh            # Pinned sing-box 1.12.8 downloader & SHA256 verifier for local/CI checks
├── docs/
│   ├── ARCHITECTURE.md              # Cross-Linux portable daemon architecture & OS adaptation matrix (EN)
│   ├── ARCHITECTURE.ru.md           # Cross-Linux portable daemon architecture & OS adaptation matrix (RU)
│   └── ROADMAP.md                   # v3.0 Definition of Done, SLOs, Waves 0-4 & Anti-Regression Contract
├── config/
│   ├── vpn.env.example              # Host configuration template -> /etc/devinfra-vpn/vpn.env (0600 root:root)
│   ├── subscriptions.conf.example   # Multi-subscription Sources Registry template (0600 root:root)
│   └── config.json.example          # Static sing-box 1.12 fallback config (stack=mixed, dns-in :1053)
├── lib/
│   ├── ubuntu_vpn/                  # Modular Python 3.10+ stdlib package (locking, sources, fetcher, parsers,
│   │                                #   builder, prober, reputation, catalog, redaction, ctl, cli)
│   ├── adapters.sh                  # 4 pluggable OS adapters (Init, Dns, Firewall, Notify) + coexistence detectors
│   ├── vpn-sub-updater.py           # Backward-compatible Strangler Fig shim delegating to ubuntu_vpn
│   ├── vpn-ctl.sh                   # Thin system CLI (flock, dedicated DEVINFRA_* kill-switch, systemd, resolvectl)
│   ├── vpn-watchdog.sh              # Parallel L7 HTTPS watchdog with exponential backoff (auto-failover OFF default)
│   ├── vpn-emergency-bypass.sh      # Fixed-action Polkit pkexec emergency bypass helper
│   ├── vpn-status-server.py         # Unprivileged read-only status dashboard on 127.0.0.1:9099
│   └── vpn-diag.sh                  # Fast parallel 7-step diagnostic suite with auto-saved 0600 redacted bundles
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
│   ├── 90-devinfra-vpn              # NetworkManager dispatcher hook (flock-safe firewall/DNS/rp_filter recovery)
│   └── devinfra-vpn-sleep           # systemd-sleep hook (preserves pinned node & state across suspend/resume)
├── tests/
│   ├── fixtures/                    # Anonymized golden Happ, NekoBox, sing-box & adversarial payloads
│   └── test_*.py                    # 78 unit, integration, canary-redaction, real sing-box & benchmark tests
└── .github/workflows/ci.yml         # Ruff, ShellCheck, strict-lint verify-all.sh & live sing-box check CI pipeline
```

---

## Core CLI Commands (`vpn-ctl`)

| Command | Description |
|---|---|
| `vpn-ctl status [--refresh]` | Offline server card (`< 0.3s`, zero GeoIP network wait) or live parallel exit-IP & reputation refresh (`--refresh`) |
| `vpn-ctl check-ip` | Live non-cached explicit VPN/Proxy/Hosting/Tor/Mobile IP check (`ipapi.is` + `ip-api.com`) & Host-vs-IP timezone check |
| `sudo vpn-ctl diag [--fast\|--full] [--no-save] [--out <path>]` | Parallel 7-step diagnostics (`≤ 5s` `--fast` default; `--full` adds parallel `ping -c 4`), `journalctl` tails & redacted snapshots saved to `/var/log/devinfra-vpn/diag/latest/diag-report.txt` |
| `sudo vpn-ctl logs [sing-box\|updater\|watchdog\|status\|all] [-n N] [-f] [--save]` | View, follow (`-f`), or save redacted `systemd` logs across all 4 VPN units |
| `sudo vpn-ctl urltest [filter] [--source <name>] [--no-lte] [--clean] [--deep-ip N]` | 2-phase catalog benchmark (TCP+DNS filter → VM-safe ephemeral `sing-box` L7 URLTest + cached IP reputation) |
| `sudo vpn-ctl list [filter] [--source <name>] [--no-lte] [--clean] [--sort]` | Browse & filter all catalog servers with `[source]`, latency (`ms`/`TCP-OK?`/`TIMEOUT`), and VPN/Proxy/Clean IP flags |
| `sudo vpn-ctl select <num\|tag> [--force]` | Zero-downtime TCP+L7 preflight (`gstatic` -> `cloudflare` fallback + `sing-box` stderr diagnosis; `--force` skips synthetic `generate_204`) followed by atomic 1-server pin, clean restart, and 2-step live verification |
| `sudo vpn-ctl select --best [--no-lte] [--clean] [--source <name>]` | Automatically preflight and switch to the best live server ranked by `CLEAN` IP reputation and latency |
| `sudo vpn-ctl auto` | Opt in to automatic non-LTE `auto-proxy` urltest pool (`interval: 10m`, `tolerance: 200`) |
| `sudo vpn-ctl strict` | Enforce fail-closed IPv4 + IPv6 + DNS kill-switch (default) |
| `sudo vpn-ctl direct` | Intentionally stop VPN and switch to direct ISP egress (sends desktop alert) |
| `sudo vpn-ctl proxy` | Disable TUN; expose local HTTP/SOCKS5 mixed proxy on `127.0.0.1:2080` only |
| `sudo vpn-ctl update` | Parallel multi-subscription refresh with per-source `x-hwid` isolation & fallback cache (preserves pinned server) |
| `sudo vpn-ctl hwid` | Print the persistent per-host HWID sent only to `happ` / `hwid=on` subscription panels |
| `sudo vpn-ctl export-uris [file\|-] [--source <name>]` | Export raw or catalog-synthesized portable share URIs (ready for NekoBox clipboard/file import) |
| `sudo vpn-ctl restart` | Cleanly restart `sing-box`, dashboard, and watchdog after upgrades |
| `sudo vpn-ctl export-sfa out.json` | Export Android `sing-box` (SFA) compatible configuration |

### Password-Protected Emergency Bypass (`pkexec`)

If your pinned server or VPN goes down in `strict` mode, traffic stays strictly blocked to prevent IP leaks and a critical desktop alert appears. Switch manually (`sudo vpn-ctl select <num>` or `sudo vpn-ctl select --best`) or bypass intentionally to direct ISP internet after entering your administrator password:

```bash
pkexec /usr/local/lib/devinfra-vpn/vpn-emergency-bypass.sh
```

To re-enable full VPN protection afterwards:

```bash
sudo vpn-ctl strict
```

---

## Coexistence with Docker, Foreign VPNs & System Proxies

- **Docker / Podman (`VPN_DOCKER_MODE=auto`):** automatically detects `docker0`, `br-*`, `podman*`, `virbr*`, excludes bridge subnets from TUN hijack (`route_exclude_address`), enforces loose `rp_filter=2` across newly created bridges on roaming/resume, and routes container egress cleanly through `sing-tun` (`DEVINFRA_FWD` + `MASQUERADE`).
- **VirtualBox / VM NAT & Double-VPN:** `vpn-ctl urltest` uses VM-NAT-safe concurrency (`VPN_URLTEST_CONCURRENCY=14` with automatic step-down on timeout bursts). If you experience TLS timeouts under nested host+guest VPNs, set `VPN_MTU=1200` in `/etc/devinfra-vpn/vpn.env` and run `sudo vpn-ctl update && sudo vpn-ctl restart`.
- **Tailscale / WireGuard (`VPN_COEXIST_VPN=safe`):** automatically excludes `100.64.0.0/10` when `tailscale*` is detected.
- **Pre-existing system proxy:** internal scripts strip ambient `HTTP_PROXY`/`HTTPS_PROXY` to prevent proxy loops. Set `VPN_UPSTREAM_PROXY=http://...` or `socks5://...` in `/etc/devinfra-vpn/vpn.env` to chain `sing-box` over a corporate proxy.

---

## Upgrading & Running Verification Gates

```bash
git pull
sudo ./install.sh       # SHA256-verifies & reuses sing-box 1.12.8; backs up & auto-rolls back on error
sudo vpn-ctl restart
```

Run the full automated `V2` verification gate (LF-only, `+x`, Bash/Python syntax, stdlib-only check, Anti-Regression Red Lines, 78 unit/benchmark tests, and real `sing-box check -c`):

```bash
./scripts/verify-all.sh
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
