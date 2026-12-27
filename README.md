# `ubuntu-vpn` — Native Ubuntu / Linux Host VPN Daemon (`sing-box 1.12.8`)

[![CI](https://github.com/Macsik121/ubuntu-vpn/actions/workflows/ci.yml/badge.svg)](https://github.com/Macsik121/ubuntu-vpn/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Standalone native Linux host VPN daemon built and **verified on Ubuntu** (`systemd` + `sing-box 1.12.8`, `stack: "mixed"`), structured with a modular Python 3.10+ stdlib-only control plane (`lib/ubuntu_vpn/`), native `nftables` + `iptables` firewall backends, and shipped service templates for `systemd`, `OpenRC`, `runit`, `supervisor`, and `elogind`.

### Key Architecture Highlights (v3.1 / Stage 2–4A)
- **Full-Tunnel Hardening & Zero-Leak Defaults (`D1–D6`):** `route.final = "proxy-select"`, `dns.final = "dns-remote"`, `route.default_domain_resolver = "dns-remote"`, active `hijack-dns`, `VPN_IPV6_MODE=block` default (`ipv4_only` + `ip_version: 6 -> reject` + kernel IPv6 REJECT), `VPN_PROBE_NODES=0` default (no direct `SO_MARK=255` node probing unless opted in), and all 6 cloud/host metadata CIDRs hard-blocked strictly above `fwmark 0xff`, `bootstrap`, `captive-portal`, LAN, and Tailscale.
- **Native `nftables` + Atomic `iptables` & Non-`systemd` Init Templates:** ships native atomic `nftables` (`table inet host_vpn`) alongside atomic `iptables-restore` / `ip6tables-restore` (`iptables-nft` / `iptables-legacy`), dedicated `init/openrc/*`, `init/runit/*`, and `init/supervisor/host-vpn.conf` templates, `elogind` sleep hook installation, and `OnFailure=host-vpn-killswitch-failclosed.service` fail-closed fallback (never `ExecStop=teardown`).
- **First-Class Multi-Subscription Engine & 2-Step `VPN_SUB_SEND_HWID=auto`:** run multiple subscriptions side-by-side via `/etc/host-vpn/subscriptions.conf` (`0600`) or `VPN_SUBSCRIPTION_URLS` with per-source profiles (`auto|happ|nekobox|singbox|xray`), parallel resilient fetching, domain `(UA, format)` caching, per-source fallback cache, and **zero-config upgrade compatibility** with single-URL `VPN_SUBSCRIPTION_URL`. For plain `https://` URLs, `VPN_SUB_SEND_HWID=auto` runs **step 1 without `x-hwid`** and retries **step 2 with `Happ/...` + `x-hwid` + `Linux-Desktop`** only on Happ/HWID challenge, UA rejection, or 0 valid nodes (`happ://...` links start at step 2; **`nekobox` never receives HWID**).
- **Strict Protocol & TLS Matrix:** natively parses `XRAY_JSON` (with decoy-SNI `pinnedPeerCertSha256` bridge & `dialerProxy` chaining), `sing-box JSON`, `happ://add/...`, `vless` (filtering unsupported `mlkem768` encryption), `hysteria2`/`hy2`, `trojan`, `ss`, `vmess`, `tuic`, and `wireguard` (`sing-box 1.12` `endpoints`). Unpinned `allowInsecure: true` is always rejected when `VPN_ALLOW_INSECURE=0`.
- **Tunnel-Only `locale_sync`, Browser Consistency Check & Isolated `vpnstatus`:** automatic fail-soft timezone sync over `socks5h://127.0.0.1:2080` (`locale_sync.py`), `vpn-ctl consistency` (`scripts/check-browser-consistency.sh`), `vpn-ctl captive-portal` (bounded TTL, max `600s`), and strictly isolated `vpnstatus` dashboard (`status-snapshot.json`, zero `systemd-journal` access, zero `clash_secret` reads).
- **2-Phase VM-Safe `vpn-ctl urltest`, 500+ Server Catalog & Redacted Diagnostics:** Phase 1 runs a `1.2s` parallel TCP+DNS pre-filter before Phase 2 benchmarks live servers via ephemeral no-TUN `sing-box` (`generate_204`) with adaptive concurrency (`14 -> 8 -> 4`), disk TTL IP reputation cache (`24h entry_ip` vs `72h exit_ip*`), deterministic `node_id` single-node pinning (`VPN_SINGLE_NODE_MODE=1`, `VPN_AUTO_FAILOVER=0`), offline `status` (`< 0.3s`), and two-layer redacted `vpn-ctl diag` / `vpn-ctl logs`.

### OS Support Matrix

| Tier | Platforms | Verification |
|---|---|---|
| **Primary / Verified** | **Ubuntu** (`systemd` + `systemd-resolved` + `iptables-nft` / native `nftables` + NetworkManager) | **V3** — live Ubuntu VM tested (`vpn-ctl diag`, `whoerip.com`, `ipinfo.io/json`, `ipleak.net`, `dnsleaktest.com`) |
| **Compatible (shipped adapters & templates)** | Debian, Fedora, Arch Linux, Alpine, Void, Gentoo (`systemd` / `openrc` / `runit` / `supervisor`; `iptables-nft` / `iptables-legacy` / native `nftables` `table inet host_vpn`; `systemd-sleep` / `elogind` hooks) | **V2** — pluggable adapters, shipped templates & automated CI tests |
| **Out of scope** | `Clash/Mihomo YAML`, GUI desktop/mobile apps, third-party `pip` packages | Intentionally not shipped |

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) ([Русская версия](docs/ARCHITECTURE.ru.md)) for the portable cross-Linux architectural blueprint, [`SECURITY.md`](SECURITY.md) for the hardened threat & isolation model, and [`docs/ROADMAP.md`](docs/ROADMAP.md) for the v3.0 architecture and SLO contract.

---

## Quick Start (Ubuntu)

```bash
git clone https://github.com/Macsik121/ubuntu-vpn.git
cd ubuntu-vpn

# 1. Inspect preflight & environment conflicts without modifying the host
./install.sh --dry-run

# 2. Install pinned sing-box 1.12.8 (SHA256 verified), init units/templates, Polkit & hooks
sudo ./install.sh

# 3. Configure single subscription in vpn.env OR multiple sources in subscriptions.conf (0600 root:root)
sudo nano /etc/host-vpn/vpn.env
# Optional multi-subscription registry (Happ + NekoBox simultaneously):
# sudo cp config/subscriptions.conf.example /etc/host-vpn/subscriptions.conf
# sudo chmod 600 /etc/host-vpn/subscriptions.conf && sudo nano /etc/host-vpn/subscriptions.conf

# 4. Start the host VPN stack
sudo vpn-ctl start

# 5. Inspect offline server card (<0.3s), verify OS/tunnel consistency & run redacted diagnostics
vpn-ctl status
vpn-ctl consistency
sudo vpn-ctl diag
```

Open the local status dashboard in any browser: **`http://127.0.0.1:9099`** (displays `[source]` badges, cached `urltest` metrics, and direct links to **`https://ipinfo.io/json`**, **`https://whoerip.com`**, and **`https://ipleak.net`**).

### Multi-Subscription Setup (`Happ` + `NekoBox`)

Existing `/etc/host-vpn/vpn.env` (`VPN_SUBSCRIPTION_URL=...`) continues to work after `sudo ./install.sh` with zero edits. To combine Happ/Remnawave and NekoBox subscriptions simultaneously, create `/etc/host-vpn/subscriptions.conf` (`root:root`, `0600`):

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
├── install.sh                                     # Preflight + SHA256 sing-box 1.12.8 reuse + backup/rollback installer
├── uninstall.sh                                   # Clean teardown (reverts locale_sync, preserves UFW/Docker; --purge wipes /etc)
├── scripts/
│   ├── verify-all.sh                              # Mandatory V2 verification gate (LF, +x, lint, Red Lines, tests, sing-box check)
│   ├── ensure-singbox.sh                          # Pinned sing-box 1.12.8 downloader & SHA256 verifier for local/CI checks
│   └── check-browser-consistency.sh               # Tunnel-only OS/DNS/IPv6/GeoIP consistency verifier (vpn-ctl consistency)
├── docs/
│   ├── ARCHITECTURE.md                            # Cross-Linux portable daemon architecture & OS adaptation matrix (EN)
│   ├── ARCHITECTURE.ru.md                         # Cross-Linux portable daemon architecture & OS adaptation matrix (RU)
│   └── ROADMAP.md                                 # v3.0 Definition of Done, SLOs, Waves 0-4 & Anti-Regression Contract
├── config/
│   ├── vpn.env.example                            # Host configuration template -> /etc/host-vpn/vpn.env (0600 root:root)
│   ├── subscriptions.conf.example                 # Multi-subscription Sources Registry template (0600 root:root)
│   └── config.json.example                        # Static sing-box 1.12 fallback config (stack=mixed, dns-in :1053)
├── lib/
│   ├── ubuntu_vpn/                                # Modular Python 3.10+ stdlib package (locking, sources, fetcher, parsers,
│   │                                              #   builder, prober, reputation, catalog, redaction, locale_sync, ctl, cli)
│   ├── adapters.sh                                # Pluggable OS adapters (Init, Dns, Firewall, Notify) + coexistence detectors
│   ├── vpn-sub-updater.py                         # Backward-compatible Strangler Fig shim delegating to ubuntu_vpn
│   ├── vpn-ctl.sh                                 # Thin system CLI (flock, HOSTVPN_* / inet host_vpn, locale-sync, captive-portal)
│   ├── vpn-watchdog.sh                            # Parallel L7 HTTPS watchdog + bootstrap & captive-portal TTL reapers
│   ├── vpn-emergency-bypass.sh                    # Fixed-action Polkit pkexec emergency bypass helper (strict EUID==0)
│   ├── vpn-status-server.py                       # Strictly isolated read-only status dashboard on 127.0.0.1:9099
│   └── vpn-diag.sh                                # Fast parallel 7-step diagnostic suite with 0600 redacted bundles
├── polkit/
│   └── io.hostvpn.vpn.policy                     # Strict auth_admin Polkit policy for pkexec emergency bypass
├── init/
│   ├── openrc/                                    # Shipped OpenRC service scripts (host-vpn-*)
│   ├── runit/                                     # Shipped runit service directories + early-boot kill-switch script
│   └── supervisor/
│       └── host-vpn.conf                      # Shipped supervisord program group template
├── systemd/
│   ├── host-vpn.target                        # Umbrella stack target
│   ├── host-vpn-killswitch.service            # Before=network-pre.target (0ms boot leak window)
│   ├── host-vpn-killswitch-failclosed.service # OnFailure emergency fail-closed lockdown (never ExecStop=teardown)
│   ├── host-vpn-sing-box.service                  # sing-box 1.12.8 service with cold-start updater & post-start hooks
│   ├── host-vpn-updater.service/.timer        # Periodic 6h catalog refresh (never drops pinned server)
│   ├── host-vpn-watchdog.service              # L7 watchdog daemon & TTL chain reaper
│   └── host-vpn-status.service                # Hardened unprivileged (vpnstatus) loopback dashboard (D4 isolated)
├── hooks/
│   ├── 90-host-vpn                            # NetworkManager dispatcher hook (flock-safe firewall/DNS/rp_filter recovery)
│   └── host-vpn-sleep                         # systemd-sleep / elogind hook (preserves pinned node; gates NTP on live kill-switch)
├── tests/
│   ├── fixtures/                                  # Anonymized golden Happ, NekoBox, sing-box & adversarial payloads
│   └── test_*.py                                  # Unit, Stage 2/3/4A, canary-redaction, real sing-box & benchmark suites
└── .github/workflows/ci.yml                       # Ruff, ShellCheck, strict-lint verify-all.sh & live sing-box check CI pipeline
```

---

## Core CLI Commands (`vpn-ctl`)

| Command | Description |
|---|---|
| `vpn-ctl status [--refresh]` | Offline server card (`< 0.3s`, zero GeoIP network wait) or live parallel exit-IP & reputation refresh (`--refresh`) |
| `vpn-ctl consistency [--json\|--dry-run]` | Tunnel-only (`socks5h://127.0.0.1:2080`) check comparing exit IP timezone/country against host timezone, locale, DNS config (`default_domain_resolver`), and `VPN_IPV6_MODE` (`scripts/check-browser-consistency.sh`) |
| `vpn-ctl check-ip` | Live non-cached explicit VPN/Proxy/Hosting/Tor/Mobile IP check (`ipapi.is` + `ip-api.com`) & Host-vs-IP timezone check |
| `sudo vpn-ctl diag [--fast\|--full] [--no-save] [--out <path>]` | Parallel 7-step diagnostics (`≤ 5s` `--fast` default; `--full` adds parallel `ping -c 4`), `journalctl` tails & redacted snapshots saved to timestamped `/var/log/host-vpn/diag/diag-YYYYMMDD-HHMMSS/diag-report.txt` (`0600`, `O_NOFOLLOW`, keep-last-10; `~/.local/state/ubuntu-vpn/diag/` without `sudo`). *Note:* commit `4627ef1` still updates a convenience `diag/latest` symlink; prefer the explicit timestamped path printed by `vpn-ctl diag` or `--out <path>` rather than relying on a predictable `diag/latest` symlink. |
| `sudo vpn-ctl logs [sing-box\|updater\|watchdog\|status\|all] [-n N] [-f] [--save]` | View, follow (`-f`), or save redacted `systemd` logs across all 4 VPN units |
| `sudo vpn-ctl locale-sync [apply\|revert\|status]` | Tunnel-only fail-soft OS timezone (and opt-in locale) sync via `lib/ubuntu_vpn/locale_sync.py`; backs up original values once (`0600`) to `locale_sync.orig.json` and auto-reverts on `stop`/`direct`/`teardown`/`uninstall` |
| `sudo vpn-ctl captive-portal [sec\|off\|status]` | Temporarily permit Wi-Fi login DNS/HTTP/HTTPS (default `180s`, max `600s`, auto-reaped by watchdog); all 6 IMDS CIDRs remain hard-blocked above captive portal |
| `sudo vpn-ctl urltest [filter] [--source <name>] [--no-lte] [--clean] [--deep-ip N]` | 2-phase catalog benchmark (TCP+DNS filter → VM-safe ephemeral `sing-box` L7 URLTest + cached IP reputation) |
| `sudo vpn-ctl list [filter] [--source <name>] [--no-lte] [--clean] [--sort]` | Browse & filter all catalog servers with `[source]`, latency (`ms`/`TCP-OK?`/`TIMEOUT`), and VPN/Proxy/Clean IP flags |
| `sudo vpn-ctl select <num\|tag> [--force]` | Zero-downtime TCP+L7 preflight (`gstatic` -> `cloudflare` fallback + `sing-box` stderr diagnosis; `--force` skips synthetic `generate_204`) followed by atomic 1-server pin, clean restart, live verification, and `locale-sync apply` |
| `sudo vpn-ctl select --best [--no-lte] [--clean] [--source <name>]` | Automatically preflight and switch to the best live server ranked by `CLEAN` IP reputation and latency |
| `sudo vpn-ctl auto` | Opt in to automatic non-LTE `auto-proxy` urltest pool (`interval: 10m`, `tolerance: 200`) |
| `sudo vpn-ctl strict` | Enforce fail-closed IPv4 + IPv6 + DNS kill-switch (default) |
| `sudo vpn-ctl direct` | Intentionally stop VPN, revert `locale_sync`, and switch to direct ISP egress (sends desktop alert) |
| `sudo vpn-ctl proxy` | Disable TUN; expose local HTTP/SOCKS5 mixed proxy on `127.0.0.1:2080` only |
| `sudo vpn-ctl update` | Parallel multi-subscription refresh with 2-step `x-hwid` isolation & fallback cache (preserves pinned server) |
| `sudo vpn-ctl hwid` | Print the persistent per-host HWID sent only to `happ` / `hwid=on` (or step-2 `auto`) subscription panels |
| `sudo vpn-ctl export-uris [file\|-] [--source <name>]` | Export raw or catalog-synthesized portable share URIs (ready for NekoBox clipboard/file import) |
| `sudo vpn-ctl restart` | Cleanly restart `sing-box`, dashboard, and watchdog after upgrades |
| `sudo vpn-ctl export-sfa out.json` | Export Android `sing-box` (SFA) compatible configuration |

### Password-Protected Emergency Bypass (`pkexec`)

If your pinned server or VPN goes down in `strict` mode, traffic stays strictly blocked to prevent IP leaks and a critical desktop alert appears. Switch manually (`sudo vpn-ctl select <num>` or `sudo vpn-ctl select --best`) or bypass intentionally to direct ISP internet after entering your administrator password:

```bash
pkexec /usr/local/lib/host-vpn/vpn-emergency-bypass.sh
```

To re-enable full VPN protection afterwards:

```bash
sudo vpn-ctl strict
```

---

## Full-Tunnel & DNS/IP Synchronization

All generated `sing-box 1.12` configs enforce strict alignment between packet routing and DNS egress:

- **Default Tunnel & Resolver Routing:** `route.final = "proxy-select"`, `dns.final = "dns-remote"`, and `route.default_domain_resolver = "dns-remote"`. Every DNS request hitting `dns-in` (`127.0.0.1:1053`) or sniffed as `protocol: "dns"` is intercepted by `hijack-dns` and forwarded over encrypted DoH (`dns-remote` with `detour: "proxy-select"`).
- **IPv6 Policy (`VPN_IPV6_MODE=block|tunnel`):** defaults to **`block`** — configures `dns.strategy = "ipv4_only"`, adds `{"ip_version": 6, "action": "reject"}` to `route.rules`, and enforces kernel IPv6 REJECT rules so IPv6 never leaks outside the tunnel. Set `VPN_IPV6_MODE=tunnel` only when your upstream node reliably supports IPv6 egress.
- **Opt-In `auto_redirect` (`VPN_TUN_AUTO_REDIRECT=0`):** omitted by default for predictable coexistence with `UFW`, `firewalld`, Docker bridges, and custom VM kernels. Enable (`1`) only after verifying kernel `nftables` `auto_redirect` support on the target host.
- **Bootstrap DNS Loop Invariant:** proxy, detour (`dialerProxy`), and upstream proxy outbounds addressed by a **hostname** strictly receive `"domain_resolver": "dns-direct"` so dialing the VPN server itself never deadlocks waiting on `"dns-remote"` inside the tunnel. Outbounds addressed by a **literal IPv4/IPv6** strictly **omit** `domain_resolver`, guaranteeing zero direct DNS queries when connecting by IP.

---

## OS Timezone & Locale Synchronization (`locale_sync`)

`lib/ubuntu_vpn/locale_sync.py` keeps OS time signals aligned with the tunnel exit IP without breaking connectivity:

- **Defaults & Endpoint:** `VPN_SYNC_TIMEZONE=1` (enabled), `VPN_SYNC_LOCALE=0` (opt-in off so system language is never changed unexpectedly), and `VPN_GEOIP_API_URL=https://ipinfo.io/json` (HTTPS-only, SSRF-checked; falls back to `https://api.ipapi.is/` only when the default URL fails).
- **Tunnel-Only & Fail-Soft:** queries run strictly through `curl -4 --proxy socks5h://127.0.0.1:${VPN_MIXED_PORT}` with ambient proxy variables stripped and are refused in `direct`/`STOPPED` state. GeoIP timeouts, invalid responses, or outages emit a warning and **never break VPN connectivity**.
- **Once-Only Backup & Auto-Revert:** before making the first modification, the original timezone, locale, `/etc/localtime` symlink target, and `/etc/timezone` contents are saved **once** (never overwritten) to `/var/lib/host-vpn/locale_sync.orig.json` (`0600`, `O_NOFOLLOW`) and automatically restored on `vpn-ctl stop`, `direct`, `teardown`, and `uninstall.sh`.
- **Cross-Distro Mechanism:** uses `timedatectl` / `localectl` when `systemd` is active; otherwise atomically swaps the `/etc/localtime` symlink (validated inside `/usr/share/zoneinfo`), updates `/etc/timezone` when present as a regular file, and writes `LANG`/`LC_TIME` to `/run/host-vpn/locale.env` (never overwriting `/etc/locale.conf` on non-`systemd` hosts or when a locale is not installed).
- **GNOME "Automatic Time Zone" (`geoclue`) Conflict Warning:** if GNOME's Automatic Time Zone is enabled, `geoclue` can silently revert timezone back to your physical location (dual management). Disable it in **GNOME Settings → System → Date & Time → Automatic Time Zone**, or run:
  ```bash
  gsettings set org.gnome.desktop.datetime automatic-timezone false
  ```

---

## Browser Consistency Layer

A host/network VPN daemon controls kernel routing, firewalling, DNS, and OS-level timezone/locale — it **cannot and does not patch browser-internal JavaScript or engine APIs**.

**Strict architectural boundary:**
- **VPN daemon layer:** OS & network stack (TUN routing, kill-switch, DNS/IPv6 leak blocking, OS timezone / opt-in locale).
- **Browser profile / extension layer:** browser-exposed APIs that should match the exit IP:
  - `Intl.DateTimeFormat().resolvedOptions().timeZone` (JavaScript timezone)
  - `Accept-Language` HTTP header & `navigator.languages`
  - HTML5 Geolocation API (`navigator.geolocation`)
  - WebRTC ICE candidates (disable non-proxied UDP or restrict to default route)

For browser-side alignment, community extensions commonly used in dedicated profiles include **LocaCloak**, **GeoMirror**, **GeoTime-Spoofer**, and **Anonymity Guard**.

> **Engineering note:** Prefer **engine/CDP-level configuration or dedicated isolated browser profiles** (e.g. `TZ=...`, `LANG=...`, browser WebRTC policy flags, or Chromium/Firefox profile prefs) over fragile JavaScript-prototype monkey-patching, which can break sites or produce inconsistent worker/iframe fingerprints.

Verify OS, DNS, IPv6, and exit-IP alignment at any time (and get a concise advisory checklist for the browser layer):

```bash
vpn-ctl consistency           # human-readable report
vpn-ctl consistency --json    # machine-readable JSON verdict (MATCH | WARN | MISMATCH)
vpn-ctl consistency --dry-run # inspect planned checks without network access
```

---

## Public Wi-Fi, Host/VM & Cross-Distro Operations

### Untrusted Public Wi-Fi & Captive Portals
- On cafes, airports, or hotel networks, set **`VPN_ALLOW_LAN=0`** in `/etc/host-vpn/vpn.env` to block lateral access to RFC1918 subnets (or specify narrow trusted subnets in `VPN_LAN_ALLOW_CIDRS`, which rejects `/0`, public, and metadata CIDRs).
- To complete a Wi-Fi captive-portal login safely without dropping into `direct` mode:
  ```bash
  sudo vpn-ctl captive-portal 180     # default 180s, bounded max 600s; watchdog auto-reaps expired/skewed/orphaned locks
  sudo vpn-ctl captive-portal status  # check remaining TTL
  sudo vpn-ctl captive-portal off     # close early immediately after login
  ```
  Even while `captive-portal` is active, **all 6 cloud/host metadata CIDRs stay hard-blocked above `captive-portal`**.

### Ubuntu Host, VM & SSH/LAN Comfort
- `VPN_ALLOW_LAN=1` is the default for comfortable host ↔ VM SSH/SCP and local LAN access, while **all 6 cloud/host metadata CIDRs** (`169.254.169.254/32`, `169.254.170.2/32`, `169.254.169.250/32`, `169.254.169.253/32`, `fd00:ec2::254/128`, `100.100.100.200/32`) remain hard-blocked strictly above `fwmark 0xff`, `bootstrap`, `captive-portal`, LAN, and Tailscale.
- **Docker / Podman (`VPN_DOCKER_MODE=auto`):** automatically detects `docker0`, `br-*`, `podman*`, `virbr*`, excludes bridge subnets from TUN hijack (`route_exclude_address`), enforces loose `rp_filter=2`, and routes container egress cleanly through `sing-tun` (`HOSTVPN_FWD` / `table inet host_vpn forward` + `MASQUERADE`).
- **VirtualBox / VM NAT & Double-VPN:** `vpn-ctl urltest` uses VM-NAT-safe concurrency (`VPN_URLTEST_CONCURRENCY=14` with step-down on timeout bursts). Under nested host+guest VPNs, set `VPN_MTU=1200` and run `sudo vpn-ctl update && sudo vpn-ctl restart`.
- **Tailscale / WireGuard (`VPN_COEXIST_VPN=safe`):** excludes `100.64.0.0/10` (minus `100.100.100.200/32`) when `tailscale*` is UP.
- **Pre-existing system proxy:** internal scripts strip ambient `HTTP_PROXY`/`HTTPS_PROXY`; use `VPN_UPSTREAM_PROXY=http://...` or `socks5://...` to chain through a corporate proxy.

### Cross-Distro Init, Firewall & Sleep Hooks
- Auto-detected via `lib/adapters.sh` (`VPN_INIT_BACKEND=auto`, `VPN_FW_BACKEND=auto`, `VPN_DNS_BACKEND=auto`, `VPN_NOTIFY_BACKEND=auto`).
- Shipped native `nftables` (`table inet host_vpn`) works without `iptables` wrappers; `iptables-nft` and `iptables-legacy` use atomic `iptables-restore` / `ip6tables-restore` inside dedicated `HOSTVPN_*` chains.
- Shipped init templates cover `systemd` (`systemd/*`), `OpenRC` (`init/openrc/*`), `runit` (`init/runit/*`), and `supervisord` (`init/supervisor/host-vpn.conf`); `install.sh` also deploys the sleep hook to `elogind` (`system-sleep`) when present.

### Key `vpn.env` Variables & Defaults

| Variable | Default | Purpose |
|---|---|---|
| `VPN_SUB_SEND_HWID` | `auto` | 2-step HWID policy for plain `https://` (`1`/`0`/`auto`; `nekobox` never gets HWID) |
| `VPN_FAIL_MODE` | `strict` | Boot & failure mode (`strict` / `fallback` / `proxy` / `direct`) |
| `VPN_IPV6_MODE` | `block` | `block` (`ipv4_only` + IPv6 REJECT) or `tunnel` |
| `VPN_TUN_STACK` | `mixed` | `sing-box` TUN stack (`mixed` / `system` / `gvisor`) |
| `VPN_TUN_AUTO_REDIRECT` | `0` | Opt-in `tun-in.auto_redirect` (enable only after verifying kernel `nftables`) |
| `VPN_ALLOW_LAN` | `1` | Allow RFC1918/LLA LAN access (`0` recommended on public Wi-Fi) |
| `VPN_LAN_ALLOW_CIDRS` | *(empty)* | Optional comma-separated private LAN allowlist (rejects `/0`, public, metadata) |
| `VPN_PROBE_NODES` | `0` | Direct `SO_MARK=255` pre-probe before `sing-box` starts (`0` prevents metadata leaks) |
| `VPN_ALLOW_INSECURE` | `0` | Reject unpinned `allowInsecure: true` nodes (Red Line #4) |
| `VPN_ALLOW_PINNED_TLS_COMPAT` | `1` | Bridge Xray/Happ nodes carrying a real non-empty cert pin onto `sing-box 1.12` |
| `VPN_SINGLE_NODE_MODE` | `1` | Run strictly 1 selected server in `sing-box` while storing 500+ in catalog |
| `VPN_AUTO_FAILOVER` | `0` | Zero silent auto-switching by default |
| `VPN_SYNC_TIMEZONE` | `1` | Tunnel-only fail-soft OS timezone sync (`locale_sync`) |
| `VPN_SYNC_LOCALE` | `0` | Opt-in OS locale sync (`locale_sync`) |
| `VPN_GEOIP_API_URL` | `https://ipinfo.io/json` | HTTPS-only GeoIP endpoint queried over `socks5h://127.0.0.1:${VPN_MIXED_PORT}` |
| `VPN_INIT_BACKEND` / `VPN_FW_BACKEND` | `auto` / `auto` | Override init (`systemd`/`openrc`/`runit`/`supervisor`) or fw (`nftables`/`iptables-*`) |

---

## Upgrading & Running Verification Gates

```bash
git pull
sudo ./install.sh       # SHA256-verifies & reuses sing-box 1.12.8; backs up & auto-rolls back on error
sudo vpn-ctl restart
```

Upgrading from a legacy `devinfra-vpn` installation requires zero manual steps: `sudo ./install.sh` automatically migrates `/etc/devinfra-vpn/vpn.env` and `/var/lib/devinfra-vpn/*` to `/etc/host-vpn/` and `/var/lib/host-vpn/` while retiring old `devinfra-*` units, hooks, Polkit policies, and `DEVINFRA_*` / `table inet devinfra_vpn` firewall rules.

Run the full automated `V2` verification gate (LF-only, `+x`, Bash/Python syntax, stdlib-only check, Anti-Regression Red Lines, unit/Stage 2–4A/benchmark tests, and real `sing-box check -c`):

```bash
./scripts/verify-all.sh
```

---

## Uninstall

```bash
sudo ./uninstall.sh          # removes services/chains/binaries, reverts locale_sync, preserves /etc/host-vpn/vpn.env
sudo ./uninstall.sh --purge  # removes everything including configs & state
```

---

## License

[MIT](LICENSE)
