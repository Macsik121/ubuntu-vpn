# Universal System VPN Daemon Architecture (`v3.1`) & Cross-Linux / Android Adaptation Guide

> Русская версия: [`ARCHITECTURE.ru.md`](ARCHITECTURE.ru.md)

This document defines the production architecture of **`ubuntu-vpn` v3.1 (Stage 2–4A)** (verified on Ubuntu Linux + pinned `sing-box 1.12.8`) and provides a **complete engineering blueprint for adapting the daemon across 95–99% of Linux-based operating systems** — including Debian/Ubuntu derivatives, **ALT Linux** and enterprise domestic distributions, Fedora/RHEL with SELinux, Arch/openSUSE/Gentoo, immutable & declarative systems (SteamOS, Silverblue, NixOS), minimal non-systemd environments (Alpine, Void, Devuan), routers (OpenWrt, Entware), containers/WSL2, and the **Android ecosystem** (Non-Root `VpnService`, Rooted Magisk/KernelSU, and Termux).

---

## 1. Architectural Foundation (`v3.1`): Hexagonal Core + 6 OS Adapter Ports

Scattering distro-specific `if ubuntu / elif fedora / elif alt / elif alpine` checks across subscription parsers and routing state machines creates fragile software. In `v3.1`, the system is strictly partitioned into three layers using **Hexagonal Architecture (Ports & Adapters)**:

1. **OS-Agnostic Control-Plane Core (`lib/ubuntu_vpn/`, Python 3.10+ stdlib-only, zero third-party packages):** multi-subscription registry, 2-step `x-hwid` isolation (`auto`), parsers for 7+ proxy protocols and JSON schemas, deterministic `node_id` catalog, 2-phase VM-safe `urltest`, TTL IP reputation cache, loop-free full-tunnel config compiler, tunnel-only `locale_sync.py`, `fcntl.flock` concurrency locks, and two-layer secret redaction.
2. **High-Performance Data Plane (`sing-box 1.12.8` / `libbox`):** a single static binary (`CGO_ENABLED=0`) handling encryption, TUN/Mixed proxying (`stack: "mixed"`), and local DoH DNS resolution (`dns-in` on `127.0.0.1:1053` with `default_domain_resolver: "dns-remote"`).
3. **6 Thin Platform Adaptation Ports (`lib/adapters.sh`, `lib/vpn-ctl.sh`, `init/*`, `systemd/*`, `hooks/*`, `scripts/check-browser-consistency.sh`):** the only layer aware of the host init system, firewall backend, DNS resolver, Mandatory Access Control (SELinux/AppArmor/Parsec), and filesystem layout.

```mermaid
flowchart TB
    subgraph CORE["1. OS-Agnostic Control-Plane Core — lib/ubuntu_vpn/ (Python 3.10+ stdlib-only)"]
        direction TB
        SRC["sources.py + fetcher.py<br/>- Multi-subscription registry (subscriptions.conf / env)<br/>- Profiles: auto|happ|nekobox|singbox|xray<br/>- 2-step hwid=auto & redirect header stripping<br/>- Parallel fetch + per-source fallback cache"]
        PRS["parsers/ (uris, xray_json, singbox_json)<br/>- VLESS / Hysteria2 / Trojan / SS / VMess / TUIC / WG<br/>- XRAY_JSON pinnedPeerCertSha256 & dialerProxy<br/>- SSRF guard + NekoBox URI & Android SFA export"]
        CAT["catalog.py + reputation.py + locking.py<br/>- 500+ node catalog (schema_version: 1, node_id)<br/>- TTL reputation cache: entry_ip (24h) vs exit_ip* (72h)<br/>- Inter-process fcntl.flock (ctl.lock / metrics.lock)"]
        PRB["prober.py + builder.py + ctl.py<br/>- 2-phase URLTest (1.2s TCP -> VM-safe sing-box L7)<br/>- route.final=proxy-select, default_domain_resolver=dns-remote<br/>- VPN_IPV6_MODE=block & 6 IMDS CIDRs rejected<br/>- Loop-free bootstrap dns-direct (hostname outbounds only)"]
        LOC["locale_sync.py + redaction.py<br/>- Tunnel-only socks5h GeoIP TZ/locale sync (fail-soft)<br/>- Once-only 0600 backup & auto-revert on stop/direct<br/>- 2-layer secret sanitizer (O_NOFOLLOW, 0600 diag)"]
        SRC --> PRS --> CAT --> PRB
        LOC --- CAT
        LOC --- PRB
    end

    subgraph DPLANE["2. Data Plane — Pinned sing-box 1.12.8 / libbox (CGO_ENABLED=0)"]
        ENG["TUN (sing-tun, stack=mixed, auto_redirect=0 default) / Mixed (:2080)<br/>dns-in (:1053 -> dns-remote DoH) | Clash API (127.0.0.1:9090)<br/>Status UI (127.0.0.1:9099, D4 status-snapshot.json isolated)"]
    end

    subgraph PORTS["3. Six Platform Adaptation Ports (Shipped OS Adapters & Templates)"]
        direction LR
        P1["P1. Init / Lifecycle<br/>systemd + failclosed /<br/>OpenRC / runit /<br/>supervisor (shipped)"]
        P2["P2. Firewall & Routing<br/>atomic iptables-restore /<br/>native nftables<br/>(table inet devinfra_vpn)<br/>+ captive-portal TTL"]
        P3["P3. System DNS<br/>systemd-resolved /<br/>openresolv / netconfig /<br/>dnsmasq / NAT :53"]
        P4["P4. Privilege & MAC<br/>Polkit EUID==0 / D4<br/>vpnstatus isolation /<br/>AppArmor / SELinux"]
        P5["P5. Storage & Packaging<br/>FHS / Immutable /opt /<br/>tmpfs / Nix store /<br/>deb / rpm / apk / aar"]
        P6["P6. Events & UX<br/>NetworkManager /<br/>systemd-sleep / elogind /<br/>consistency check / :9099"]
    end

    CORE <==> DPLANE
    CORE <==> PORTS
    DPLANE <==> PORTS
```

---

## 2. Platform-Independent Core Invariants (Mandatory Across All Ports)

1. **Anti-Loop Routing Bypass:**
   - Standard Linux (root / `CAP_NET_ADMIN`): proxy and bootstrap sockets set `SO_MARK = 0xff` (`routing_mark: 255`), routed via `ip rule add fwmark 0xff lookup main priority 100` directly to the physical uplink. Cold-start DNS lookups (`ctl.py resolve-marked`) also emit `SO_MARK = 255` UDP queries to bypass local `:53` NAT redirection.
   - Non-Root Android: `VpnService.protect(socketFd)` registers outbound sockets with `netd` so they bypass `tunFd`.
2. **Host-Safe Fail-Closed Kill-Switch & 6 Metadata CIDRs:**
   - Never execute `iptables -F OUTPUT`, `ip6tables -F OUTPUT`, or `nft flush ruleset` (preserves UFW, `firewalld`, Docker, Podman, Libvirt, Fail2ban, and Tailscale).
   - Operate strictly inside dedicated jump chains (`DEVINFRA_OUT`, `DEVINFRA_OUT6`, `DEVINFRA_BS`, `DEVINFRA_CP`, `DEVINFRA_FWD`, `DEVINFRA_DNS_NAT`, `DEVINFRA_MASQ`) via atomic `iptables-restore`/`ip6tables-restore`, or in native atomic `table inet devinfra_vpn` (`priority filter - 10`).
   - Hard-block all 6 cloud/host metadata CIDRs (`169.254.169.254/32`, `169.254.170.2/32`, `169.254.169.250/32`, `169.254.169.253/32`, `fd00:ec2::254/128`, `100.100.100.200/32`) strictly **above** `fwmark 0xff`, `bootstrap`, `captive-portal`, LAN, and Tailscale, subtract them from `route_exclude_address`, and reject them in `sing-box` `route.rules`.
   - Default `VPN_IPV6_MODE=block` enforces `ipv4_only` + `ip_version: 6 -> reject` + kernel IPv6 REJECT; `OnFailure=devinfra-vpn-killswitch-failclosed.service` locks egress down if kill-switch or `sing-box` fails (never `ExecStop=teardown`).
   - Temporary Wi-Fi login (`vpn-ctl captive-portal`) is bounded to `<= 600s` (default `180s`) and actively reaped by `vpn-watchdog.sh`.
3. **Full-Tunnel DNS/IP Synchronization & Bootstrap Loop Invariant:**
   - Bind system DNS to the tunnel (`resolvectl` / `resolvconf`), intercept direct UDP/TCP `:53` packets in kernel NAT (`DEVINFRA_DNS_NAT` / `table inet devinfra_vpn` -> `127.0.0.1:1053`), and enforce `route.final = "proxy-select"`, `dns.final = "dns-remote"`, `route.default_domain_resolver = "dns-remote"`, and `hijack-dns`.
   - Attach `domain_resolver: "dns-direct"` strictly to **hostname-addressed** proxy/detour/upstream outbounds so dialing the server never deadlocks on `dns-remote`; **literal IP** proxy servers omit `domain_resolver` so zero direct DNS queries occur.
   - `VPN_TUN_AUTO_REDIRECT=0` by default (opt-in only after verifying kernel `nftables` support); `VPN_PROBE_NODES=0` by default (no direct `SO_MARK=255` pre-probing).
4. **Single-Node Pinning & Zero Silent Failover:**
   - Keep the full multi-subscription catalog (`500–2000+` nodes in `nodes.catalog.json`) decoupled from `config.active.json` (default `VPN_SINGLE_NODE_MODE=1`, `VPN_AUTO_FAILOVER=0`, and never place `direct` inside `proxy-select`).
5. **Strict Per-Source 2-Step `x-hwid` & TLS Isolation:**
   - `VPN_SUB_SEND_HWID=auto` fetches plain `https://` URLs without `x-hwid` on step 1, retrying step 2 (`Happ/...` + `x-hwid` + `Linux-Desktop`) only on Happ challenge, UA rejection, or 0 valid nodes. `nekobox` **never** receives `x-hwid`, cross-domain redirects strip device headers, and unpinned `allowInsecure: true` nodes are rejected when `VPN_ALLOW_INSECURE=0`.
6. **Inter-Process Locking (`flock`), Batched `bootstrap-allow` & Upgrade Rollback:**
   - Serialize mutating operations via `/run/devinfra-vpn/ctl.lock` and metric updates via `metrics.lock`; open `DEVINFRA_BS` once per batch of subscription hosts (`UID 0` only) and revoke in `finally`; snapshot and auto-roll back `lib/` and state files on failed upgrades.
7. **Honest `entry_ip` vs `exit_ip*` Reputation & Tunnel-Only `locale_sync`:**
   - Never conflate DNS-resolved proxy entry IPs (`entry_ip`, TTL 24h) with tunnel-verified exit IPs (`exit_ip*`, TTL 72h) in `ip_reputation_cache.json`.
   - `locale_sync.py` and `scripts/check-browser-consistency.sh` query GeoIP strictly over `socks5h://127.0.0.1:${VPN_MIXED_PORT}` (refused in `direct` mode, SSRF-checked, fail-soft, once-only `0600` `locale_sync.orig.json` backup with auto-revert).
8. **Strict `vpnstatus` Isolation (`D4`), Two-Layer Redaction & `O_NOFOLLOW` `0600` Bundles:**
   - `vpnstatus` is never in `systemd-journal`, never reads `clash_secret`, runs with `InaccessiblePaths=-/etc/devinfra-vpn -/var/lib/devinfra-vpn`, and reads only `0640 root:vpnstatus` `/run/devinfra-vpn/status-snapshot.json`, `0644` `status.env`/`nodes.metrics.json`, and `0640 root:vpnstatus` `/var/log/devinfra-vpn/sing-box.log`.
   - Scrub all `vpn-ctl diag` bundles (timestamped `diag-YYYYMMDD-HHMMSS/diag-report.txt`, `0600`, `O_NOFOLLOW`; note `4627ef1` still updates `diag/latest`), `vpn-ctl logs` streams, and `:9099` responses with structural JSON/env masking plus full-text regex sanitization.

---

## 3. Data Plane Lifecycle & Adapter Contracts

```mermaid
sequenceDiagram
    autonumber
    participant App as App / Container
    participant Kernel as Linux Kernel (Netfilter + Policy Routing)
    participant DnsIn as sing-box dns-in (127.0.0.1:1053)
    participant Tun as sing-box TUN (sing-tun, stack=mixed)
    participant NIC as Physical Uplink (eth0 / wlan0)

    App->>Kernel: DNS query (:53 UDP/TCP to 127.0.0.53 or 8.8.8.8)
    Kernel->>DnsIn: DEVINFRA_DNS_NAT REDIRECT -> 127.0.0.1:1053 (except fwmark 0xff)
    DnsIn->>Tun: Encrypted DoH query via pinned proxy outbound
    Tun->>NIC: Encapsulated packet (SO_MARK=0xff -> ip rule lookup main)

    App->>Kernel: Regular TCP / UDP / QUIC traffic
    Kernel->>Tun: Default route -> sing-tun (excluding LAN / container bridges)
    Note over Kernel: DEVINFRA_OUT / DEVINFRA_OUT6 reject any<br/>unmarked IPv4/IPv6 or DoT :853 egress to NIC
    Tun->>NIC: Encapsulated VLESS / Hysteria2 / WG / TUIC stream (SO_MARK=0xff)
```

All paths and OS backends are parameterized in [`lib/adapters.sh`](../lib/adapters.sh) and [`lib/ubuntu_vpn/config.py`](../lib/ubuntu_vpn/config.py), allowing new OS ports without changing `lib/ubuntu_vpn/`:

| Port | Control Variables in `v3.1` | Shipped in Tree | Additions for New OS Targets |
| :--- | :--- | :--- | :--- |
| **P1. InitAdapter** | `VPN_INIT_BACKEND` | `systemd` (+ `killswitch-failclosed`), `openrc` (`init/openrc/*`), `runit` (`init/runit/*`), `supervisor` (`init/supervisor/devinfra-vpn.conf`) | `sysvinit`, `dinit`, `s6`, `procd` (OpenWrt), Android `VpnService` |
| **P2. FirewallAdapter** | `VPN_FW_BACKEND` | Atomic `iptables-nft` / `iptables-legacy` / `iptables` (`DEVINFRA_*`) **and** native atomic `nftables` (`table inet devinfra_vpn`), 6 IMDS CIDRs, `captive-portal` TTL | `fw4`, `TPROXY`, `netd` |
| **P3. DnsAdapter** | `VPN_DNS_BACKEND` | `systemd-resolved`, `resolvconf`, `nat-redirect`, `direct-file` | `netconfig` (openSUSE), `dnsmasq` (OpenWrt), `VpnService.addDnsServer` |
| **P4. PrivilegeAdapter** | Polkit, systemd capabilities, `0600` checks | `pkexec` bypass (`EUID == 0` enforced), `D4`-isolated `vpnstatus` (`status-snapshot.json`, zero `systemd-journal`/`clash_secret`), `O_NOFOLLOW`, `vpn.env` audit | SELinux `.te`/labels, AppArmor profile, ALT `control`, Astra Parsec |
| **P5. StorageAdapter** | `HOST_VPN_{LIB,ETC,STATE,RUN,LOG}_DIR`, `SING_BOX_BIN` | FHS (`/usr/local/lib`, `/etc`, `/var/lib`, `/run`, `/var/log` + XDG) | `/opt` or `/var/lib/.../opt` (Immutable), `/tmp` `tmpfs` (OpenWrt), Nix Store |
| **P6. EventAndUxAdapter** | `VPN_NOTIFY_BACKEND`, `hooks/*`, `scripts/*` | `NetworkManager`, `systemd-sleep`, `elogind` sleep hook, `locale_sync.py`, `scripts/check-browser-consistency.sh` (`vpn-ctl consistency`), Wayland/X11 `notify-send`, `:9099` UI | `etcnet` hooks (ALT Linux), `netlink`/D-Bus monitor, `NetworkCallback` |

---

## 4. Comprehensive OS Adaptation Matrix (95–99% Linux & Android Coverage)

### A. Debian & Ubuntu Family (~45–50% Desktop/Server Linux Share)

*Distributions:* **Ubuntu (20.04 / 22.04 / 24.04+ LTS), Debian (11 / 12 / 13), Linux Mint, Pop!_OS, Kali Linux, Zorin OS, Elementary OS, MX Linux, Raspberry Pi OS.**

- **Status:** Turnkey (`V3` verified on Ubuntu; `V2` compatible across the family).
- **Key Adaptation Notes:**
  - **Dual DNS Path (`127.0.0.53` stub vs static binaries):** keep both `resolvectl dns sing-tun` (for glibc NSS socket callers) and `DEVINFRA_DNS_NAT :53 -> 127.0.0.1:1053` (for static Go binaries, containers, and hardcoded DNS callers).
  - **Ubuntu 24.04+ AppArmor:** `/usr/local/lib` runs `unconfined`; `.deb` packages installing into `/usr/lib/devinfra-vpn` should include an AppArmor profile granting `net_admin`, `net_raw`, `net_bind_service`, and `/dev/net/tun rw`.
  - **Minimal Debian 12/13:** often omits `systemd-resolved` and `iptables` by default; declare `Depends: python3 (>= 3.10), iptables, iproute2, curl` (or use the native `nftables` adapter), while `DnsAdapter` automatically selects `nat-redirect`.
  - **MX Linux Dual-Init:** boots `SysVinit` by default even though `systemd` binaries exist on disk. `detect_init_backend()` checks `/run/systemd/system` (live boot init) accurately; add an `/etc/init.d/devinfra-vpn` LSB script for SysVinit mode.

---

### B. ALT Linux & Domestic Enterprise Linux Distributions

#### 1. ALT Linux (ALT Workstation, ALT Server, Simply Linux — `p10`, `p11`, `Sisyphus`)

ALT Linux is an independent RPM-based lineage (`apt-rpm`, `etcnet`, `control`, `alterator`). Five platform-specific traits must be handled:

| ALT Linux Subsystem | Difference vs. Ubuntu | Exact `ubuntu-vpn` v3.0 Adaptation |
| :--- | :--- | :--- |
| **`etcnet` vs. `NetworkManager`** | ALT Workstation typically runs `NetworkManager`, whereas **ALT Server** (and custom workstation installs) uses **`etcnet`** (`/etc/net/ifaces/*`), where NM dispatcher hooks never fire. | Keep `hooks/90-devinfra-vpn` for NM and add an `etcnet` post-up hook (`/etc/net/scripts/ifup-post-local`) invoking `vpn-ctl init` under `ctl.lock` on physical interface up events. |
| **DNS (`openresolv` / `/etc/resolv.conf`)** | `p10`/`p11` frequently use `openresolv` (`resolvconf`) or direct `/etc/resolv.conf` management rather than `systemd-resolved`. | Already handled: `DnsAdapter` auto-detects `resolvconf` and falls back to `nat-redirect` (`DEVINFRA_DNS_NAT :53 -> :1053`) with zero `/etc/resolv.conf` corruption. |
| **`control` Facility & `su -` Workflow** | Fresh ALT installs may restrict `sudo` via `/usr/sbin/control sudo` (admins often elevate via `su -`, leaving `$SUDO_USER` unset). | `require_root` checks `id -u == 0` (works under both `sudo` and `su -`), and `vpn-diag.sh` keeps bundles safely `0600 root:root` when `$SUDO_USER` is empty. Document `control sudo wheelonly` for optional `sudo` setup. |
| **`apt-rpm` Packaging & Unit Paths** | Uses `apt-get` over `.rpm` packages; Python 3.10+ (`p10`) / 3.12 (`p11`). | `install.sh` works directly via `/etc/systemd/system` and `/usr/local/lib/devinfra-vpn`; native ALT `.spec` packaging installs into `%_libexecdir/devinfra-vpn` and sets `HOST_VPN_LIB_DIR`. |
| **Firewall (`iptables` / `nftables` / `efw`)** | `p10` uses `iptables`, `p11` transitions to `iptables-nft`/`nftables`, optionally managed via Alterator `efw`. | Dedicated `DEVINFRA_*` chains coexist cleanly with `efw`; trigger `vpn-ctl init` after `efw` reloads. |

#### 2. Astra Linux (Special Edition 1.7 / 1.8)
- **Parsec Mandatory Integrity & Access Control (MIC/MAC):** install daemon binaries and `/etc/devinfra-vpn` at the high integrity level (`pdp-id` / `astra-mic-control`). When `astra-interpreters-lock` / `digsig` closed software environment mode is enforced, ship signed `.deb` packages in `/usr/lib/devinfra-vpn` with GOST ELF signatures on `sing-box`.

#### 3. RED OS (7.3 / 8) & ROSA Linux
- RPM/`dnf` + `systemd` + `NetworkManager` + `firewalld` with **SELinux Enforcing** enabled by default on RED OS (apply standard RHEL/Fedora `restorecon` labels below).

---

### C. Fedora / RHEL / Enterprise RPM Ecosystem

*Distributions:* **Fedora (40 / 41+), RHEL (8 / 9 / 10), Rocky Linux, AlmaLinux, CentOS Stream, Oracle Linux, Amazon Linux 2023.**

- **SELinux (`Enforcing`):** run `restorecon -Rv /usr/local/lib/devinfra-vpn /etc/devinfra-vpn /var/lib/devinfra-vpn /var/log/devinfra-vpn` in `install.sh` / RPM `%post` so `systemd` is permitted to execute `sing-box` (`bin_t`) and write state (`var_lib_t`).
- **`firewalld` & Native `nftables`:** Fedora 41+ may omit legacy `iptables` wrappers, and `firewall-cmd --reload` re-applies `firewalld` tables. The shipped native `nftables` backend (`VPN_FW_BACKEND=nftables` / auto-detected `nftables-only`) loads an isolated `table inet devinfra_vpn` (`priority filter - 10`) that runs without `iptables` and survives `firewall-cmd --reload`.

---

### D. Arch, openSUSE, Gentoo & Rolling/Source Distributions

- **Arch / Manjaro / EndeavourOS / CachyOS:** runtime adapter detection handles arbitrary `NetworkManager` / `systemd-networkd` + `iwd` / `openresolv` combinations; add a preflight check for `/dev/net/tun` after `pacman -Syu` kernel upgrades (before reboot) and optional `/etc/networkd-dispatcher/routable.d/` hook for `systemd-networkd`-only hosts.
- **openSUSE (Tumbleweed / Leap) & SLES:** rely on `VPN_DNS_BACKEND=nat-redirect` (or `systemd-resolved`) to avoid `netconfig` `/etc/resolv.conf` overwrites; storing mutable catalog/metrics/pin state in `/var/lib/devinfra-vpn` aligns naturally with `btrfs` + `snapper` root rollbacks.
- **Gentoo / Calculate / Slackware:** `OpenRC` is supported in `InitAdapter`; verify required Netfilter/TUN kernel options (Section 5).

---

### E. Immutable, Atomic & Declarative Linux OSs

- **SteamOS 3 (Steam Deck), Fedora Silverblue / Kinoite / Bazzite, openSUSE MicroOS:** `/usr` is read-only or wiped on A/B OTA updates while `/etc` and `/var` persist. Install binaries and `lib/ubuntu_vpn/` under `/var/lib/devinfra-vpn/app`, place units in `/etc/systemd/system/`, and set `HOST_VPN_LIB_DIR=/var/lib/devinfra-vpn/app` + `SING_BOX_BIN=/var/lib/devinfra-vpn/app/sing-box` (zero Python changes required).
- **NixOS / Guix:** ship a declarative `flake.nix` + NixOS module (`services.ubuntu-vpn`) wiring `pkgs.sing-box`, `pkgs.python3`, `HOST_VPN_LIB_DIR` in `/nix/store`, and `0600` secrets via `sops-nix`/`agenix`.

---

### F. Minimal Non-systemd Systems & Routers

- **Alpine Linux (`OpenRC` + `musl` + `BusyBox`):** `sing-box` is statically linked (`CGO_ENABLED=0`) and runs natively on `musl`; `v3.0` replaced GNU-specific `awk`/`stat`/`readlink` loops with Python stdlib (`apk add python3 bash iproute2 iptables curl util-linux`), supervised via `OpenRC` `supervise-daemon`.
- **Void (`runit`), Artix (`dinit`/`s6`), Devuan (`sysvinit`), Chimera (`dinit`):** arm the kill-switch in early boot (`core-services`) before starting the foreground `sing-box run` supervisor.
- **OpenWrt / ImmortalWrt / Entware Routers:** point `HOST_VPN_STATE_DIR` and `HOST_VPN_LOG_DIR` to `/tmp/devinfra-vpn` (`tmpfs`) to prevent NOR/NAND flash wear; set `GOMEMLIMIT=45MiB` with `VPN_SINGLE_NODE_MODE=1`; hook `fw4` (`/etc/nftables.d/`) for `br-lan` `FORWARD` transit traffic with **TCP MSS clamping** and `TPROXY`/`redirect` inbound.

---

### G. Android Ecosystem (Non-Root, Rooted Magisk/KernelSU, Termux & Mobile Linux)

Android runs the Linux kernel with **Bionic libc**, per-app SELinux sandboxes, **`netd`** multi-network policy routing, and **Doze Mode**, yielding three distinct deployment modes:

```mermaid
flowchart LR
    UVPN["ubuntu-vpn v3.0 Core<br/>(Multi-sub, filters, URLTest,<br/>1-node pin, x-hwid isolation)"]
    UVPN -->|"1. Ready today"| A1["Android Non-Root (SFA / Happ / NekoBox)<br/>vpn-ctl export-sfa -> profile.json<br/>vpn-ctl export-uris -> share URIs"]
    UVPN -->|"2. Native Android app port"| A2["Android Non-Root App (Kotlin + libbox.aar)<br/>android.net.VpnService + protect(fd)<br/>OS Always-On VPN Kill-Switch"]
    UVPN -->|"3. Root / Userspace CLI"| A3["Rooted Android (Magisk/KernelSU TPROXY)<br/>or Termux (Unprivileged Proxy :2080)"]
```

1. **Android Non-Root (99% of Android 10–15+ devices):**
   - **Built-in `v3.0` Export Bridges:** `sudo vpn-ctl export-sfa android.json` emits a clean `sing-box for Android (SFA)` profile (stripping Linux `fwmark`/`dns-in`/`clash_api`), and `sudo vpn-ctl export-uris` emits NekoBox/v2rayNG/Happ share URIs (preserving Reality and `allowInsecure=1` for pinned-cert nodes).
   - **Native Companion App Blueprint (`libbox.aar` + `android.net.VpnService`):** run inside a `ForegroundService`; create `tunFd` via `VpnService.Builder().setMtu(1280)...establish()`; prevent routing loops via `VpnService.protect(fd)`; delegate fail-closed kill-switch to Android **Always-on VPN + Block connections without VPN**; handle Wi-Fi ↔ 5G handovers via `ConnectivityManager.NetworkCallback`; support per-app split tunneling (`addDisallowedApplication`); isolate `Settings.Secure.ANDROID_ID`-derived `x-hwid` strictly to `happ` sources.
2. **Rooted Android (Magisk / KernelSU / APatch):**
   - Run static `arm64` `sing-box` from `/data/adb/service.d/`, coordinating with `netd` (`ip rule` priorities `10000–32000`) via **`TPROXY`** (`mangle`) and excluding system UIDs (`0` `root`, `1000` `system`, `1001` `radio`/VoLTE/IMS, `1052` Wi-Fi Hotspot tethering).
3. **Android Termux (Unrooted Userspace Mode):**
   - Run `lib/ubuntu_vpn/` + `sing-box` directly inside Termux (`pkg install python sing-box curl`) in `proxy` mode (`127.0.0.1:2080` HTTP/SOCKS5, no TUN/root required) with full multi-subscription `update`, `urltest`, and `select --best`.
4. **Pure Mobile Linux (postmarketOS, Mobian, Ubuntu Touch, Sailfish OS):**
   - Disable 15s polling watchdog to save battery and rely on D-Bus `PrepareForSleep` + `ModemManager` bearer transition hooks.

---

### H. Virtualization, WSL2, Containers & ChromeOS

- **VirtualBox / VMware / QEMU NAT:** handled natively in `v3.0` via 2-phase `urltest` adaptive concurrency (`14 -> 8 -> 4`) and `VPN_MTU=1200` for nested host+guest VPN setups.
- **WSL2:** enable `[boot] systemd=true` and `[network] generateResolvConf=false` in `/etc/wsl.conf`; fall back to `vpn-ctl proxy` (`127.0.0.1:2080`) when custom WSL kernels lack `xt_owner`.
- **Proxmox LXC & Docker Sidecar:** pass `/dev/net/tun` (`c 10:200 rwm`) + `CAP_NET_ADMIN`, or share container egress via `network_mode: "service:vpn"`.

---

## 5. Step-by-Step 1-Day Porting Playbook for Any New Linux Distro

Porting `ubuntu-vpn` v3.0 to a new Linux OS requires **zero edits to `lib/ubuntu_vpn/*.py`**:

1. **Kernel & Runtime Preflight:** verify `/dev/net/tun` (`CONFIG_TUN`), policy routing (`CONFIG_IP_MULTIPLE_TABLES`), Netfilter (`CONFIG_NF_TABLES` or `CONFIG_NETFILTER_XT_MARK` + `XT_MATCH_OWNER` + `IP_NF_TARGET_REDIRECT`), static `sing-box 1.12.8`, `python3 >= 3.10`, `iproute2`, `flock`, and `curl`.
   ```bash
   test -e /dev/net/tun && ip rule list >/dev/null && python3 -c 'import sys; assert sys.version_info >= (3, 10)' && echo "KERNEL & PYTHON READY"
   ```
2. **Map Storage Paths (`HOST_VPN_*_DIR` & `SING_BOX_BIN`):** keep standard FHS defaults, or point to `/var/lib/devinfra-vpn/app` (Immutable OSs), `/tmp/devinfra-vpn` (OpenWrt `tmpfs`), or `/nix/store` (NixOS).
3. **Verify Adapter Auto-Detection (`./install.sh --dry-run`):** add a `case` arm in `lib/adapters.sh` or a network-up hook (e.g. `etcnet` on ALT Server, `procd` on OpenWrt) only if `--dry-run` reports `none`.
4. **Apply Distro MAC / Privilege Policy:** SELinux `restorecon`, AppArmor profile, ALT `control`/`su -`, or Astra Parsec MIC level.
5. **Run Two-Tier Acceptance (`V2` + `V3`):** run `REQUIRE_SINGBOX_CHECK=1 ./scripts/verify-all.sh --strict-lint` (`V2`), then execute the 5 live smoke commands in [`V3_ACCEPTANCE.md`](../V3_ACCEPTANCE.md) (`V3`).

---

## 6. Cross-Platform Evolution Roadmap (`v3.2+`)

Native atomic `nftables` (`table inet devinfra_vpn`), `openrc`/`runit`/`supervisor` service templates, `elogind` sleep hooks, adaptive `preflight` / `select --force`, `locale_sync.py`, `captive-portal`, and `scripts/check-browser-consistency.sh` are **now shipped in tree**. Remaining roadmap items:

1. **Stage 4B Atomic Namespace Migration (`devinfra` -> `host-vpn`):** clean repository-wide rename across units, chains, paths, and docs in one atomic commit.
2. **Event-Driven Netlink / D-Bus Monitor:** instant route/bridge/wake recovery with zero periodic CPU wakeups on laptops and mobile devices.
3. **Browser Engine / Profile Helpers:** optional isolated Firefox/Chromium launch profiles matching exit timezone, `Accept-Language`, and WebRTC policy (without fragile JS-prototype monkey-patching).
4. **Native Distro Packages (`.deb`, `.rpm` for ALT/Fedora/RED OS, `flake.nix`) & Optional Static Agent for Python-Free Routers.**
