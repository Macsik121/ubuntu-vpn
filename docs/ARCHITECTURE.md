# Universal System VPN Daemon Architecture (`v3.0`) & Cross-Linux / Android Adaptation Guide

> Русская версия: [`ARCHITECTURE.ru.md`](ARCHITECTURE.ru.md)

This document defines the production architecture of **`ubuntu-vpn` v3.0.0** (verified on Ubuntu Linux + pinned `sing-box 1.12.8`) and provides a **complete engineering blueprint for adapting the daemon across 95–99% of Linux-based operating systems** — including Debian/Ubuntu derivatives, **ALT Linux** and enterprise domestic distributions, Fedora/RHEL with SELinux, Arch/openSUSE/Gentoo, immutable & declarative systems (SteamOS, Silverblue, NixOS), minimal non-systemd environments (Alpine, Void, Devuan), routers (OpenWrt, Entware), containers/WSL2, and the **Android ecosystem** (Non-Root `VpnService`, Rooted Magisk/KernelSU, and Termux).

---

## 1. Architectural Foundation (`v3.0`): Hexagonal Core + 6 OS Adapter Ports

Scattering distro-specific `if ubuntu / elif fedora / elif alt / elif alpine` checks across subscription parsers and routing state machines creates fragile software. In `v3.0.0`, the system is strictly partitioned into three layers using **Hexagonal Architecture (Ports & Adapters)**:

1. **OS-Agnostic Control-Plane Core (`lib/ubuntu_vpn/`, Python 3.10+ stdlib-only, zero third-party packages):** multi-subscription registry, strict per-source `x-hwid` isolation, parsers for 7+ proxy protocols and JSON schemas, deterministic `node_id` catalog, 2-phase VM-safe `urltest`, TTL IP reputation cache, config compiler, `fcntl.flock` concurrency locks, and two-layer secret redaction.
2. **High-Performance Data Plane (`sing-box 1.12.8` / `libbox`):** a single static binary (`CGO_ENABLED=0`) handling encryption, TUN/Mixed proxying (`stack: "mixed"`), and local DoH DNS resolution (`dns-in` on `127.0.0.1:1053`).
3. **6 Thin Platform Adaptation Ports (`lib/adapters.sh`, `lib/vpn-ctl.sh`, OS units & hooks):** the only layer aware of the host init system, firewall backend, DNS resolver, Mandatory Access Control (SELinux/AppArmor/Parsec), and filesystem layout.

```mermaid
flowchart TB
    subgraph CORE["1. OS-Agnostic Control-Plane Core — lib/ubuntu_vpn/ (Python 3.10+ stdlib-only)"]
        direction TB
        SRC["sources.py + fetcher.py<br/>- Multi-subscription registry (subscriptions.conf / env)<br/>- Profiles: auto|happ|nekobox|singbox|xray<br/>- Strict x-hwid & cross-domain redirect isolation<br/>- Parallel fetch + per-source fallback cache"]
        PRS["parsers/ (uris, xray_json, singbox_json)<br/>- VLESS / Hysteria2 / Trojan / SS / VMess / TUIC / WG<br/>- XRAY_JSON pinnedPeerCertSha256 decoy-SNI bridge<br/>- SSRF guard + NekoBox URI & Android SFA export"]
        CAT["catalog.py + reputation.py + locking.py<br/>- 500+ node catalog (schema_version: 1, node_id)<br/>- TTL reputation cache: entry_ip (24h) vs exit_ip* (72h)<br/>- Inter-process fcntl.flock (ctl.lock / metrics.lock)"]
        PRB["prober.py + builder.py + ctl.py<br/>- 2-phase URLTest (1.2s TCP -> VM-safe sing-box L7)<br/>- Single-node pinning (1 outbound) + select --best<br/>- Offline status (<0.3s) + auto-heal + cache.db cap"]
        RED["redaction.py<br/>- 2-layer secret sanitizer (structural + regex)<br/>- Auto-saved diag bundles (O_NOFOLLOW, 0600) & logs"]
        SRC --> PRS --> CAT --> PRB
        RED --- CAT
        RED --- PRB
    end

    subgraph DPLANE["2. Data Plane — Pinned sing-box 1.12.8 / libbox (CGO_ENABLED=0)"]
        ENG["TUN (sing-tun, stack=mixed) / TPROXY / Mixed Proxy (:2080)<br/>dns-in (127.0.0.1:1053 -> DoH over tunnel) | Clash API (127.0.0.1:9090)"]
    end

    subgraph PORTS["3. Six Platform Adaptation Ports (OS Adapters)"]
        direction LR
        P1["P1. Init / Lifecycle<br/>systemd / OpenRC /<br/>SysVinit / runit /<br/>procd / VpnService"]
        P2["P2. Firewall & Routing<br/>iptables-nft / legacy /<br/>native nftables / fw4 /<br/>TPROXY / netd"]
        P3["P3. System DNS<br/>systemd-resolved /<br/>openresolv / netconfig /<br/>dnsmasq / NAT :53"]
        P4["P4. Privilege & MAC<br/>Capabilities / Polkit /<br/>AppArmor / SELinux /<br/>Parsec / control"]
        P5["P5. Storage & Packaging<br/>FHS / Immutable /opt /<br/>tmpfs / Nix store /<br/>deb / rpm / apk / aar"]
        P6["P6. Events & UX<br/>NetworkManager / etcnet /<br/>netlink / D-Bus sleep /<br/>CLI & :9099 UI"]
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
2. **Host-Safe Fail-Closed Kill-Switch:**
   - Never execute `iptables -F OUTPUT`, `ip6tables -F OUTPUT`, or `nft flush ruleset` (preserves UFW, `firewalld`, Docker, Podman, Libvirt, Fail2ban, and Tailscale).
   - Operate strictly inside dedicated jump chains (`DEVINFRA_OUT`, `DEVINFRA_OUT6`, `DEVINFRA_BS`, `DEVINFRA_PROBE`, `DEVINFRA_FWD`, `DEVINFRA_DNS_NAT`, `DEVINFRA_MASQ`) or an isolated `table inet devinfra_vpn`.
   - Block all IPv4, IPv6, and DoT (`:853`) egress outside `lo`, `sing-tun`, DHCP, permitted LAN/bridges, and `fwmark 0xff` in `strict` mode.
3. **Dual-Layer DNS Leak Prevention:**
   - Bind system DNS to the tunnel (`resolvectl` / `resolvconf`) **and** intercept direct UDP/TCP `:53` packets in kernel NAT (`DEVINFRA_DNS_NAT -> 127.0.0.1:1053`), resolving via encrypted DoH inside the tunnel.
4. **Single-Node Pinning & Zero Silent Failover:**
   - Keep the full multi-subscription catalog (`500–2000+` nodes in `nodes.catalog.json`) decoupled from `config.active.json` (default `VPN_SINGLE_NODE_MODE=1`, `VPN_AUTO_FAILOVER=0`, and never place `direct` inside `proxy-select`).
5. **Strict Per-Source `x-hwid` & TLS Isolation:**
   - Send `x-hwid` / `x-device-*` headers **only** to `profile=happ` / `hwid=on` sources, strip them on cross-domain HTTP redirects, and reject unpinned `allowInsecure: true` nodes when `VPN_ALLOW_INSECURE=0`.
6. **Inter-Process Locking (`flock`), Batched `bootstrap-allow` & Upgrade Rollback:**
   - Serialize mutating operations via `/run/devinfra-vpn/ctl.lock` and metric updates via `metrics.lock`; open `DEVINFRA_BS` once per batch of subscription hosts (`UID 0` only) and revoke in `finally`; snapshot and auto-roll back `lib/` and state files on failed upgrades.
7. **Honest `entry_ip` vs `exit_ip*` Reputation Separation:**
   - Never conflate DNS-resolved proxy entry IPs (`entry_ip`, TTL 24h) with tunnel-verified exit IPs (`exit_ip*`, TTL 72h) in `ip_reputation_cache.json`.
8. **Two-Layer Secret Redaction & `O_NOFOLLOW` `0600` Bundles:**
   - Scrub all `vpn-ctl diag` bundles, `vpn-ctl logs` streams, and `:9099` responses with structural JSON/env masking plus full-text regex sanitization.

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

| Port | Control Variables in `v3.0` | Currently Shipped Backends | Additions for New OS Targets |
| :--- | :--- | :--- | :--- |
| **P1. InitAdapter** | `VPN_INIT_BACKEND` | `systemd`, `openrc`, `runit`, `supervisor` | `sysvinit`, `dinit`, `s6`, `procd` (OpenWrt), Android `VpnService` |
| **P2. FirewallAdapter** | `VPN_FW_BACKEND` | `iptables-nft`, `iptables-legacy`, `iptables` (`DEVINFRA_*`) | Native atomic `nftables` (`table inet devinfra_vpn`), `fw4`, `TPROXY` |
| **P3. DnsAdapter** | `VPN_DNS_BACKEND` | `systemd-resolved`, `resolvconf`, `nat-redirect`, `direct-file` | `netconfig` (openSUSE), `dnsmasq` (OpenWrt), `VpnService.addDnsServer` |
| **P4. PrivilegeAdapter** | Polkit, systemd capabilities, `0600` checks | `pkexec` bypass, `vpnstatus` user, `O_NOFOLLOW`, `vpn.env` audit | SELinux `.te`/labels, AppArmor profile, ALT `control`, Astra Parsec |
| **P5. StorageAdapter** | `HOST_VPN_{LIB,ETC,STATE,RUN,LOG}_DIR`, `SING_BOX_BIN` | FHS (`/usr/local/lib`, `/etc`, `/var/lib`, `/run`, `/var/log` + XDG) | `/opt` or `/var/lib/.../opt` (Immutable), `/tmp` `tmpfs` (OpenWrt), Nix Store |
| **P6. EventAndUxAdapter** | `VPN_NOTIFY_BACKEND`, `hooks/*` | `NetworkManager`, `systemd-sleep`, Wayland/X11 `notify-send`, `:9099` | `etcnet` hooks (ALT Linux), `netlink`/D-Bus monitor, `NetworkCallback` |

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
- **`firewalld` & Native `nftables`:** Fedora 41+ may omit legacy `iptables` wrappers, and `firewall-cmd --reload` re-applies `firewalld` tables. Require `iptables-nft` package today, or use an isolated `table inet devinfra_vpn` (`priority -10`) that survives `firewall-cmd --reload`.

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

## 6. Cross-Platform Evolution Roadmap (`v3.1+`)

1. **Native Atomic `nftables` Backend (`table inet devinfra_vpn`):** single atomic `nft -f` table covering IPv4+IPv6 without legacy `iptables` wrappers (Fedora 41+, Debian 13, Arch, Alpine, OpenWrt `fw4`, ALT `p11`).
2. **Adaptive Soft `preflight` & `vpn-ctl select <num> --force`:** prevent false-negative rejections on high-RTT/CDN/UDP-only servers while allowing explicit user override with automatic rollback only on actual `sing-box` startup failure.
3. **Event-Driven Netlink / D-Bus Monitor:** instant route/bridge/wake recovery with zero periodic CPU wakeups on laptops and mobile devices.
4. **Native Distro Packages (`.deb`, `.rpm` for ALT/Fedora/RED OS, `flake.nix`) & Optional Static Agent for Python-Free Routers.**
