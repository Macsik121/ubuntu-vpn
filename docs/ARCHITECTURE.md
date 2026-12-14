# Cross-Linux System VPN Daemon Architecture

> Русская версия: [`ARCHITECTURE.ru.md`](ARCHITECTURE.ru.md)

This document defines the portable architectural blueprint behind `ubuntu-vpn` (verified on Ubuntu `v2.0.0`), structured so the same core design can be ported cleanly across desktop, server, immutable, minimal, router, container, and mobile Linux-based operating systems.

## 1. Design Principle: Hexagonal Core + 6 OS Adapters

Attempting to write a single monolithic script that branches on every Linux distribution quickly becomes unmaintainable. Instead, the architecture separates an **OS-agnostic core** (data plane logic, state machine, subscription compiler, verification) from **6 thin OS-specific adapter ports**.

```mermaid
flowchart TB
    subgraph CORE["OS-Agnostic Core (shared logic across Linux-based OSs)"]
        direction TB
        CAT["Catalog & State Store<br/>- Persistent 500+ node catalog (atomic JSON)<br/>- Reboot-safe pinned node<br/>- Last-good rollback & concurrency lock"]
        CFG["Config Compiler<br/>- SSRF & TLS validation<br/>- Single-node pinning / opt-in pool<br/>- LTE/bridge exclusion rules"]
        ENG["Proxy Engine (sing-box / libbox)<br/>- TUN / TPROXY / Mixed inbound<br/>- Outbound: VLESS / Hysteria2 / etc.<br/>- Internal DoH DNS hijack"]
        CTL["Control Plane & Watchdog<br/>- Modes: STRICT / FALLBACK / PROXY / DIRECT<br/>- L7 HTTPS probe (generate_204)<br/>- IP reputation & timezone check"]
        CAT --> CFG --> ENG
        CTL <--> ENG
        CTL <--> CAT
    end

    subgraph PORTS["6 OS Adaptation Ports (Platform-Specific Adapters)"]
        direction LR
        P1["1. Lifecycle<br/>systemd / OpenRC /<br/>runit / procd /<br/>Android Service"]
        P2["2. Firewall & Kill-Switch<br/>nftables / iptables /<br/>VpnService / TPROXY"]
        P3["3. DNS Adapter<br/>resolved / resolvconf /<br/>dnsmasq / NAT:53 /<br/>VpnService DNS"]
        P4["4. Privilege & MAC<br/>Capabilities / SELinux /<br/>AppArmor / Polkit /<br/>VpnService"]
        P5["5. Storage & Binary<br/>FHS / Immutable /<br/>tmpfs / Nix /<br/>glibc vs musl / JNI"]
        P6["6. Events & UX<br/>CLI / Loopback UI /<br/>NM / sleep /<br/>D-Bus / Mobile UI"]
    end

    CORE <==> PORTS
```

### Core Architectural Invariants (Platform-Independent)

1. **Anti-Loop Routing:** Outbound packets emitted by the proxy engine itself must bypass the virtual tunnel interface and exit via the physical uplink.
   - Standard Linux: `SO_MARK` (`fwmark 0xff`) combined with policy routing (`ip rule fwmark 0xff lookup main`).
   - Non-root Android: `VpnService.protect(socketFd)` IPC to `netd`.
2. **Host-Safe Fail-Closed Kill-Switch:** Never flush or override the host's default firewall policies (`iptables -F OUTPUT`, `nft flush ruleset`). Operate strictly inside dedicated chains or tables with higher priority than host firewall rules, while explicitly permitting loopback, DHCP renewal, and (optionally) RFC1918 LAN/SSH and local container bridges.
3. **Intercept-Based DNS Leak Prevention:** All cleartext DNS (`:53` UDP/TCP), DoT (`:853`), and IPv6 DNS traffic is either transparently redirected into the proxy engine's local `dns-in` (resolved over encrypted DoH inside the tunnel) or explicitly rejected in `strict` mode.
4. **Deterministic State & Zero Silent Failover:**
   - Keep the full subscription catalog (`500+` nodes) decoupled from the active runtime config (default: strictly `1` pinned outbound in the engine).
   - Never silently switch away from a manually pinned node on transient jitter unless auto-failover is explicitly enabled.
   - Apply every configuration change atomically: validate -> atomic swap -> flush active connections, cache DB, and host DNS cache -> verify L7 HTTPS egress -> commit `last-good` or roll back automatically.
5. **Clean Session Switching & Egress Observability:** Distinguish between *tunnel/DNS leaks* (protocol-level failures) and *exit-node IP reputation* (datacenter/hosting ASN flags and Host-vs-IP timezone mismatches reported by services such as `whoerip.com`).

---

## 2. Unified Linux Kernel Data Plane

On standard Linux kernels, system-wide transparent proxying relies on four kernel primitives: `TUN` (or `TPROXY`), policy routing (`ip rule`), `Netfilter` (`nftables`/`iptables`), and local DNS interception.

```mermaid
sequenceDiagram
    autonumber
    participant App as App / Container
    participant Net as Linux Kernel (Routing + Netfilter)
    participant DNS as Local DNS Intercept (:53 -> :1053)
    participant Eng as Proxy Engine (sing-box / TUN)
    participant NIC as Physical NIC (eth0 / wlan0)

    App->>Net: DNS query (:53 UDP/TCP)
    Net->>DNS: NAT REDIRECT / TUN hijack-dns
    DNS->>Eng: Query routed via dns-remote (DoH)
    Eng->>NIC: Encrypted DoH inside tunnel (SO_MARK=0xff -> main)

    App->>Net: Regular TCP / UDP / QUIC traffic
    Net->>Eng: Default route -> TUN (excluding LAN / Docker / fwmark 0xff)
    Note over Net: Kill-switch drops/rejects any egress<br/>to NIC without fwmark=0xff (IPv4 + IPv6)
    Eng->>NIC: Encapsulated VLESS / Hysteria2 stream (SO_MARK=0xff)
```

---

## 3. Contracts of the 6 OS Adaptation Ports

Porting the daemon to a new operating system requires implementing only these six interfaces without altering core logic:

| Port | Responsibility | Minimal Interface Contract |
|---|---|---|
| **1. LifecycleAdapter** | Pre-network boot start (0ms leak window), restarts, periodic catalog refresh | `start()`, `stop()`, `restart()`, `is_running()`, `enable_pre_network_boot()` |
| **2. FirewallAdapter** | Isolated IPv4+IPv6 kill-switch, DNS NAT redirect, container/LAN forwarding | `arm_strict()`, `clear()`, `allow_bootstrap(ip)`, `revoke_bootstrap()`, `allow_forward(bridges)` |
| **3. DnsAdapter** | Bind OS resolution to tunnel DNS and flush caches on node switch | `activate_tun_dns()`, `revert_dns()`, `flush_cache()` |
| **4. PrivilegeAdapter** | Least-privilege capabilities, MAC labels/profiles, authenticated emergency bypass | `drop_caps()`, `apply_mac_policy()`, `authorize_bypass()` |
| **5. StorageAdapter** | Config/secret layout (`0600`), persistent state vs ephemeral `tmpfs`, atomic writes | `etc_dir()`, `state_dir()`, `run_dir()`, `atomic_write()` |
| **6. EventAndUxAdapter** | Network roaming/DHCP hooks, suspend/resume recovery, notifications, local UI | `on_network_up()`, `on_resume()`, `notify(level, msg)`, `status_ui()` |

---

## 4. Platform Adaptation Matrix and OS-Specific Edge Cases

### A. Mainstream Desktop and Server Distributions

| OS Family | Init / Firewall / DNS | Platform-Specific Caveats and Required Adaptations |
|---|---|---|
| **Ubuntu / Debian / Mint / Pop!_OS** *(reference V3)* | `systemd` / `iptables-nft` (+ UFW) / `systemd-resolved` | - **AppArmor (Ubuntu 24.04+):** packaged binaries may require an AppArmor profile; `/usr/local/lib` installs typically run unconfined.<br>- **`127.0.0.53` stub vs `nss-resolve`:** glibc applications talk to `systemd-resolved` over a Unix socket (requires `resolvectl dns <tun>`), whereas static Go binaries and `dig` send UDP/TCP `:53` to `127.0.0.53` (covered by transparent NAT redirect to `:1053`).<br>- **UFW:** operates on top of `iptables-nft`; always use dedicated jump chains (`DEVINFRA_*`) rather than flushing `OUTPUT`/`FORWARD`. |
| **Fedora / RHEL / Rocky / Alma / CentOS Stream** | `systemd` / `firewalld` (`nftables`) / `systemd-resolved` | - **SELinux Enforcing:** `systemd` will block execution of binaries under `/usr/local/lib` or state writes under `/var/lib` unless labeled properly (`semanage fcontext` + `restorecon -Rv`, or a dedicated `.te` policy module).<br>- **`firewalld` reloads:** prefer a dedicated native `nftables` table (`table inet devinfra_vpn` with `priority -10`) so `firewall-cmd --reload` cannot erase kill-switch rules.<br>- Newer Fedora releases may omit `iptables` wrappers; native `nftables` support is strongly preferred. |
| **Arch Linux / Manjaro / EndeavourOS / CachyOS** | `systemd` / native `nftables` (or UFW) / user-chosen DNS | - **No fixed networking stack:** users mix `NetworkManager`, `systemd-networkd`, `iwd`, `systemd-resolved`, `openresolv`, or plain `/etc/resolv.conf`. Runtime auto-detection across adapters is mandatory.<br>- **Rolling kernel upgrades:** after `pacman -Syu` (before reboot), loading the `tun` or `nf_tables` module can fail due to kernel/module version mismatch; include a pre-flight check. |
| **openSUSE (Tumbleweed / Leap)** | `systemd` / `firewalld` (`nftables`) / `netconfig` + `wicked` or NM | - **`netconfig` owns `/etc/resolv.conf`:** direct edits are overwritten; integrate via `netconfig` or rely on transparent `nftables` `:53` NAT redirection.<br>- **`btrfs` + `snapper`:** `/var/lib` is typically excluded from root snapshots while `/etc` rolls back with the OS; keeping mutable state (catalog, pinned node, `config.active.json`) in `/var/lib` aligns cleanly with snapper rollbacks. |

### B. Immutable and Declarative Linux Distributions

| OS | Core Constraint | Architectural Adaptation |
|---|---|---|
| **Fedora Silverblue / Kinoite / Bazzite / SteamOS** | **`/usr` is read-only** (and on SteamOS, `/usr` is wiped on OTA OS updates). | - Relocate binaries out of `/usr/local/lib` into `/opt/` or `/var/lib/devinfra-vpn/bin/` (both `/etc` and `/var` persist across SteamOS updates).<br>- Install systemd units exclusively into `/etc/systemd/system/`.<br>- Account for Flatpak sandboxes and GameScope/Wayland sessions on SteamOS. |
| **NixOS** | Non-FHS filesystem (no `/usr/local/bin` or `/bin/bash`; `/etc` is declaratively generated). | - Imperative `install.sh` scripts are incompatible.<br>- Ship a **Nix Flake / NixOS Module** (`services.devinfra-vpn.enable = true`) declaring `systemd.services`, `networking.nftables.tables`, pinned `sing-box` package, and secret paths via `agenix` or `sops-nix`. |

### C. Minimal and Non-systemd Distributions

| OS | Init / Libc / Firewall | Caveats and Required Adaptations |
|---|---|---|
| **Alpine Linux** | `OpenRC` / **`musl libc`** / `nftables` / `BusyBox` | - **`glibc` binaries will not run:** ship statically linked binaries (`CGO_ENABLED=0`).<br>- **BusyBox utilities:** `ip`, `awk`, `stat`, `ps`, `grep`, and `readlink` differ from GNU coreutils, and `bash` is not installed by default. A Bash+Python control plane is poorly suited for Alpine.<br>- **OpenRC:** lacks systemd's `RuntimeDirectory` and `CapabilityBoundingSet`; use `supervise-daemon` with explicit capability flags in `/etc/init.d/`. |
| **Void Linux / Devuan / Artix / Chimera** | `runit` / `s6` / `dinit` / `sysvinit` | - `runit` and `s6` start services in parallel without systemd's `Before=network-pre.target` ordering; the VPN `run` script must explicitly wait for the kill-switch (`sv check`) and `exec` the engine in the foreground. |

### D. Embedded Systems and Routers

| OS | Core Constraints | Architectural Adaptation |
|---|---|---|
| **OpenWrt** | `procd` / **`fw4` (`nftables`)** / **`dnsmasq`** / `musl` / MIPS, ARMv7, ARM64 | - **Flash wear (NOR/NAND):** never write `cache.db`, `nodes.catalog.json`, or logs to flash; store volatile state under `/tmp` (`tmpfs`) and keep only minimal UCI settings in `/etc`.<br>- **Tight RAM (64-256 MB):** enforce Go memory limits (`GOMEMLIMIT=40MiB`) and keep single-node mode (`VPN_SINGLE_NODE_MODE=1`) enabled to avoid OOM.<br>- **Transit traffic (`FORWARD`, not `OUTPUT`):** LAN clients traverse `br-lan`. Install `fw4` includes in `/etc/nftables.d/`, enforce **TCP MSS clamping** (to avoid MTU stalls), integrate with `dnsmasq`, and prefer **`TPROXY`** over `TUN` on low-power CPUs to reduce user/kernel packet-copy overhead. |

### E. Mobile Linux Platforms (Android and Pure Linux Phones)

| Platform | Fundamental Difference | Architectural Adaptation |
|---|---|---|
| **Android (Non-Root)** | Linux kernel with strict userspace isolation: no `root`, no `iptables`/`nft`, no `ip rule`, no `systemd`, Bionic libc, strict SELinux, and aggressive **Doze Mode**. | - Cannot run a standalone root CLI daemon. Compile `sing-box` as **`libbox.aar` (`gomobile`)** inside an Android app (Kotlin/Java).<br>- **TUN + Anti-Loop:** obtain `tunFd` via `android.net.VpnService.Builder.establish()` and bypass loops via `VpnService.protect(socketFd)`.<br>- **Kill-Switch:** delegated to Android OS (**Always-on VPN** + **Block connections without VPN** + `allowBypass = false`).<br>- **DNS:** configure via `VpnService.Builder.addDnsServer()` while accounting for Android **Private DNS (DoT)**.<br>- **Battery & Mobility:** run as a **Foreground Service**, react to `ConnectivityManager.NetworkCallback` for Wi-Fi/5G handovers, and support **Per-App Split Tunneling** (`addDisallowedApplication`).<br>- *Bridge from `ubuntu-vpn`:* `vpn-ctl export-sfa` strips Linux-only `fwmark`/`dns-in`/`clash_api` fields to emit a config ready for `sing-box for Android (SFA)`. |
| **Android (Rooted — Magisk / KernelSU)** | Root access exists, but networking is orchestrated by **`netd`** using per-network and per-UID `ip rule` priorities (`10000-32000`). | - Package as a Magisk/KernelSU module (`service.sh` + network event watcher).<br>- **Critical `netd` conflict:** naive `auto_route` breaks hotspot tethering and VoLTE/IMS.<br>- Prefer **`TPROXY` (`mangle` marking + system UID exclusions such as `radio`/IMS)** or carefully prioritized `ip rule` entries coordinated with `netd`. |
| **Pure Mobile Linux (postmarketOS, Mobian, Ubuntu Touch, Sailfish OS)** | Standard Linux userland (Alpine/Debian), but devices enter **Suspend-to-RAM** every 30-60s and switch cellular bearers via `ModemManager`. | - Replace periodic 15s polling watchdogs (which drain battery) with an **event-driven model**: subscribe to D-Bus `PrepareForSleep(false)` and `ModemManager`/`NetworkManager` state transitions to immediately flush stale sockets and reconnect cleanly. |

### F. Virtualization, Containers, and Hybrid Environments

| Environment | Caveats | Architectural Adaptation |
|---|---|---|
| **WSL2** | Custom Microsoft kernel (often missing `nft`/`xt_mark` modules), no standard `NetworkManager`, and Windows auto-regenerates `/etc/resolv.conf`. | - Default to `VPN_FAIL_MODE=proxy` (`mixed-in :2080`) when kernel modules are absent, or build a custom WSL2 kernel.<br>- Disable auto-generated DNS via `/etc/wsl.conf` (`[network] generateResolvConf = false`). |
| **LXC / Proxmox / Docker** | Unprivileged containers lack `/dev/net/tun` and `CAP_NET_ADMIN`; Docker containers usually lack `systemd`. | - **LXC:** pass through `c 10:200 rwm` and `/dev/net/tun` in container config.<br>- **Docker:** run with `--cap-add=NET_ADMIN --device=/dev/net/tun` under `s6-overlay`/`supervisord`, or expose as a sidecar (`network_mode: service:vpn`). |

---

## 5. Strategic Evolution Path Beyond `v2.0.0`

The current `v2.0.0` implementation (Bash + Python + `iptables-nft` + `systemd`) is optimal for Ubuntu/Debian hosts because it requires zero compilation and is easy to audit. If evolving the project into a universal cross-Linux daemon, four structural transitions maximize portability:

1. **Native `nftables` as the Primary `FirewallAdapter`:** A single `table inet devinfra_vpn` loaded atomically via `nft -f` handles IPv4 and IPv6 together, coexists cleanly with `firewalld`/UFW/Docker, and covers Ubuntu 24+, Debian 12+, Fedora, Arch, Alpine, and OpenWrt (`fw4`). Keep `iptables` strictly as a legacy adapter.
2. **Single Static Control-Plane Binary (Go or Rust, `CGO_ENABLED=0`):** Eliminates runtime dependencies on `bash`, `python3`, `curl`, `awk`, `stat`, and `ps` — immediately unlocking Alpine (`musl`), OpenWrt, Immutable OSs, Void, and minimal containers while interacting with kernel routes and `nftables` directly over netlink.
3. **Target-Profile Config Compiler:** Use one shared subscription/catalog/reputation compiler to emit platform-specific engine profiles:
   - `linux-tun` (Ubuntu, Debian, Fedora, Arch, NixOS)
   - `router-tproxy` (OpenWrt)
   - `android-sfa` (Non-root Android `VpnService`)
   - `proxy-only` (WSL2 and restricted containers)
4. **Event-Driven Recovery Over Fixed-Interval Polling:** Replace 15-second L7 polling with `netlink` link/address monitors and D-Bus sleep/wake listeners on laptops, mobile Linux devices, and routers.
