# Universal Linux Host VPN Architecture (`developer-infra` Core → Native Linux)

> **Status:** Approved Architectural Blueprint (Phase 1 Registry Locked: `D1–D6`, `ASM-1..2`, `OOS-1..2`)  
> **Reference Distribution:** Ubuntu 22.04 / 24.04 & Debian 12+ (`systemd` + `systemd-resolved` + `iptables-nft` / `nftables`)  
> **Portability Target:** Any Linux distribution (Debian/Ubuntu, Fedora/RHEL, Arch, openSUSE, Alpine, Void) via 4 thin OS adapters — **designed to be adapted cleanly by an engineer or AI coding agent without forking the VPN core**.

---

## 1. Architectural Goal & Core Philosophy

Port the proven `developer-infra` container VPN stack (`sing-box 1.12.x` TUN + dynamic subscription updater + strict kill-switch + clean server switching + L7 watchdog + loopback status dashboard) onto a **native Linux desktop or laptop**, so that:

1. **All system traffic** (browsers, terminals, IDEs, CLI tools, and optionally Docker containers) routes transparently through the encrypted `sing-tun` tunnel with zero DNS or IPv6 leaks.
2. **Every server switch (`vpn-ctl select`) or restart (`vpn-ctl restart`) behaves identically to a clean first boot** — no stale sockets, no split-brain connections, no stale `cache.db`, no silent fallback to direct ISP IP, and automatic rollback if a manually selected node is dead.
3. **Automatic startup + instant manual bypass:** the VPN starts automatically on OS boot (`strict` mode by default), while `sudo vpn-ctl stop` (or `sudo vpn-ctl direct`) cleanly and atomically tears down the kill-switch and DNS routing so the user can use direct ISP internet on demand.
4. **Zero core drift:** ~85% of the logic (`vpn-sub-updater.py`, `vpn-ctl.sh`, `vpn-status-server.py`, `vpn-watchdog.sh`) remains shared between Docker and native Linux; distribution differences are isolated behind **4 pluggable adapters**:
   - `InitAdapter` (process supervision & boot lifecycle)
   - `FirewallAdapter` (host-safe kill-switch & `fwmark` routing)
   - `DnsAdapter` (leak-free DNS hijacking & rollback)
   - `NotifyAdapter` (native desktop notifications & log reading)

---

## 2. System Topology & Data Flow

```mermaid
flowchart TB
    User["Host Apps (Browsers, Terminal, IDE, System Services)"]
    CLI["/usr/local/bin/vpn-ctl\nstatus/policy: unprivileged | select/update/strict/direct/stop/start/restart: sudo"]

    subgraph Supervisor["InitAdapter (systemd target: devinfra-vpn.target | OpenRC | runit)"]
        Init["devinfra-vpn-init (oneshot)\nPrepare /run/devinfra-vpn, clash_secret, initial kill-switch"]
        Updater["devinfra-vpn-updater (service + timer)\nvpn-sub-updater.py: fetch sub, TCP pre-probe, atomic config.active.json"]
        SB["devinfra-sing-box (daemon)\nsing-box 1.12.x: sing-tun + Clash API :9090 + mixed proxy :2080"]
        Status["devinfra-vpn-status (unprivileged user: vpnstatus)\n127.0.0.1:9099 HTML/JSON dashboard + PID/mode-aware GeoIP cache"]
        WD["devinfra-vpn-watchdog (daemon)\nL7 egress monitor + self-healing failover + switch-lock guard"]
    end

    subgraph Adapters["Pluggable Linux Host Adapters"]
        DNS["DnsAdapter\nsystemd-resolved (resolvectl) | openresolv | plain resolv.conf"]
        FW["FirewallAdapter (profile=host)\niptables-nft (DEVINFRA_KS) | nftables (inet devinfra_vpn)"]
        Notify["NotifyAdapter\nD-Bus notify-send (/run/user/<uid>/bus) | headless no-op"]
        Docker["Docker/Bridge Auto-Detect\ndocker0 / br-* / podman* coexistence"]
    end

    subgraph Kernel["Linux Kernel Networking"]
        TUN["TUN: sing-tun (198.18.0.1/30, auto-avoid collisions)\nauto_route + fwmark 0xff bypass (ip rule pref 100)"]
        NIC["Physical Interface (wlan0 / enp* / eth0) -> Upstream VPN Server"]
    end

    User -->|"All TCP / UDP / DNS"| TUN
    User -->|"HTTP GET :9099"| Status
    User --> CLI
    CLI -->|"control / restart"| SB
    CLI --> FW
    CLI --> DNS
    Init --> FW
    Init --> DNS
    Updater -->|"atomic apply + clean restart"| SB
    WD -->|"L7 probe :9099"| Status
    WD -->|"self-heal"| CLI
    WD --> Notify
    Docker --> FW
    SB --> TUN
    TUN -->|"Encrypted VPN packets (SO_MARK=0xff)"| FW --> NIC
```

---

## 3. Filesystem Layout (FHS), Secrets & Privilege Model (`D5`)

Never place runtime secrets or user-editable configs inside `/usr/local/bin` or world-readable paths.

| Path | Owner / Mode | Purpose | Persists Across Reboot? |
|---|---|---|---|
| `/etc/devinfra-vpn/vpn.env` | `root:root` `0600` | Main host configuration (`VPN_SUBSCRIPTION_URL`, `VPN_FAIL_MODE`, `VPN_NODE_FILTER`, `VPN_MTU`, custom ports, `VPN_ALLOW_LAN`, `VPN_DOCKER_MODE`) | Yes |
| `/etc/devinfra-vpn/config.json` | `root:root` `0600` | Optional static `sing-box` fallback config (used only if subscription is unset/offline and no `last-good` exists) | Yes |
| `/var/lib/devinfra-vpn/` | `root:root` `0700` | Persistent state: `config.active.json` (`0600`), `config.last-good.json` (`0600`), `cache.db` (flushed on every clean restart) | Yes |
| `/run/devinfra-vpn/` | `root:root` `0755` | Volatile runtime state: `mode`, `state`, `policy`, `switching` (`0644`), `subscription_url` (`0600`), `resolv.conf.orig` (`0644`), `clash_secret` (`0640 root:vpnstatus`) | No (tmpfs) |
| `/usr/local/lib/devinfra-vpn/` | `root:root` `0755` | Shared core scripts (`vpn-ctl.sh`, `vpn-sub-updater.py`, `vpn-status-server.py`, `vpn-watchdog.sh`), pinned `sing-box` binary, and OS adapter library (`adapters.sh`) | Yes |
| `/usr/local/bin/vpn-ctl` | `root:root` `0755` | Symlink/wrapper to `/usr/local/lib/devinfra-vpn/vpn-ctl.sh` (loads `/etc/devinfra-vpn/vpn.env` non-secret runtime paths) | Yes |

### Dedicated Service Accounts & Privilege Separation
- **`vpnstatus` (system user, `nologin`, no home):** runs `vpn-status-server.py` on `127.0.0.1:9099`. Holds group read access (`0640 root:vpnstatus`) **only** to `/run/devinfra-vpn/clash_secret` and log reader access (e.g., `systemd-journal` group or dedicated log dir `0750 root:vpnstatus`). Never holds `CAP_NET_ADMIN` or root.
- **CLI Privileges (`D5`):**
  - Read-only commands (`vpn-ctl status`, `vpn-ctl policy`) work **without `sudo`** for any regular desktop user (reads `/run/devinfra-vpn/*` and queries `http://127.0.0.1:9099/api/status`).
  - Mutating commands (`start`, `stop`, `strict`, `fallback`, `proxy`, `direct`, `select`, `update`, `retest`, `restart`) require **`sudo vpn-ctl <cmd>`** (no `/etc/sudoers.d` NOPASSWD bypasses by default).
- **Isolated `sing-box` binary:** Install pinned `sing-box` (e.g., `v1.12.8`, verified via pinned `SHA256` for `amd64`/`arm64`) into `/usr/local/lib/devinfra-vpn/sing-box` so it never collides with distro package managers (`apt`/`dnf`/`pacman`).
- **Loopback-only control ports:** `127.0.0.1:9090` (Clash API with random 48-hex-char Bearer secret), `127.0.0.1:9099` (Status UI/JSON), `127.0.0.1:2080` (optional mixed HTTP/SOCKS5 proxy). All configurable via `/etc/devinfra-vpn/vpn.env` to avoid host port collisions.

---

## 4. Non-Negotiable Core Invariants (Preserved from `developer-infra`)

Any Linux host implementation **must preserve** these core invariants verified in the container stack:

1. **Zero Silent Direct Bypass:** `"direct"` outbound (which carries `routing_mark: 255`) is **never** included inside `proxy-select.outbounds` and is explicitly rejected by `vpn-ctl select direct`. Direct internet access is only possible via explicit `sudo vpn-ctl direct` or `sudo vpn-ctl stop`.
2. **Zero Split-Brain Connections (`sing-box 1.12`):**
   - Both `proxy-select` (`selector`) and `auto-proxy` (`urltest`) MUST set `"interrupt_exist_connections": true`.
   - Do **not** use deprecated `dns.independent_cache` in `sing-box 1.12+`.
3. **Clean First-Boot Semantics on Every Switch / Restart (`vpn-ctl select` & `vpn-ctl restart`):**
   ```mermaid
   sequenceDiagram
       participant U as User (sudo vpn-ctl select N)
       participant C as vpn-ctl
       participant WD as vpn-watchdog
       participant SB as sing-box (InitAdapter)
       participant S as vpn-status (:9099)

       U->>C: select <N|tag>
       C->>C: Validate target (block "direct"), write proxy-select.default to config.active.json + sing-box check
       C->>WD: Touch /run/devinfra-vpn/switching (pauses watchdog race for 30s)
       C->>SB: DELETE /connections (sever stale HTTP/2 & DoH sockets)
       C->>C: Delete cache.db / -wal / -shm
       C->>SB: Re-assert FirewallAdapter + restart sing-box via InitAdapter
       C->>SB: Poll until sing-tun UP & Clash API /proxies responds (<=15s)
       C->>C: Re-assert ip rule fwmark 0xff (pref 100) + DnsAdapter (sing-tun)
       C->>WD: Remove switching lock
       C->>S: GET /api/status?refresh=1&bust=1 (2 attempts)
       alt Live L7 HTTPS OK
           S-->>C: Verified exit IP / country / org
           C-->>U: Print verified exit IP (state=UP)
       else Manual node dead (and not auto-proxy)
           C->>C: Restore previous working default (or auto-proxy) in config.active.json
           C->>SB: Clean restart + verify rollback
           C-->>U: Exit non-zero with clear error
       end
   ```
4. **GeoIP Cache Freshness:** `vpn-status-server.py` tracks `(active_node, singbox_pid, mode)` in its egress cache and supports `?bust=1`, so restarts and server switches immediately fetch the real exit IP while steady-state watchdog ticks use zero-rate-limit `generate_204` probes.
5. **Bootstrap Ordering:** During cold-start or dead-tunnel subscription refresh, `bootstrap-allow` (scoped to UID 0 + resolved subscription IPs on TCP 443) is **revoked immediately after fetching bytes**, strictly **before** probing nodes or restarting `sing-box`.
6. **TUN Subnet Collision Avoidance:** Default TUN CIDR is `198.18.0.1/30` (RFC 2544 benchmark range), with automatic overlap detection against all active host/Docker/VPN interfaces (`ip -4 addr`).

---

## 5. Specification of the 4 Pluggable OS Adapters (`D1`)

To support any Linux distro without duplicating business logic, core scripts source `/usr/local/lib/devinfra-vpn/adapters.sh` (or call helper hooks) controlled by env vars with automatic detection:
- `VPN_RUNTIME_PROFILE=host` (vs `container`)
- `VPN_INIT_BACKEND=auto|systemd|openrc|runit|supervisor`
- `VPN_FW_BACKEND=auto|iptables|nftables`
- `VPN_DNS_BACKEND=auto|systemd-resolved|resolvconf|direct-file`
- `VPN_NOTIFY_BACKEND=auto|dbus-notify|dunst|none`

---

### 5.1 `InitAdapter` — Process Supervision & Boot Lifecycle (`D4`)

**Contract Interface:**
- `init_restart_singbox` / `init_start_singbox` / `init_stop_singbox`
- `init_start_stack` / `init_stop_stack`
- `init_is_singbox_running`
- `init_tail_logs <service> <lines>` (used by `vpn-status-server.py` and diagnostics)

**Reference Implementation (`systemd` — Ubuntu, Debian, Fedora, Arch, openSUSE):**
Group all services under **`devinfra-vpn.target`** (`WantedBy=multi-user.target`):

| Unit | Type | Ordering & Dependencies | Key Hardening / Behavior |
|---|---|---|---|
| `devinfra-vpn-init.service` | `oneshot` (`RemainAfterExit=yes`) | `After=network-online.target`, `Wants=network-online.target`, `Before=devinfra-sing-box.service` | Creates `/run/devinfra-vpn`, generates `clash_secret` (`0640 root:vpnstatus`), stages `subscription_url` (`0600`), applies initial `FirewallAdapter` (`strict` unless `VPN_FAIL_MODE` overrides). `ExecStop=/usr/local/bin/vpn-ctl teardown-host` guarantees firewall/DNS cleanup on target stop. |
| `devinfra-vpn-updater.service` | `oneshot` | `After=devinfra-vpn-init.service`, `Before=devinfra-sing-box.service` (initial sync) | Runs `vpn-sub-updater.py --once` (or `--cold-start` if no `config.active.json`). Triggered periodically by `devinfra-vpn-updater.timer` (e.g., every 6h + `RandomizedDelaySec=15m`). |
| `devinfra-sing-box.service` | `simple` | `After=devinfra-vpn-init.service network-online.target`, `PartOf=devinfra-vpn.target` | Runs `/usr/local/lib/devinfra-vpn/sing-box run -c /var/lib/devinfra-vpn/config.active.json` with `Restart=on-failure`, `RestartSec=3`, `LimitNOFILE=65536`. `ExecStartPost` waits for `sing-tun` + applies `DnsAdapter` & `fwmark` rule; `ExecStopPost` reverts `DnsAdapter` on clean stop. |
| `devinfra-vpn-status.service` | `simple` | `After=devinfra-sing-box.service`, `PartOf=devinfra-vpn.target` | Runs as `User=vpnstatus`, `Group=vpnstatus`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, `CapabilityBoundingSet=`. |
| `devinfra-vpn-watchdog.service` | `simple` | `After=devinfra-sing-box.service devinfra-vpn-status.service`, `PartOf=devinfra-vpn.target` | Monitors `sing-tun` + L7 egress, performs self-healing failover, honors `/run/devinfra-vpn/switching`, sends desktop alerts via `NotifyAdapter`. |

**Boot & Manual Stop Lifecycle (`D4`):**
- **Normal boot:** `systemctl enable devinfra-vpn.target` → boots straight into `strict` VPN protection.
- **Manual direct internet (instant):**
  - `sudo vpn-ctl stop` (or `sudo vpn-ctl direct`) → stops `devinfra-sing-box.service` (and pauses watchdog), flushes `DEVINFRA_KS` + `DEVINFRA_FWD`, deletes `ip rule fwmark 0xff`, reverts `DnsAdapter` → **host immediately returns to normal ISP internet**.
  - `sudo vpn-ctl start` (or `sudo vpn-ctl strict`) → re-applies `FirewallAdapter`, starts `devinfra-sing-box.service`, binds `DnsAdapter`, verifies live exit IP.
- **Reboot behavior:** By default, next reboot returns cleanly to `strict` (since `/run/devinfra-vpn/mode` is volatile tmpfs). Permanently disabling autostart is standard `sudo systemctl disable devinfra-vpn.target`.

**Non-systemd Adaptation (Alpine OpenRC / Void runit):**
- **OpenRC:** `/etc/init.d/devinfra-vpn` (`need net`, `use dns`), separate services or master service with `start_pre()` calling `vpn-ctl init` and `stop_post()` calling `vpn-ctl teardown-host`; periodic updates via `/etc/periodic/6hour/` or `crond`; logs written to `/var/log/devinfra-vpn/*.log` (`0750 root:vpnstatus`).
- **runit:** `/etc/sv/devinfra-sing-box/run` + `finish` hook, `svlogd` to `/var/log/devinfra-vpn/`.

---

### 5.2 `FirewallAdapter` — Host-Safe Kill-Switch (`D2`)

> **CRITICAL HOST SAFETY RULE:** Unlike inside an isolated Docker container, a Linux host kill-switch **MUST NEVER** execute `iptables -F OUTPUT` or set `iptables -P OUTPUT DROP` in an error handler (`apply_failsafe_halt`). Flushing host `OUTPUT` breaks `ufw`/`firewalld`, drops DHCP/LAN, and can lock out remote SSH permanently. Instead, all rules live strictly inside isolated chains (`DEVINFRA_KS`, `DEVINFRA_BOOTSTRAP`, `DEVINFRA_FWD`) or a dedicated `nftables` table (`table inet devinfra_vpn`).

#### Required Rule Order in `strict` Mode (`profile=host`)

**IPv4 `OUTPUT` (`DEVINFRA_KS`, inserted at `OUTPUT 1`):**
1. `-o sing-tun -j ACCEPT` (allow encrypted tunnel traffic)
2. `-m mark --mark 0xff -j ACCEPT` (allow `sing-box` upstream connections & UID-0 `SO_MARK=255` probes)
3. `-o lo -j ACCEPT` (allow loopback services: `127.0.0.1:9090/9099/2080`, local dev servers, DBs) — **NOTE:** do NOT block `127.0.0.53` on `lo` when `systemd-resolved` is configured to forward via `sing-tun`; instead block direct upstream DNS `:53/:853` leaving physical interfaces (rule 8 below)!
4. `-p udp --sport 68 --dport 67 -j ACCEPT` (allow DHCP client renewals on Wi-Fi/Ethernet so leases never expire)
5. `-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT` (preserves active incoming SSH sessions and replies to local sockets without leaking new outbound connections)
6. **LAN Access (`VPN_ALLOW_LAN=1`, default `1` on desktop/laptop):**
   - `-d 10.0.0.0/8 -j ACCEPT` *(excluding port 53/853 if strict DNS anti-leak is enforced — place DNS block before LAN allow or exempt only router DHCP if needed)*
   - `-d 172.16.0.0/12 -j ACCEPT`
   - `-d 192.168.0.0/16 -j ACCEPT`
   - `-d 169.254.0.0/16 -j ACCEPT` (link-local)
   - `-d 224.0.0.0/24 -j ACCEPT` (optional mDNS/Avahi `224.0.0.251:5353`)
7. `-j DEVINFRA_BOOTSTRAP` (empty in steady state; temporarily holds UID-0 scoped TCP/443 rules for the subscription host during cold-start/recovery)
8. **Block Direct Plaintext/DoT DNS Leaks (placed BEFORE LAN allow if router acts as ISP DNS forwarder):**
   - `-p udp --dport 53 -j REJECT --reject-with icmp-admin-prohibited`
   - `-p tcp --dport 53 -j REJECT --reject-with icmp-admin-prohibited`
   - `-p tcp --dport 853 -j REJECT --reject-with icmp-admin-prohibited`
   *(Note: DNS traffic going to `sing-tun` already matched Rule 1; `sing-box`'s own DoH `1.1.1.1:443` already matched Rule 2 via `fwmark 0xff`!)*
9. `-j REJECT --reject-with icmp-admin-prohibited` (fast-fail all other non-VPN IPv4 egress)

**IPv6 `OUTPUT` (`DEVINFRA_KS` in `ip6tables` / `inet` table):**
1. `-o sing-tun -j ACCEPT`
2. `-m mark --mark 0xff -j ACCEPT`
3. `-o lo -j ACCEPT`
4. `-p ipv6-icmp -j ACCEPT` (Router Discovery / Neighbor Discovery for link stability)
5. `-p udp --sport 546 --dport 547 -j ACCEPT` (DHCPv6)
6. `-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT`
7. If `VPN_ALLOW_LAN=1`: `-d fe80::/10 -j ACCEPT`, `-d fc00::/7 -j ACCEPT` (after blocking direct `:53/:853`)
8. `-j REJECT --reject-with icmp6-adm-prohibited` (zero IPv6 leaks)

**Policy Routing (`iproute2`):**
```bash
ip rule del fwmark 0xff lookup main 2>/dev/null || true
ip rule add fwmark 0xff lookup main pref 100
ip -6 rule del fwmark 0xff lookup main 2>/dev/null || true
ip -6 rule add fwmark 0xff lookup main pref 100
```
*(Must run at higher preference than `sing-box`'s `auto_route` rules so marked packets always exit the physical NIC without looping into `sing-tun`.)*

**Native `nftables` Equivalent (`VPN_FW_BACKEND=nftables`):**
Create a standalone table `table inet devinfra_vpn` with `chain output { type filter hook output priority 0; policy accept; ... }` and `chain forward { type filter hook forward priority 0; policy accept; ... }`. Teardown on `stop`/`direct`/`uninstall` becomes a single atomic command: `nft delete table inet devinfra_vpn`.

**Coexistence with `UFW` and `firewalld`:**
- `UFW` (Ubuntu) manages `ufw-before-output` / `ufw-user-output` via `iptables-nft`; inserting `DEVINFRA_KS` at `OUTPUT 1` (or using a separate `nftables` table) leaves all `ufw` inbound/outbound rules intact.
- `firewalld` (Fedora/RHEL/openSUSE) uses `nftables`; using `VPN_FW_BACKEND=nftables` with a dedicated `inet devinfra_vpn` table avoids reload clobbering by `firewalld`.

---

### 5.3 `DnsAdapter` — Leak-Free DNS & Roaming Resilience (`ASM-2`)

On Ubuntu/Debian desktops, `/etc/resolv.conf` is normally a symlink to `/run/systemd/resolve/stub-resolv.conf` (`127.0.0.53`). Overwriting it directly breaks `systemd-resolved` and gets overwritten on Wi-Fi changes.

| Backend | Detection | Activate (`strict` / `fallback`) | Bootstrap (`bootstrap-allow`) | Revert (`stop` / `direct`) |
|---|---|---|---|---|
| **`systemd-resolved`** *(default on Ubuntu/Debian/Fedora/Arch)* | `systemctl is-active systemd-resolved` & `command -v resolvectl` | `resolvectl dns sing-tun 1.1.1.1` <br>`resolvectl domain sing-tun '~.'` <br>`resolvectl default-route sing-tun true` <br>`resolvectl flush-caches` | Temporarily allow UID-0 UDP/TCP 53 to host upstream or resolve directly via `SO_MARK=255` UDP (`_resolve_ipv4_marked` in `vpn-sub-updater.py` already does direct marked UDP DNS!) | `resolvectl revert sing-tun` <br>`resolvectl flush-caches` |
| **`openresolv` / `resolvconf`** | `command -v resolvconf` (and `systemd-resolved` inactive) | `printf 'nameserver 1.1.1.1\n' \| resolvconf -a sing-tun.inet` | `resolvconf -d sing-tun.inet` temporarily | `resolvconf -d sing-tun.inet` |
| **`direct-file`** *(Alpine, minimal Debian, containers)* | Plain file `/etc/resolv.conf` (NOT a symlink to `systemd`) | Backup to `/run/devinfra-vpn/resolv.conf.orig`, write `nameserver 1.1.1.1` | Restore backup temporarily | Restore `/run/devinfra-vpn/resolv.conf.orig` |

**Why this prevents leaks:**
- When `sing-tun` is bound with `domain '~.'` and `default-route true`, `systemd-resolved` routes **all** DNS queries to `1.1.1.1` over `sing-tun`, where `sing-box` intercepts them via `{"protocol": "dns", "action": "hijack-dns"}` and resolves them over encrypted DoH (`dns-remote` through `proxy-select`).
- Because `FirewallAdapter` blocks non-marked UDP/TCP `:53` and `:853` on physical interfaces, even if `systemd-resolved` tries to fall back to the ISP router's DNS on `wlan0`, the packet is immediately rejected — **zero DNS leak**.

**Wi-Fi Roaming & Laptop Suspend/Resume Hooks (`ASM-2`):**
- **NetworkManager dispatcher** (`/etc/NetworkManager/dispatcher.d/90-devinfra-vpn`): on `up` / `connectivity-change` for physical interfaces (ignoring `sing-tun`, `docker*`, `br-*`, `veth*`), if `/run/devinfra-vpn/mode` is `strict` or `fallback`, re-assert `fwmark 0xff` routing + `resolvectl` binding on `sing-tun` (and if L7 egress is broken after roaming, trigger `vpn-ctl restart`).
- **`systemd-sleep` hook** (`/usr/lib/systemd/system-sleep/devinfra-vpn`): on `post` (resume from suspend/hibernate), wait 2s for NIC/DHCP, re-assert `fwmark` + DNS, and if `sing-tun` egress fails, run a clean `vpn-ctl restart`.

---

### 5.4 `NotifyAdapter` & Log Source Abstraction (`D5`)

**Desktop Notifications (GNOME / KDE / XFCE / Sway / Hyprland):**
- `vpn-watchdog` runs as `root` (system service) and cannot talk directly to a user's graphical notification daemon without targeting that user's session bus.
- `NotifyAdapter` (`dbus-notify`) discovers the active graphical session dynamically:
  1. Find active desktop user via `loginctl list-sessions --no-legend` (or scan `/run/user/*/bus` for UIDs `>= 1000`).
  2. Skip silently if no graphical session or no `notify-send` binary exists (headless server / TTY safe).
  3. Dispatch notification **as that unprivileged user** (never as root):
     ```bash
     sudo -u "$DESKTOP_USER" \
       DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/${DESKTOP_UID}/bus" \
       DISPLAY="${DESKTOP_DISPLAY:-:0}" \
       timeout 2 notify-send -u "$URGENCY" -t "$EXPIRE_MS" \
       -h "string:x-canonical-private-synchronous:devinfra-vpn" \
       "$TITLE" "$BODY"
     ```
  4. Rate-limited (`VPN_NOTIFY_COOLDOWN=600`) for events: `AUTO_FAILOVER`, `DEGRADED_NO_EGRESS`, `DOWN_STRICT`, `UP` (restored). Remove the container-only `is_chromium_running()` gate when `VPN_RUNTIME_PROFILE=host`.

**Log Source for `vpn-status-server.py`:**
- When `VPN_INIT_BACKEND=systemd`, replace reading `/var/log/supervisor/*.log` with bounded `journalctl -u devinfra-sing-box.service -n 80 --no-pager` (and `-u devinfra-vpn-updater.service -n 20`) with the exact same secret-redaction filter (`_redact_log_line`).
- When `VPN_INIT_BACKEND=openrc|runit|supervisor`, read from `DEV_INFRA_LOG_DIR` (`/var/log/devinfra-vpn/` or `/var/log/supervisor/`).

---

## 6. Universal Docker & `developer-infra` Coexistence (`D3`)

The host VPN automatically detects whether Docker / Podman bridges exist at startup and adapts both `sing-box` routing and `FirewallAdapter` without requiring manual subnet math.

### Auto-Detection Logic
At `vpn-ctl init` / `vpn-sub-updater.py` config generation:
1. Scan local bridge interfaces matching `docker0`, `br-*`, `podman*`, `cni*`, `virbr*` via `ip -4 -o addr show`.
2. Collect their IPv4 CIDRs (e.g., `172.17.0.0/16`, `172.18.0.0/16`, `172.19.0.0/16`).
3. Ensure `sing-tun` CIDR (`198.18.0.1/30`, fallback pool `198.18.x.1/30`) never overlaps any host or bridge CIDR (already built into `pick_safe_tun_address()`).

### Matrix of All 3 Deployment Modes (`VPN_DOCKER_MODE=auto|tunnel|bypass|off`)

| Scenario | What Auto-Detect Sees | `sing-box` `tun-in` & Route Config | `FirewallAdapter` (`FORWARD` & `OUTPUT`) | Recommended For |
|---|---|---|---|---|
| **Case 1: No Docker on Host** | No `docker0` / `br-*` | Standard `auto_route: true`, `strict_route: true`, `route_exclude_address`: LAN + loopback | `DEVINFRA_KS` in `OUTPUT` only | Clean desktop/laptop without Docker |
| **Case 2: Standard Docker / Podman Containers Present** | `docker0` / `br-*` present | Add detected Docker bridge CIDRs to `tun-in.route_exclude_address` (so `host ↔ container` ports & inter-container bridge routing never break), while container external traffic routes via kernel forwarding into `sing-tun` (or set `exclude_interface` only for local bridge delivery). Enable `net.ipv4.ip_forward=1` (Docker already sets it). | Add `DEVINFRA_FWD` in `FORWARD`: allow `docker0`/`br-*` → `sing-tun` (+ `ESTABLISHED,RELATED` back), and allow intra-bridge traffic; block direct `docker0`/`br-*` → physical NIC (`eth0`/`wlan0`) in `strict` mode so containers cannot leak real IP! Add `MASQUERADE` on `-o sing-tun` for container NAT. | Developers running normal Docker containers who want **all** containers automatically protected by the host VPN |
| **Case 3A: Host VPN + `developer-infra` (Single Tunnel — Recommended)** | Host VPN active + user runs `developer-infra` | Host VPN runs Case 2 (`VPN_DOCKER_MODE=tunnel`). In `developer-infra/.env`, set **`VPN_FAIL_MODE=direct`** (or run `./vpn-ctl.sh direct` inside the container). | Host `DEVINFRA_KS` + `DEVINFRA_FWD` enforce strict kill-switch for both host and `developer-infra` container. Zero double-encryption overhead! | Best speed, lowest latency, zero MTU issues when using `developer-infra` on a host that already runs Host VPN |
| **Case 3B: Host VPN + `developer-infra` (Double VPN — Independent Exit IP)** | Host VPN active + container also runs `sing-box` TUN | Host VPN runs Case 2 (`sing-tun` `MTU=1280`). Inside `developer-infra/.env`, set **`VPN_MTU=1200`** (avoids double-tunnel TCP fragmentation/blackhole) and keep container's `sing-tun` subnet distinct (e.g., `198.18.1.1/30` via `VPN_TUN_ADDRESS`). | No port conflicts: container loopback ports (`2080`, `9090`, `9099`) are never published to the host. Container traffic traverses `container sing-tun → host br-* → host sing-tun → outer VPN → inner VPN`. | When you specifically want the container to exit through a **different country/IP** than the host OS |

> **Important Docker Gotcha:** On `sing-box 1.12` Linux `tun`, `strict_route: true` installs policy rules that can interfere with container-to-host published ports (`127.0.0.1:8080`, `127.0.0.1:6080`) if Docker bridge subnets are not listed in `route_exclude_address`. Always include `127.0.0.0/8`, LAN CIDRs, and detected `docker0`/`br-*` CIDRs in `route_exclude_address` on Linux hosts!

---

## 7. Multi-Distro Adaptation Matrix (AI-Agent Porting Guide)

An AI agent or engineer adapting this architecture to **any target Linux distribution** should look up the distro row below and only customize the installer + the 4 adapters:

| Distro Family | Package Manager & Required Packages | `InitAdapter` | `DnsAdapter` | `FirewallAdapter` | Distro-Specific Gotchas to Check |
|---|---|---|---|---|---|
| **Ubuntu 22.04 / 24.04 & Debian 12+** *(Reference)* | `apt-get`: `curl iproute2 iptables ca-certificates python3 libnotify-bin` (+ `nftables` optional) | `systemd` | `systemd-resolved` (Ubuntu / Debian Desktop) or `resolvconf` / `direct-file` (minimal Debian) | `iptables-nft` (default, UFW-safe) or `nftables` | Verify `ufw` coexistence; check `/etc/resolv.conf` symlink before touching DNS; AppArmor usually does not block `/usr/local/lib/devinfra-vpn/sing-box`. |
| **Fedora / RHEL / Rocky / Alma** | `dnf`: `curl iproute nftables iptables-nft ca-certificates python3 libnotify` | `systemd` | `systemd-resolved` | **`nftables`** (recommended to coexist cleanly with `firewalld`) | **SELinux (`Enforcing`):** set `restorecon` / `chcon -t bin_t` on `/usr/local/lib/devinfra-vpn/sing-box` and scripts, or install into `/usr/local/libexec/devinfra-vpn/` with proper labels. |
| **Arch Linux / EndeavourOS / Manjaro** | `pacman`: `curl iproute2 nftables iptables-nft ca-certificates python libnotify` | `systemd` | `systemd-resolved` or `openresolv` / NetworkManager | `nftables` or `iptables-nft` | Arch does not enable `systemd-resolved` by default — `DnsAdapter` must auto-detect `NetworkManager`/`openresolv` cleanly. |
| **openSUSE Tumbleweed / Leap** | `zypper`: `curl iproute2 nftables ca-certificates python3 libnotify-tools` | `systemd` | `systemd-resolved` or `netconfig` | `nftables` (`firewalld` default) | Check `wicked` vs `NetworkManager`; `netconfig` manages `/etc/resolv.conf` if `systemd-resolved` is disabled. |
| **Alpine Linux** | `apk`: `bash curl iproute2 nftables iptables ca-certificates python3` | **`OpenRC`** | `direct-file` / `openresolv` | `nftables` or `iptables` | `musl` libc: download `sing-box-*-linux-*-musl.tar.gz` (or static binary) instead of glibc release; verify `/sbin/openrc-run` service script; add `ip6tables` / `nftables` kernel modules. |
| **Void Linux** | `xbps-install`: `bash curl iproute2 nftables ca-certificates python3 libnotify` | **`runit`** | `openresolv` / `direct-file` | `nftables` | `sv` supervision under `/etc/sv/`; verify `glibc` vs `musl` flavor for `sing-box` binary. |

### AI-Agent Porting Playbook (Step-by-Step Instructions)
When feeding this document to an AI coding agent to implement for a target Linux distribution:

1. **Preflight Check First:** Verify `/dev/net/tun` exists, kernel supports `fwmark` (`ip rule add fwmark 0xff` & `xt_mark` or `nft meta mark`), Python `>= 3.9`, `curl`, and identify the active init/DNS/firewall stack (`ps -p 1 -o comm=`, `readlink -f /etc/resolv.conf`, `nft --version` / `iptables --version`, `ufw`/`firewalld` status).
2. **Do Not Fork Core Logic:** Reuse `container/vpn-sub-updater.py`, `container/vpn-ctl.sh`, `container/vpn-status-server.py`, and `container/vpn-watchdog.sh` by routing OS-specific calls through `adapters.sh` and environment flags (`VPN_RUNTIME_PROFILE=host`).
3. **Install Pinned `sing-box` with SHA256 Verification:** Match `uname -m` (`x86_64`→`amd64`, `aarch64`→`arm64`) and libc (`glibc` vs `musl`), verify `sha256sum -c`, install to `/usr/local/lib/devinfra-vpn/sing-box`.
4. **Never Hardcode Secrets or Flush Host Firewall:** Generate `/etc/devinfra-vpn/vpn.env` from a template (`vpn.env.example`) with `chmod 0600`; keep all firewall rules strictly in `DEVINFRA_*` chains or `inet devinfra_vpn` table.
5. **Always Ship Both `install.sh` and `uninstall.sh`:** `uninstall.sh` must stop services, disable boot target, flush all `DEVINFRA_*` rules / `inet devinfra_vpn`, delete `fwmark 0xff` ip rules, revert DNS (`resolvectl revert` / restore backup), remove dispatcher/sleep hooks, and verify normal ISP internet is restored.

---

## 8. Android & Mobile Boundary Note (`OOS-1`)

- **Standard (unrooted) Android:** Cannot run `systemd`, root `iptables`, or raw `/dev/net/tun` daemons; Android enforces VPN routing through the OS `VpnService` API.
  - **Clean interoperability:** Use the official **sing-box for Android (SFA)** app. Because `vpn-sub-updater.py` generates standard `sing-box 1.12` JSON (`proxy-select`, `auto-proxy`, `interrupt_exist_connections: true`, DoH `1.1.1.1`), a lightweight export mode (e.g., `vpn-sub-updater.py --export-sfa` omitting Linux-only `routing_mark`/`clash_api` or keeping SFA-compatible `tun` inbound) lets Android reuse the **exact same subscription parsing, SSRF filtering, and node selection logic**.
- **Rooted Android (Magisk / Linux chroot):** Can run the `direct-file` + `iptables` + non-systemd subset of this architecture inside a root shell, with `sing-box` `arm64` static binary.

---

## 9. Failure-Mode Runbook (`[EX]` Scenarios & Emergency Recovery)

| Failure Scenario | Expected Automated Behavior | Manual Recovery Command |
|---|---|---|
| **`sing-box` crashes in `strict` mode** | `FirewallAdapter` keeps blocking non-TUN IPv4/IPv6 + direct DNS (**zero IP/DNS leak**); `InitAdapter` restarts `sing-box` in 3s; `vpn-watchdog` emits desktop notification if down beyond grace period. | `sudo vpn-ctl restart` or `sudo vpn-ctl status` |
| **Selected manual server dies mid-session** | `vpn-watchdog` detects 3 consecutive L7 failures → automatically calls `vpn-ctl select auto-proxy` (clean restart + cache flush) and sends `VPN Auto-Failover` desktop notification. | `sudo vpn-ctl select auto-proxy` or `sudo vpn-ctl retest` |
| **User switches to a dead node manually (`vpn-ctl select 7`)** | `vpn-ctl select` verifies live HTTPS via `/api/status?refresh=1&bust=1`; on failure, **automatically rolls back** to previous working node (or `auto-proxy`) with a clean restart and exits non-zero. | Pick another node from `vpn-ctl select` |
| **Laptop switches Wi-Fi or wakes from sleep** | `NetworkManager` dispatcher / `systemd-sleep` hook re-asserts `fwmark 0xff` + `resolvectl` on `sing-tun` and triggers clean `vpn-ctl restart` if L7 probe fails. | `sudo vpn-ctl restart` |
| **Provider rotates subscription keys (all nodes dead)** | `vpn-watchdog` triggers rate-limited `vpn-sub-updater.py --once` → tunnel fetch fails → opens UID-0 scoped `bootstrap-allow` + `SO_MARK=255` → fetches fresh nodes → revokes bootstrap → restarts `sing-box` cleanly. | `sudo vpn-ctl update` |
| **User needs direct ISP internet (banking, captive portal, local debug)** | `sudo vpn-ctl stop` (or `sudo vpn-ctl direct`) stops `sing-box`, removes `DEVINFRA_*` / `inet devinfra_vpn`, clears `fwmark 0xff`, reverts DNS. | `sudo vpn-ctl stop` → later `sudo vpn-ctl start` |
| **Emergency manual unlock (if CLI itself is broken)** | Standalone 4-line emergency shell recovery restores direct internet immediately without rebooting. | `sudo systemctl stop devinfra-vpn.target; sudo iptables -D OUTPUT -j DEVINFRA_KS 2>/dev/null; sudo nft delete table inet devinfra_vpn 2>/dev/null; sudo ip rule del fwmark 0xff 2>/dev/null; sudo resolvectl revert sing-tun 2>/dev/null` |

---

## 10. Verification & Definition of Done Checklist (For Any Implementation)

Before marking any Linux host implementation complete, all checks below must pass:

1. **Static & Security Hygiene:** `bash -n` on all `.sh` files (LF-only), `py_compile` on `.py` files, `0600` permissions on `/etc/devinfra-vpn/vpn.env` and `config.active.json`, `0640 root:vpnstatus` on `clash_secret`, zero secrets in logs or `vpn-ctl status`.
2. **Clean First Boot:** Fresh install + `sudo systemctl start devinfra-vpn.target` → `sing-tun` UP, `vpn-ctl status` (as unprivileged user!) shows `mode=strict`, `state=UP`, verified VPN exit IP, and `http://127.0.0.1:9099` loads.
3. **Zero Leak Kill-Switch Test:** `sudo systemctl stop devinfra-sing-box.service` while in `strict` mode → `curl -4 https://1.1.1.1`, `curl -6 https://2606:4700:4700::1111`, and `dig @8.8.8.8 example.com` MUST all fail fast; local LAN gateway ping and `127.0.0.1:9099` MUST remain reachable.
4. **Clean Server Switch & Dead-Node Rollback:**
   - `sudo vpn-ctl select <working-node>` → flushes `cache.db`, resets connections, restarts `sing-box`, displays new verified exit IP immediately (no 3-minute GeoIP lag).
   - `sudo vpn-ctl select direct` → **rejected with error**.
   - `sudo vpn-ctl select <dead-node>` → fails live check and **rolls back cleanly** to previous working node.
5. **Instant Direct Bypass & Resume:** `sudo vpn-ctl stop` → direct ISP IP works immediately, DNS resolves via host ISP/router, zero leftover `DEVINFRA_*` rules; `sudo vpn-ctl start` → full `strict` protection restored.
6. **Docker Coexistence (if Docker installed):** `docker run --rm curlimages/curl -s https://api.ip.sb/ip` returns the **host VPN IP** (not real ISP IP), and local published ports (`127.0.0.1:8080`, `127.0.0.1:6080`) remain reachable.
7. **Clean Uninstall:** `sudo ./uninstall.sh` removes units, hooks, firewall rules, and `fwmark` rules, leaving standard networking 100% functional.
