# `host-vpn` — Native Linux Host VPN Stack (`sing-box 1.12.8`)

Standalone, distro-agnostic Linux host VPN package extracted from `developer-infra`.
Routes **all host traffic** through `sing-box` (`stack: "mixed"`) as a native `systemd` service with **0ms boot leak window** (`Before=network-pre.target`), host-safe kill-switch (never flushes host UFW/firewalld/Docker chains), transparent leak-free DNS, Polkit password-protected emergency bypass, loopback status dashboard (`127.0.0.1:9099`), and a 7-step sequential network diagnostic suite.

---

## Directory Layout

```text
ubuntu-vpn/
├── install.sh                       # Preflight + pinned sing-box 1.12.8 (SHA256) + systemd/hooks/Polkit installer
├── uninstall.sh                     # Clean teardown (preserves host UFW/Docker; --purge deletes /etc/devinfra-vpn & vpnstatus)
├── config/
│   ├── vpn.env.example              # Host configuration template -> /etc/devinfra-vpn/{vpn.env (0600),vpn.env.example (0644)}
│   └── config.json.example          # Static sing-box 1.12 fallback config -> /etc/devinfra-vpn/config.json.example (0644)
├── lib/
│   ├── adapters.sh                  # 4 pluggable OS adapters (Init, Dns, Firewall, Notify) + coexistence detectors
│   ├── vpn-sub-updater.py           # Dynamic VLESS/Hysteria2 subscription parser, prober, roaming auto-healer, SFA export
│   ├── vpn-ctl.sh                   # Control CLI (installed as vpn-ctl) & host-safe dedicated-chain kill-switch
│   ├── vpn-watchdog.sh              # L7 HTTPS watchdog, auto-failover to auto-proxy, rate-limited desktop alerts
│   ├── vpn-emergency-bypass.sh      # Fixed-action Polkit pkexec emergency bypass helper
│   ├── vpn-status-server.py         # Unprivileged read-only status dashboard on 127.0.0.1:9099 (ipinfo.io/json)
│   └── vpn-diag.sh                  # Sequential 7-step network diagnostic script (installed as vpn-diag)
├── polkit/
│   └── io.devinfra.vpn.policy       # Strict auth_admin Polkit policy for pkexec emergency bypass
├── systemd/
│   ├── devinfra-vpn.target          # Umbrella stack target
│   ├── devinfra-vpn-killswitch.service # Before=network-pre.target (fail-closed across boot/shutdown/target restart)
│   ├── devinfra-sing-box.service    # Sandboxed sing-box 1.12.8 service with cold-start updater hook
│   ├── devinfra-vpn-updater.service/.timer # Periodic 6h subscription refresh (timer controls interval; VPN_REFRESH_INTERVAL is --daemon only)
│   ├── devinfra-vpn-watchdog.service # L7 watchdog daemon
│   └── devinfra-vpn-status.service  # Hardened unprivileged (vpnstatus) loopback dashboard
└── hooks/
    ├── 90-devinfra-vpn              # NetworkManager dispatcher hook (Wi-Fi roaming & DHCP healing)
    └── devinfra-vpn-sleep           # systemd-sleep hook (clean recovery after suspend/hibernate)
```

---

## Quick Start (Ubuntu / Debian / Fedora / Arch)

```bash
cd ubuntu-vpn

# 1. Inspect preflight & environment conflicts without modifying the host
./install.sh --dry-run

# 2. Install pinned sing-box 1.12.8, systemd units, Polkit policy & hooks
sudo ./install.sh

# 3. Configure your dynamic subscription URL (file is root:root 0600)
sudo nano /etc/devinfra-vpn/vpn.env

# 4. Start the host VPN stack
sudo vpn-ctl start

# 5. Run the sequential 7-step network diagnostic suite
vpn-ctl diag
```

Open the local status dashboard in any browser: **`http://127.0.0.1:9099`** (includes a direct link to **`https://ipinfo.io/json`**).

---

## Core CLI Commands (`vpn-ctl`)

| Command | Description |
|---|---|
| `vpn-ctl status` | Read-only status: mode, state, active node, reachable pool, live exit IP |
| `vpn-ctl diag` | Sequential 7-step diagnostics (`ping -c 4`, `dig`, `curl https://ipinfo.io/json`, IPv6/DNS leak, routes, Docker, MTU); also available as `vpn-diag` |
| `sudo vpn-ctl init` | Arm host-safe kill-switch according to current mode |
| `sudo vpn-ctl start \| stop \| restart` | Start, stop (restores direct ISP egress), or cleanly restart the host VPN stack |
| `sudo vpn-ctl list` | List all probed VPN nodes with measured latency |
| `sudo vpn-ctl select <num\|tag>` | Switch active server cleanly (auto-rolls back if the new node fails live L7 HTTPS check) |
| `sudo vpn-ctl auto` | Return selector to automatic fastest-node `auto-proxy` |
| `sudo vpn-ctl retest` | Re-benchmark all nodes in `auto-proxy` |
| `sudo vpn-ctl strict` | Enforce fail-closed IPv4 + IPv6 + DNS kill-switch (default) |
| `sudo vpn-ctl fallback` | Allow direct ISP fallback if VPN drops |
| `sudo vpn-ctl direct` | Intentionally stop VPN and switch to direct ISP egress (sends desktop alert) |
| `sudo vpn-ctl proxy` | Disable TUN; expose local HTTP/SOCKS5 mixed proxy on `127.0.0.1:2080` only |
| `sudo vpn-ctl teardown` | Remove dedicated host-vpn firewall chains and revert DNS |
| `sudo vpn-ctl update` | Refresh subscription immediately (preserves manually selected node if still present) |
| `sudo vpn-ctl export-sfa out.json` | Export Android `sing-box` (SFA) compatible configuration |
| `sudo vpn-ctl bootstrap-allow <host>` | Temporarily allow UID 0 HTTPS to subscription host during cold-start |
| `sudo vpn-ctl bootstrap-revoke` | Revoke temporary bootstrap rule |

> **Status dashboard log access:** `install.sh` adds the unprivileged `vpnstatus` user to `systemd-journal` (when present) so `vpn-status-server.py` can read `journalctl -u devinfra-sing-box.service` if `/var/log/devinfra-vpn/sing-box.log` does not exist. Note that `systemd-journal` membership grants read-only access to the full host journal. `uninstall.sh --purge` removes the `vpnstatus` user and group.
> **Subscription refresh cadence:** under `systemd`, `devinfra-vpn-updater.timer` runs `vpn-sub-updater.py --once` every `6h` (edit the timer override to change it); `VPN_REFRESH_INTERVAL` applies only to standalone `--daemon` mode.
> **DNS resolver note:** `sing-box 1.12` has no automatic DNS server failover group, so `dns-remote` and `dns-direct` each use a single DoH endpoint (`1.1.1.1`).

### Password-Protected Emergency Bypass (`pkexec`)
If all VPN nodes go down in `strict` mode, traffic stays strictly blocked to prevent IP leaks and a critical desktop alert appears. To switch intentionally to direct ISP internet after entering your administrator password:

```bash
pkexec /usr/local/lib/devinfra-vpn/vpn-emergency-bypass.sh
```

To re-enable full VPN protection afterwards:

```bash
sudo vpn-ctl strict
```

---

## Coexistence with Docker, Foreign VPNs & System Proxies
- **LAN / Host↔VM SCP scoping (`VPN_ALLOW_LAN=1`, `VPN_LAN_ALLOW_CIDRS`):** by default `VPN_ALLOW_LAN=1` permits RFC1918 + link-local LAN traffic; set `VPN_LAN_ALLOW_CIDRS` (e.g. `192.168.1.0/24,172.21.188.19/32`) to restrict LAN/SSH/SCP exemptions to exact host/VM subnets instead of all RFC1918 ranges.
- **Docker / Podman (`VPN_DOCKER_MODE=auto`):** automatically detects `docker0`, `br-*`, `podman*`, `virbr*`, excludes bridge subnets from TUN hijack (`route_exclude_address`), and routes container egress cleanly through `sing-tun` (`DEVINFRA_FWD` + `MASQUERADE`). If running `developer-infra` container simultaneously, either switch the container to `./vpn-ctl.sh direct` (recommended) or keep double-VPN with container `VPN_MTU=1200`.
- **Tailscale / WireGuard (`VPN_COEXIST_VPN=safe`):** excludes `100.64.0.0/10` automatically when `tailscale*` is detected.
- **Pre-existing system proxy:** internal scripts strip ambient `HTTP_PROXY`/`HTTPS_PROXY` to prevent proxy loops. Set `VPN_UPSTREAM_PROXY=http://...` or `socks5://...` in `/etc/devinfra-vpn/vpn.env` to chain `sing-box` over a corporate proxy.

---

## Uninstall

```bash
sudo ./uninstall.sh          # removes services/chains/binaries, preserves /etc/devinfra-vpn/vpn.env
sudo ./uninstall.sh --purge  # removes everything including configs, state, logs & vpnstatus user
```
