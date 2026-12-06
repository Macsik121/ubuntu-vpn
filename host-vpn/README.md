# `host-vpn` — Native Linux Host VPN Stack (`sing-box 1.12.8`)

Standalone, distro-agnostic Linux host VPN package extracted from `developer-infra`.
Routes **all host traffic** through `sing-box` (`stack: "mixed"`) as a native `systemd` service with **0ms boot leak window** (`Before=network-pre.target`), host-safe kill-switch (never flushes host UFW/firewalld/Docker chains), transparent leak-free DNS, Polkit password-protected emergency bypass, loopback status dashboard (`127.0.0.1:9099`), and a 7-step sequential network diagnostic suite.

---

## Directory Layout

```text
host-vpn/
├── install.sh                       # Preflight + pinned sing-box 1.12.8 (SHA256) + systemd/hooks/Polkit installer
├── uninstall.sh                     # Clean teardown (preserves host UFW/Docker; --purge deletes /etc/devinfra-vpn)
├── config/
│   ├── vpn.env.example              # Host configuration template -> /etc/devinfra-vpn/vpn.env (0600 root:root)
│   └── config.json.example          # Static sing-box 1.12 fallback config (stack=mixed, dns-in :1053)
├── lib/
│   ├── adapters.sh                  # 4 pluggable OS adapters (Init, Dns, Firewall, Notify) + coexistence detectors
│   ├── vpn-sub-updater.py           # Dynamic VLESS/Hysteria2 subscription parser, prober, roaming auto-healer, SFA export
│   ├── vpn-ctl.sh                   # Control CLI & host-safe dedicated-chain kill-switch
│   ├── vpn-watchdog.sh              # L7 HTTPS watchdog, auto-failover to auto-proxy, rate-limited desktop alerts
│   ├── vpn-emergency-bypass.sh      # Fixed-action Polkit pkexec emergency bypass helper
│   ├── vpn-status-server.py         # Unprivileged read-only status dashboard on 127.0.0.1:9099 (ipinfo.io/json)
│   └── vpn-diag.sh                  # Sequential 7-step network diagnostic script (ping, dig, ipinfo.io/json, leaks)
├── polkit/
│   └── io.devinfra.vpn.policy       # Strict auth_admin Polkit policy for pkexec emergency bypass
├── systemd/
│   ├── devinfra-vpn.target          # Umbrella stack target
│   ├── devinfra-vpn-killswitch.service # Before=network-pre.target (0ms boot leak window)
│   ├── devinfra-sing-box.service    # sing-box 1.12.8 service with cold-start updater hook
│   ├── devinfra-vpn-updater.service/.timer # Periodic 6h subscription refresh
│   ├── devinfra-vpn-watchdog.service # L7 watchdog daemon
│   └── devinfra-vpn-status.service  # Hardened unprivileged (vpnstatus) loopback dashboard
└── hooks/
    ├── 90-devinfra-vpn              # NetworkManager dispatcher hook (Wi-Fi roaming & DHCP healing)
    └── devinfra-vpn-sleep           # systemd-sleep hook (clean recovery after suspend/hibernate)
```

---

## Quick Start (Ubuntu / Debian / Fedora / Arch)

```bash
cd host-vpn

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
| `vpn-ctl diag` | Sequential 7-step diagnostics (`ping -c 4`, `dig`, `curl https://ipinfo.io/json`, IPv6/DNS leak, routes, Docker, MTU) |
| `sudo vpn-ctl list` | List all probed VPN nodes with measured latency |
| `sudo vpn-ctl select <num\|tag>` | Switch active server cleanly (auto-rolls back if the new node fails live L7 HTTPS check) |
| `sudo vpn-ctl auto` | Return selector to automatic fastest-node `auto-proxy` |
| `sudo vpn-ctl strict` | Enforce fail-closed IPv4 + IPv6 + DNS kill-switch (default) |
| `sudo vpn-ctl direct` | Intentionally stop VPN and switch to direct ISP egress (sends desktop alert) |
| `sudo vpn-ctl proxy` | Disable TUN; expose local HTTP/SOCKS5 mixed proxy on `127.0.0.1:2080` only |
| `sudo vpn-ctl update` | Refresh subscription immediately (preserves manually selected node if still present) |
| `sudo vpn-ctl export-sfa out.json` | Export Android `sing-box` (SFA) compatible configuration |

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
- **Docker / Podman (`VPN_DOCKER_MODE=auto`):** automatically detects `docker0`, `br-*`, `podman*`, `virbr*`, excludes bridge subnets from TUN hijack (`route_exclude_address`), and routes container egress cleanly through `sing-tun` (`DEVINFRA_FWD` + `MASQUERADE`). If running `developer-infra` container simultaneously, either switch the container to `./vpn-ctl.sh direct` (recommended) or keep double-VPN with container `VPN_MTU=1200`.
- **Tailscale / WireGuard (`VPN_COEXIST_VPN=safe`):** excludes `100.64.0.0/10` automatically when `tailscale*` is detected.
- **Pre-existing system proxy:** internal scripts strip ambient `HTTP_PROXY`/`HTTPS_PROXY` to prevent proxy loops. Set `VPN_UPSTREAM_PROXY=http://...` or `socks5://...` in `/etc/devinfra-vpn/vpn.env` to chain `sing-box` over a corporate proxy.

---

## Uninstall

```bash
sudo ./uninstall.sh          # removes services/chains/binaries, preserves /etc/devinfra-vpn/vpn.env
sudo ./uninstall.sh --purge  # removes everything including configs & state
```
