# Security Policy

## Security Model

`ubuntu-vpn` is designed for fail-closed, least-privilege operation on Linux hosts:

- **0ms boot leak protection & fail-closed lifecycle:** `devinfra-vpn-killswitch.service` runs `Before=network-pre.target` (`DefaultDependencies=no`) so strict IPv4/IPv6/DNS rules are armed before networking comes up. Both `devinfra-vpn-killswitch.service` and `devinfra-sing-box.service` declare `OnFailure=devinfra-vpn-killswitch-failclosed.service` (emergency host-safe lockdown keeping traffic rejected inside `DEVINFRA_OUT` / `DEVINFRA_OUT6`; note this fallback unit currently uses `iptables*`/`ip6tables*` only), and no unit runs `ExecStop=teardown` so daemon crashes or stops fail closed.
- **Host-safe firewall isolation (atomic `iptables` & native `nftables`):** never flushes host `OUTPUT` or alters host default policy (`UFW`, `firewalld`, `Docker`, `Tailscale`, `WireGuard` rules remain intact). Manages only dedicated `DEVINFRA_*` chains (applied atomically via `iptables-restore` / `ip6tables-restore`) or an isolated `table inet devinfra_vpn` (`priority filter - 10`).
- **6 hard-blocked cloud/host metadata CIDRs:** the following endpoints are unconditionally rejected strictly **above** `fwmark 0xff`, `bootstrap`, `captive-portal`, LAN, and Tailscale rules in both `iptables`/`ip6tables` and native `nftables` (`output` and `forward` chains), subtracted from `route_exclude_address` (including removing `100.100.100.200/32` from Tailscale `100.64.0.0/10`), and rejected in `sing-box` `route.rules`:
  - `169.254.169.254/32`
  - `169.254.170.2/32`
  - `169.254.169.250/32`
  - `169.254.169.253/32`
  - `fd00:ec2::254/128`
  - `100.100.100.200/32`
- **Hardened `vpnstatus` isolation (`D4`):** the unprivileged `vpnstatus` dashboard user is **never** added to `systemd-journal` (zero `journalctl` calls), **never** reads `clash_secret`, and runs with `NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectSystem=strict`, `ProtectHome=true`, `ReadOnlyPaths=-/run/devinfra-vpn -/var/log/devinfra-vpn`, and `InaccessiblePaths=-/etc/devinfra-vpn -/var/lib/devinfra-vpn`. It reads strictly:
  - `0640 root:vpnstatus` `/run/devinfra-vpn/status-snapshot.json`
  - `0644` `/run/devinfra-vpn/status.env` and `/run/devinfra-vpn/nodes.metrics.json` (plus `ip_reputation_cache.json` / `active_node.json` when synced under `/run/devinfra-vpn/`; `/var/lib/devinfra-vpn` is inaccessible)
  - `0640 root:vpnstatus` `/var/log/devinfra-vpn/sing-box.log`
- **Strict secret & config isolation:** `/etc/devinfra-vpn/vpn.env` and `/etc/devinfra-vpn/subscriptions.conf` must be regular non-symlink files owned by `root:root` with mode `0600`, parsed against a strict `VPN_*` allowlist (never shell-sourced). Diagnostic bundles from `vpn-ctl diag` are scrubbed by a two-layer structural + regex redactor and written atomically with `O_NOFOLLOW` and mode `0600` to timestamped `diag-YYYYMMDD-HHMMSS/diag-report.txt` (passing `--out <path>` never alters parent directory ownership or mode; note commit `4627ef1` still updates a `diag/latest` symlink).
- **IPv6 & metadata-leak defaults (`D1`/`D2`):**
  - `VPN_IPV6_MODE=block` (default) enforces `dns.strategy = "ipv4_only"`, `ip_version: 6 -> reject` in `sing-box`, and kernel IPv6 REJECT rules to eliminate IPv6 leaks.
  - `VPN_PROBE_NODES=0` (default) disables direct `SO_MARK=255` pre-probing of subscription endpoints before `sing-box` starts, preventing direct ISP/DPI metadata exposure.
  - `VPN_ALLOW_INSECURE=0` rejects unpinned `allowInsecure: true` nodes (pinned-TLS compatibility applies only to Xray/Happ nodes carrying a real non-empty certificate pin); `VPN_ALLOW_HTTP_SUB=0` keeps subscription fetches HTTPS-only by default.
  - `vpn-ctl captive-portal` is strictly time-bounded (`<= 600s`), auto-reaped by `vpn-watchdog.sh` on expiration/skew/malformed/orphaned rules (owner PID is logged for audit only, not liveness-checked), and keeps all 6 IMDS CIDRs hard-blocked above captive-portal rules.
- **2-step HWID isolation (Red Line #5):** `VPN_SUB_SEND_HWID=auto` fetches plain `https://` URLs without `x-hwid` on step 1, and retries step 2 with `Happ/...` + `x-hwid` + `Linux-Desktop` only on Happ/HWID challenge, UA rejection, or 0 valid nodes. `happ://...` links start at step 2; `nekobox` profiles **never** receive `x-hwid` (even if `hwid=on` is configured), and cross-domain HTTP redirects strip device headers.
- **Tunnel-only `socks5h` GeoIP probes (`locale_sync` & `consistency`):** `locale_sync.py` and `scripts/check-browser-consistency.sh` enforce HTTPS-only GeoIP URLs, reject private/loopback/link-local/metadata SSRF targets, strip ambient proxy environment variables, refuse execution in `direct` mode, and query strictly via `curl -4 --proxy socks5h://127.0.0.1:${VPN_MIXED_PORT}` (zero direct GeoIP leaks). `locale_sync.orig.json` is written once with `0600` + `O_NOFOLLOW`.
- **Loopback-only control plane:** Clash API (`127.0.0.1:9090`), status dashboard (`127.0.0.1:9099`, with `Host`/`Origin`/`Sec-Fetch-Site` CSRF/DNS-rebinding guards), mixed proxy (`127.0.0.1:2080`), and DNS inbound (`127.0.0.1:1053`) bind strictly to `127.0.0.1`.
- **Pinned binary integrity:** `install.sh` verifies SHA256 checksums for pinned `sing-box 1.12.8` (`amd64` / `arm64`) before installation and snapshots/rolls back on failed upgrades.
- **Password-protected emergency bypass:** `pkexec /usr/local/lib/devinfra-vpn/vpn-emergency-bypass.sh` requires `auth_admin` via Polkit, strips caller-controlled environment overrides (`LD_PRELOAD`, `BASH_ENV`, `VPN_CTL_BIN`, test flags), enforces `EUID == 0` unconditionally, and ignores all caller arguments.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories at:
`https://github.com/Macsik121/ubuntu-vpn/security/advisories/new`

Do **not** include personal subscription URLs, Clash secrets, or private keys in public issues.
