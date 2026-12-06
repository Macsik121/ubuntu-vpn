# Security Policy

## Security Model

`ubuntu-vpn` is designed for fail-closed, least-privilege operation on Linux hosts:

- **0ms boot leak protection:** `devinfra-vpn-killswitch.service` runs `Before=network-pre.target` (`DefaultDependencies=no`) so strict IPv4/IPv6/DNS rules are armed before networking comes up.
- **Host-safe firewall isolation:** Never flushes host `OUTPUT` or alters host default policy (`UFW`, `firewalld`, `Docker`, `Tailscale`, `WireGuard` rules remain intact). Manages only dedicated `DEVINFRA_*` chains.
- **Strict secret isolation:** `/etc/devinfra-vpn/vpn.env` is enforced `0600 root:root` and parsed with a strict `VPN_*` allowlist (never sourced with shell evaluation). The unprivileged `vpnstatus` dashboard user reads only non-secret `/run/devinfra-vpn/status.env` and `0640 root:vpnstatus` `/run/devinfra-vpn/clash_secret`.
- **Loopback-only control plane:** Clash API (`127.0.0.1:9090`), status dashboard (`127.0.0.1:9099`), mixed proxy (`127.0.0.1:2080`), and DNS inbound (`127.0.0.1:1053`) bind strictly to `127.0.0.1`.
- **Pinned binary integrity:** `install.sh` verifies SHA256 checksums for pinned `sing-box 1.12.8` (`amd64` / `arm64`) before installation.
- **Password-protected emergency bypass:** `pkexec /usr/local/lib/devinfra-vpn/vpn-emergency-bypass.sh` requires `auth_admin` via Polkit and ignores all caller arguments.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories at:
`https://github.com/Macsik121/ubuntu-vpn/security/advisories/new`

Do **not** include personal subscription URLs, Clash secrets, or private keys in public issues.
