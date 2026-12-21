#!/usr/bin/env bash
# ==============================================================================
# host-vpn — Native Linux Host VPN Installer (D1-D6)
#
# Installs pinned sing-box 1.12.8 (SHA256 verified), distro-agnostic adapters,
# host-safe kill-switch CLI, L7 watchdog, loopback status dashboard (:9099),
# Polkit emergency bypass policy, systemd units (Before=network-pre.target),
# and NetworkManager/systemd-sleep hooks.
#
# Usage:
#   sudo ./install.sh                  # full install & enable systemd autostart
#   sudo ./install.sh --no-enable      # install files without enabling services
#   ./install.sh --dry-run             # run preflight & print install plan only
# ==============================================================================
set -euo pipefail

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"

SING_BOX_VERSION="1.12.8"
SING_BOX_SHA256_AMD64="b41d9ae438a4367e5fd5c4aa36fe040d0c1bfe5f91f96a072eef31f61d46670c"
SING_BOX_SHA256_ARM64="67191d65fbabf2510a1becf865315f7592dd13dfeb07ad990dcb8455975167f5"

ETC_DIR="${HOST_VPN_ETC_DIR:-/etc/devinfra-vpn}"
LIB_DIR="${HOST_VPN_LIB_DIR:-/usr/local/lib/devinfra-vpn}"
BIN_DIR="${HOST_VPN_BIN_DIR:-/usr/local/bin}"
STATE_DIR="${HOST_VPN_STATE_DIR:-/var/lib/devinfra-vpn}"
RUN_DIR="${HOST_VPN_RUN_DIR:-/run/devinfra-vpn}"
LOG_DIR="${HOST_VPN_LOG_DIR:-/var/log/devinfra-vpn}"
SYSTEMD_DIR="${HOST_VPN_SYSTEMD_DIR:-/etc/systemd/system}"
POLKIT_DIR="${HOST_VPN_POLKIT_DIR:-/usr/share/polkit-1/actions}"
NM_HOOK_DIR="${HOST_VPN_NM_HOOK_DIR:-/etc/NetworkManager/dispatcher.d}"
SLEEP_HOOK_DIR="${HOST_VPN_SLEEP_HOOK_DIR:-/usr/lib/systemd/system-sleep}"

DRY_RUN=0
NO_ENABLE=0
SKIP_SINGBOX_DOWNLOAD=0

usage() {
    cat <<EOF
Usage: sudo ./install.sh [OPTIONS]

Options:
  --dry-run                Run preflight & print installation plan without modifying system
  --no-enable              Install binaries/units without enabling or starting systemd services
  --skip-singbox-download  Reuse existing sing-box binary at ${LIB_DIR}/sing-box (offline; skips SHA256/version check)
  -h, --help               Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)               DRY_RUN=1; shift ;;
        --no-enable)             NO_ENABLE=1; shift ;;
        --skip-singbox-download) SKIP_SINGBOX_DOWNLOAD=1; shift ;;
        -h|--help)               usage; exit 0 ;;
        *)                       echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
    esac
done

# shellcheck source=/dev/null
source "${SCRIPT_DIR}/lib/adapters.sh"

echo "=================================================================="
echo "  host-vpn — Native Linux Host VPN Installer (sing-box ${SING_BOX_VERSION})"
echo "=================================================================="

# 1. Preflight checks
if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
    echo "[install] ERROR: Root privileges required. Run: sudo ./install.sh" >&2
    exit 1
fi

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
    x86_64|amd64)  ARCH="amd64"; EXPECTED_SHA="$SING_BOX_SHA256_AMD64" ;;
    aarch64|arm64) ARCH="arm64"; EXPECTED_SHA="$SING_BOX_SHA256_ARM64" ;;
    *)
        echo "[install] ERROR: Unsupported Linux architecture '${ARCH_RAW}' (supported: amd64, arm64)." >&2
        exit 1
        ;;
esac

INIT_BACKEND="$(detect_init_backend)"
DNS_BACKEND="$(detect_dns_backend)"
FW_BACKEND="$(detect_fw_backend || echo none)"
NOTIFY_BACKEND="$(detect_notify_backend)"

echo "[preflight] Architecture     : linux/${ARCH}"
echo "[preflight] InitAdapter      : ${INIT_BACKEND}"
echo "[preflight] DnsAdapter       : ${DNS_BACKEND}"
echo "[preflight] FirewallAdapter  : ${FW_BACKEND}"
echo "[preflight] NotifyAdapter    : ${NOTIFY_BACKEND}"

if [[ ! -c /dev/net/tun ]]; then
    echo "[preflight] WARNING: /dev/net/tun device not found; kernel TUN module (modprobe tun) is required." >&2
fi
if [[ "$FW_BACKEND" == "none" ]]; then
    echo "[preflight] ERROR: Neither iptables-nft, iptables-legacy, nor nftables found." >&2
    [[ "$DRY_RUN" -eq 0 ]] && exit 1
fi

for cmd in python3 curl ip sha256sum tar; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "[preflight] ERROR: Required dependency '${cmd}' not found." >&2
        [[ "$DRY_RUN" -eq 0 ]] && exit 1
    fi
done

[[ -r "${ETC_DIR}/vpn.env" ]] && load_host_vpn_env "${ETC_DIR}/vpn.env" || true
CLASH_PORT="${VPN_CLASH_PORT:-9090}"
STATUS_PORT="${VPN_STATUS_PORT:-9099}"
MIXED_PORT="${VPN_MIXED_PORT:-2080}"
DNS_LISTEN_PORT="${VPN_DNS_LISTEN_PORT:-1053}"

BRIDGES="$(detect_docker_bridges || true)"
FOREIGN_VPNS="$(detect_foreign_vpns || true)"
SYS_PROXIES="$(detect_system_proxies || true)"
PORT_CONFLICTS="$(detect_port_conflicts "$CLASH_PORT" "$STATUS_PORT" "$MIXED_PORT" "$DNS_LISTEN_PORT" || true)"

[[ -n "$BRIDGES" ]] && echo "[preflight] Docker/Podman    : detected ($(echo "$BRIDGES" | tr '\n' ',' | sed 's/,$//'))"
[[ -n "$FOREIGN_VPNS" ]] && echo "[preflight] Foreign VPNs     : detected ($(echo "$FOREIGN_VPNS" | tr '\n' ',' | sed 's/,$//'))"
[[ -n "$SYS_PROXIES" ]] && echo "[preflight] System proxies   : detected (will be sanitized internally; configure VPN_UPSTREAM_PROXY to chain)"
if [[ -n "$PORT_CONFLICTS" ]]; then
    echo "[preflight] WARNING: Loopback port conflicts detected:" >&2
    printf '%s\n' "$PORT_CONFLICTS" | sed 's/^/            /' >&2
    echo "            Override VPN_CLASH_PORT / VPN_STATUS_PORT / VPN_MIXED_PORT / VPN_DNS_LISTEN_PORT in ${ETC_DIR}/vpn.env." >&2
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
    echo ""
    echo "[dry-run] Preflight complete. Planned targets:"
    echo "  - user/group         -> vpnstatus:vpnstatus (nologin)"
    echo "  - directories        -> ${ETC_DIR} (0750), ${LIB_DIR}, ${BIN_DIR}, ${RUN_DIR} (0755), ${LOG_DIR} (0750), ${STATE_DIR} (0700)"
    echo "  - sing-box ${SING_BOX_VERSION} (${ARCH}, sha256=${EXPECTED_SHA:0:12}...) -> ${LIB_DIR}/sing-box"
    echo "  - scripts & adapters -> ${LIB_DIR}/ + symlinks ${BIN_DIR}/{vpn-ctl,vpn-diag}"
    echo "  - config templates   -> ${ETC_DIR}/{vpn.env.example,config.json.example} + ${ETC_DIR}/vpn.env (0600 root:root)"
    echo "  - Polkit policy      -> ${POLKIT_DIR}/io.devinfra.vpn.policy (exec.path=${LIB_DIR}/vpn-emergency-bypass.sh)"
    echo "  - systemd units      -> ${SYSTEMD_DIR}/devinfra-vpn* (init=${INIT_BACKEND})"
    echo "  - roaming/sleep hooks-> ${NM_HOOK_DIR} & ${SLEEP_HOOK_DIR}"
    echo "  - loopback ports     -> clash=${CLASH_PORT} status=${STATUS_PORT} mixed=${MIXED_PORT} dns=${DNS_LISTEN_PORT}"
    exit 0
fi

# 2. Create unprivileged vpnstatus service user & group (read-only status dashboard)
if ! getent group vpnstatus >/dev/null 2>&1; then
    groupadd -r vpnstatus 2>/dev/null || addgroup -S vpnstatus 2>/dev/null || true
fi
if ! id -u vpnstatus >/dev/null 2>&1; then
    useradd -r -g vpnstatus -s /usr/sbin/nologin -d /nonexistent vpnstatus 2>/dev/null \
        || adduser -S -D -H -G vpnstatus -s /sbin/nologin vpnstatus 2>/dev/null || true
fi
# ST-G4: vpn-status-server.py reads `journalctl -u devinfra-sing-box.service` when sing-box.log is absent.
# NOTE: systemd-journal membership grants read-only access to the full host journal until scoped file logging is used.
if getent group systemd-journal >/dev/null 2>&1 && command -v usermod >/dev/null 2>&1; then
    usermod -aG systemd-journal vpnstatus 2>/dev/null || true
fi

# 3. Create FHS directories with least-privilege permissions
LOG_GROUP="root"
getent group vpnstatus >/dev/null 2>&1 && LOG_GROUP="vpnstatus"
install -d -m 0750 -o root -g root "$ETC_DIR"
install -d -m 0755 -o root -g root "$LIB_DIR" "$BIN_DIR" "$RUN_DIR"
install -d -m 0750 -o root -g "$LOG_GROUP" "$LOG_DIR"
install -d -m 0700 -o root -g root "$STATE_DIR"

# 4. Install pinned sing-box 1.12.8 with mandatory SHA256 verification
install_singbox() {
    local target="${LIB_DIR}/sing-box"
    if [[ "$SKIP_SINGBOX_DOWNLOAD" -eq 1 && -x "$target" ]]; then
        echo "[install] WARNING: Reusing existing ${target} (--skip-singbox-download skips SHA256/version check)."
        return 0
    fi
    if [[ -x "$target" ]] && "$target" version 2>/dev/null | grep -Fqx "sing-box version ${SING_BOX_VERSION}"; then
        echo "[install] Pinned sing-box ${SING_BOX_VERSION} already present at ${target}"
        return 0
    fi

    local tmpdir
    tmpdir="$(mktemp -d)"
    trap 'rm -rf "${tmpdir:-}"' RETURN

    local tarball="sing-box-${SING_BOX_VERSION}-linux-${ARCH}.tar.gz"
    local inner="sing-box-${SING_BOX_VERSION}-linux-${ARCH}/sing-box"
    local url="https://github.com/SagerNet/sing-box/releases/download/v${SING_BOX_VERSION}/${tarball}"
    echo "[install] Downloading sing-box ${SING_BOX_VERSION} (${ARCH})..."
    curl --proto '=https' --tlsv1.2 -fsSL --retry 3 --max-time 60 "$url" -o "${tmpdir}/${tarball}"

    echo "[install] Verifying SHA256 checksum..."
    echo "${EXPECTED_SHA}  ${tmpdir}/${tarball}" | sha256sum -c -

    tar -xzf "${tmpdir}/${tarball}" -C "$tmpdir" "$inner"
    install -m 0755 -o root -g root "${tmpdir}/${inner}" "$target"
    echo "[install] Installed sing-box ${SING_BOX_VERSION} (${ARCH}) -> ${target}"
}

install_singbox

# 5. Install library scripts & CLI symlinks
install -m 0755 -o root -g root \
    "${SCRIPT_DIR}/lib/"{adapters.sh,vpn-ctl.sh,vpn-watchdog.sh,vpn-emergency-bypass.sh,vpn-diag.sh,vpn-sub-updater.py,vpn-status-server.py} \
    "${LIB_DIR}/"

ln -sfn "${LIB_DIR}/vpn-ctl.sh" "${BIN_DIR}/vpn-ctl"
ln -sfn "${LIB_DIR}/vpn-diag.sh" "${BIN_DIR}/vpn-diag"

# 6. Install configuration templates (never overwrite existing user vpn.env)
MIGRATED_DNS_PORT=0
install -m 0644 -o root -g root "${SCRIPT_DIR}/config/vpn.env.example" "${ETC_DIR}/vpn.env.example"
install -m 0644 -o root -g root "${SCRIPT_DIR}/config/config.json.example" "${ETC_DIR}/config.json.example"
if [[ ! -f "${ETC_DIR}/vpn.env" ]]; then
    install -m 0600 -o root -g root "${SCRIPT_DIR}/config/vpn.env.example" "${ETC_DIR}/vpn.env"
    echo "[install] Created ${ETC_DIR}/vpn.env (0600 root:root) — add your VPN_SUBSCRIPTION_URL before starting."
else
    chmod 0600 "${ETC_DIR}/vpn.env"
    chown root:root "${ETC_DIR}/vpn.env"
    if grep -qE '^[[:space:]]*VPN_DNS_LISTEN_PORT=["'\'']?5353["'\'']?([[:space:]]*(#.*)?)?$' "${ETC_DIR}/vpn.env"; then
        sed -i -E 's/^[[:space:]]*VPN_DNS_LISTEN_PORT=["'\'']?5353["'\'']?([[:space:]]*(#.*)?)?$/VPN_DNS_LISTEN_PORT=1053/' "${ETC_DIR}/vpn.env"
        MIGRATED_DNS_PORT=1
        echo "[install] Migrated legacy VPN_DNS_LISTEN_PORT=5353 -> 1053 in ${ETC_DIR}/vpn.env (avoids Avahi mDNS conflict)."
    fi
    echo "[install] Preserved existing ${ETC_DIR}/vpn.env (enforced 0600 root:root)."
fi

# 7. Install Polkit policy (render exec.path from $LIB_DIR for custom HOST_VPN_LIB_DIR installs)
if [[ -d "$(dirname "$POLKIT_DIR")" ]]; then
    install -d -m 0755 -o root -g root "$POLKIT_DIR"
    escaped_exec="$(printf '%s' "${LIB_DIR}/vpn-emergency-bypass.sh" | sed 's/[&|\\]/\\&/g')"
    sed "s|/usr/local/lib/devinfra-vpn/vpn-emergency-bypass.sh|${escaped_exec}|g" \
        "${SCRIPT_DIR}/polkit/io.devinfra.vpn.policy" > "${POLKIT_DIR}/io.devinfra.vpn.policy"
    chown root:root "${POLKIT_DIR}/io.devinfra.vpn.policy"
    chmod 0644 "${POLKIT_DIR}/io.devinfra.vpn.policy"
fi

# 8. Install roaming & sleep hooks
if [[ -d "$NM_HOOK_DIR" ]]; then
    install -m 0755 -o root -g root "${SCRIPT_DIR}/hooks/90-devinfra-vpn" "${NM_HOOK_DIR}/90-devinfra-vpn"
fi
if [[ -d "$(dirname "$SLEEP_HOOK_DIR")" ]]; then
    install -d -m 0755 -o root -g root "$SLEEP_HOOK_DIR"
    install -m 0755 -o root -g root "${SCRIPT_DIR}/hooks/devinfra-vpn-sleep" "${SLEEP_HOOK_DIR}/devinfra-vpn-sleep"
fi

# 9. Install & optionally enable systemd units
if [[ "$INIT_BACKEND" == "systemd" && -d "$SYSTEMD_DIR" ]]; then
    install -m 0644 -o root -g root \
        "${SCRIPT_DIR}/systemd/"{devinfra-vpn.target,devinfra-vpn-killswitch.service,devinfra-sing-box.service,devinfra-vpn-updater.service,devinfra-vpn-updater.timer,devinfra-vpn-watchdog.service,devinfra-vpn-status.service} \
        "${SYSTEMD_DIR}/"
    systemctl daemon-reload
    if [[ "$NO_ENABLE" -eq 0 ]]; then
        systemctl enable devinfra-vpn.target devinfra-vpn-killswitch.service devinfra-vpn-updater.timer
        echo "[install] Enabled systemd autostart (devinfra-vpn.target + Before=network-pre.target kill-switch)."
    fi
    if systemctl is-active --quiet devinfra-sing-box.service \
        || { [[ "$MIGRATED_DNS_PORT" -eq 1 ]] && systemctl is-active --quiet devinfra-vpn-killswitch.service; }; then
        echo "[install] Restarting active host-vpn services to apply updated units/scripts..."
        "${BIN_DIR}/vpn-ctl" restart || true
    else
        for u in devinfra-vpn-status.service devinfra-vpn-watchdog.service; do
            systemctl is-active --quiet "$u" && systemctl restart "$u" || true
        done
    fi
else
    echo "[install] Non-systemd init (${INIT_BACKEND}) detected; systemd unit templates left in ${SCRIPT_DIR}/systemd/."
fi

echo ""
echo "Installation complete!"
echo "Next steps:"
echo "  1. Edit subscription URL: sudo nano ${ETC_DIR}/vpn.env"
echo "  2. Start host VPN stack : sudo vpn-ctl start"
echo "  3. Verify full network  : vpn-ctl diag"
echo "  4. Open local dashboard : http://127.0.0.1:${STATUS_PORT}"
