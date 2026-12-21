#!/usr/bin/env bash
# ==============================================================================
# host-vpn — Native Linux Host VPN Installer (D1-D6)
#
# Installs pinned sing-box 1.12.8 (SHA256 verified), distro-agnostic adapters,
# host-safe kill-switch CLI, L7 watchdog, loopback status dashboard (:9099),
# Polkit emergency bypass policy, templated systemd units, and roaming/sleep
# hooks. Refuses nftables-only and non-systemd hosts in Phase 1 (D3).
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

ETC_DIR="${HOST_VPN_ETC_DIR:-/etc/host-vpn}"
LIB_DIR="${HOST_VPN_LIB_DIR:-/usr/local/lib/host-vpn}"
BIN_DIR="${HOST_VPN_BIN_DIR:-/usr/local/bin}"
STATE_DIR="${HOST_VPN_STATE_DIR:-/var/lib/host-vpn}"
RUN_DIR="${HOST_VPN_RUN_DIR:-/run/host-vpn}"
LOG_DIR="${HOST_VPN_LOG_DIR:-/var/log/host-vpn}"
SYSTEMD_DIR="${HOST_VPN_SYSTEMD_DIR:-/etc/systemd/system}"
POLKIT_DIR="${HOST_VPN_POLKIT_DIR:-/usr/share/polkit-1/actions}"
NM_HOOK_DIR="${HOST_VPN_NM_HOOK_DIR:-/etc/NetworkManager/dispatcher.d}"
SLEEP_HOOK_DIR="${HOST_VPN_SLEEP_HOOK_DIR:-/usr/lib/systemd/system-sleep}"

DRY_RUN=0
NO_ENABLE=0
SKIP_SINGBOX_DOWNLOAD=0

_CLEANUP_PATHS=()
_cleanup_on_exit() {
    local p
    for p in "${_CLEANUP_PATHS[@]}"; do
        [[ -n "$p" ]] && rm -rf "$p" 2>/dev/null || true
    done
}
trap _cleanup_on_exit EXIT

usage() {
    cat <<EOF
Usage: sudo ./install.sh [OPTIONS]

Options:
  --dry-run                Run preflight & print installation plan without modifying system
  --no-enable              Install binaries/units without enabling or starting systemd services
  --skip-singbox-download  Reuse existing executable at ${LIB_DIR}/sing-box (never downloads; fails if absent; skips SHA256/version check)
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

# 1. Preflight checks (D3: honest fail-closed refusal for unsupported backends)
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

PREFLIGHT_FAIL=0
if [[ ! -c /dev/net/tun ]]; then
    echo "[preflight] WARNING: /dev/net/tun device not found; kernel TUN module (modprobe tun) is required." >&2
fi

if [[ "$INIT_BACKEND" != "systemd" ]]; then
    echo "[preflight] ERROR: Non-systemd init backend '${INIT_BACKEND}' is not yet supported. Native openrc/runit/supervisor support lands in Phase 2 (D3); refusing fail-open installation." >&2
    PREFLIGHT_FAIL=1
fi

MATCH_IP6T=""
case "$FW_BACKEND" in
    iptables-nft)    MATCH_IP6T="ip6tables-nft" ;;
    iptables-legacy) MATCH_IP6T="ip6tables-legacy" ;;
    iptables)        MATCH_IP6T="ip6tables" ;;
    nftables|nftables-only)
        echo "[preflight] ERROR: nftables-only host detected (no iptables/ip6tables backend selected). Native nftables support lands in Phase 2 (D3); refusing fail-open installation." >&2
        PREFLIGHT_FAIL=1
        ;;
    none|*)
        echo "[preflight] ERROR: No supported iptables/ip6tables backend found (native nftables support lands in Phase 2, D3)." >&2
        PREFLIGHT_FAIL=1
        ;;
esac

if [[ -n "$MATCH_IP6T" ]]; then
    if ! command -v "$FW_BACKEND" >/dev/null 2>&1; then
        echo "[preflight] ERROR: Selected firewall binary '${FW_BACKEND}' not found (native nftables support lands in Phase 2, D3)." >&2
        PREFLIGHT_FAIL=1
    elif ! command -v "$MATCH_IP6T" >/dev/null 2>&1; then
        echo "[preflight] ERROR: Matching IPv6 firewall binary '${MATCH_IP6T}' not found; required for fail-closed IPv6 kill-switch (D2)." >&2
        PREFLIGHT_FAIL=1
    fi
fi

for cmd in python3 curl ip sha256sum tar; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "[preflight] ERROR: Required dependency '${cmd}' not found." >&2
        PREFLIGHT_FAIL=1
    fi
done

if [[ "$PREFLIGHT_FAIL" -ne 0 && "$DRY_RUN" -eq 0 ]]; then
    exit 1
fi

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
    echo "[dry-run] Preflight complete (would_fail=${PREFLIGHT_FAIL}). Planned targets:"
    echo "  - user/group         -> vpnstatus:vpnstatus (nologin; strictly isolated from host journal)"
    echo "  - directories        -> ${ETC_DIR} (0750), ${LIB_DIR}, ${BIN_DIR}, ${RUN_DIR} (0755), ${LOG_DIR} (0750 root:vpnstatus), ${STATE_DIR} (0700)"
    echo "  - log file           -> ${LOG_DIR}/sing-box.log (0640 root:vpnstatus)"
    echo "  - sing-box ${SING_BOX_VERSION} (${ARCH}, sha256=${EXPECTED_SHA:0:12}...) -> ${LIB_DIR}/sing-box"
    echo "  - scripts & adapters -> ${LIB_DIR}/ + symlinks ${BIN_DIR}/{vpn-ctl,vpn-diag}"
    echo "  - config templates   -> ${ETC_DIR}/{vpn.env.example,config.json.example} + ${ETC_DIR}/vpn.env (0600 root:root)"
    echo "  - Polkit policy      -> ${POLKIT_DIR}/io.hostvpn.vpn.policy (exec.path=${LIB_DIR}/vpn-emergency-bypass.sh)"
    echo "  - systemd units      -> ${SYSTEMD_DIR}/host-vpn* (templated paths, init=${INIT_BACKEND})"
    echo "  - roaming/sleep hooks-> ${NM_HOOK_DIR} & ${SLEEP_HOOK_DIR}"
    echo "  - loopback ports     -> clash=${CLASH_PORT} status=${STATUS_PORT} mixed=${MIXED_PORT} dns=${DNS_LISTEN_PORT}"
    exit 0
fi

_sed_escape() { printf '%s' "$1" | sed 's/[&|\\]/\\&/g'; }

_install_templated_file() {
    local src="$1" dst="$2" mode="$3" dst_dir tmp
    dst_dir="$(dirname "$dst")"
    tmp="$(mktemp "${dst_dir}/.$(basename "$dst").XXXXXX")"
    _CLEANUP_PATHS+=("$tmp")
    local esc_lib esc_bin esc_etc esc_state esc_run esc_log
    esc_lib="$(_sed_escape "$LIB_DIR")"
    esc_bin="$(_sed_escape "$BIN_DIR")"
    esc_etc="$(_sed_escape "$ETC_DIR")"
    esc_state="$(_sed_escape "$STATE_DIR")"
    esc_run="$(_sed_escape "$RUN_DIR")"
    esc_log="$(_sed_escape "$LOG_DIR")"
    sed \
        -e "s|/usr/local/lib/host-vpn|${esc_lib}|g" \
        -e "s|/usr/local/bin|${esc_bin}|g" \
        -e "s|/etc/host-vpn|${esc_etc}|g" \
        -e "s|/var/lib/host-vpn|${esc_state}|g" \
        -e "s|/run/host-vpn|${esc_run}|g" \
        -e "s|/var/log/host-vpn|${esc_log}|g" \
        "$src" > "$tmp"
    chown root:root "$tmp"
    chmod "$mode" "$tmp"
    mv -f "$tmp" "$dst"
}

# 2. Create unprivileged vpnstatus service user & group (D4: strictly NO host journal group membership)
if ! getent group vpnstatus >/dev/null 2>&1; then
    if command -v groupadd >/dev/null 2>&1; then
        groupadd -r vpnstatus
    elif command -v addgroup >/dev/null 2>&1; then
        addgroup -S vpnstatus
    else
        echo "[install] ERROR: Neither groupadd nor addgroup available to create vpnstatus group." >&2
        exit 1
    fi
fi
if ! id -u vpnstatus >/dev/null 2>&1; then
    if command -v useradd >/dev/null 2>&1; then
        useradd -r -g vpnstatus -s /usr/sbin/nologin -d /nonexistent vpnstatus
    elif command -v adduser >/dev/null 2>&1; then
        adduser -S -D -H -G vpnstatus -s /sbin/nologin vpnstatus
    else
        echo "[install] ERROR: Neither useradd nor adduser available to create vpnstatus user." >&2
        exit 1
    fi
fi

# 3. Create FHS directories & scoped sing-box log file (D4: 0640 root:vpnstatus)
install -d -m 0750 -o root -g root "$ETC_DIR"
install -d -m 0755 -o root -g root "$LIB_DIR" "$BIN_DIR" "$RUN_DIR"
install -d -m 0750 -o root -g vpnstatus "$LOG_DIR"
install -d -m 0700 -o root -g root "$STATE_DIR"

if [[ ! -e "${LOG_DIR}/sing-box.log" ]]; then
    install -m 0640 -o root -g vpnstatus /dev/null "${LOG_DIR}/sing-box.log"
else
    chown root:vpnstatus "${LOG_DIR}/sing-box.log"
    chmod 0640 "${LOG_DIR}/sing-box.log"
fi

# 4. Install pinned sing-box 1.12.8 with mandatory SHA256 verification (incl. reinstall verification)
install_singbox() {
    local target="${LIB_DIR}/sing-box"
    local bin_sha_file="${STATE_DIR}/sing-box.sha256"
    local tarball_sha_file="${STATE_DIR}/sing-box.tarball.sha256"

    if [[ "$SKIP_SINGBOX_DOWNLOAD" -eq 1 ]]; then
        if [[ ! -x "$target" ]]; then
            echo "[install] ERROR: --skip-singbox-download specified, but ${target} is missing or not executable (refusing to download)." >&2
            exit 1
        fi
        echo "[install] WARNING: Reusing existing ${target} (--skip-singbox-download skips download and SHA256/version check)."
        return 0
    fi

    if [[ -x "$target" && -r "$bin_sha_file" && -r "$tarball_sha_file" ]]; then
        local recorded_tar_sha
        recorded_tar_sha="$(tr -d '[:space:]' < "$tarball_sha_file" 2>/dev/null || true)"
        if [[ "$recorded_tar_sha" == "$EXPECTED_SHA" ]] && sha256sum -c "$bin_sha_file" >/dev/null 2>&1; then
            if "$target" version 2>/dev/null | grep -Fqx "sing-box version ${SING_BOX_VERSION}"; then
                echo "[install] Verified pinned sing-box ${SING_BOX_VERSION} already present at ${target} (SHA256 OK)"
                return 0
            fi
        fi
        echo "[install] WARNING: Existing ${target} failed SHA256/version verification; re-downloading pinned release..." >&2
    elif [[ -x "$target" ]]; then
        echo "[install] WARNING: No recorded SHA256 manifest for existing ${target}; re-downloading pinned release to verify integrity..." >&2
    fi

    local tmpdir bin_tmp actual_bin_sha sha_tmp tar_tmp
    tmpdir="$(mktemp -d)"
    _CLEANUP_PATHS+=("$tmpdir")

    local tarball="sing-box-${SING_BOX_VERSION}-linux-${ARCH}.tar.gz"
    local inner="sing-box-${SING_BOX_VERSION}-linux-${ARCH}/sing-box"
    local url="https://github.com/SagerNet/sing-box/releases/download/v${SING_BOX_VERSION}/${tarball}"
    echo "[install] Downloading sing-box ${SING_BOX_VERSION} (${ARCH})..."
    curl --proto '=https' --tlsv1.2 -fsSL --retry 3 --max-time 60 "$url" -o "${tmpdir}/${tarball}"

    echo "[install] Verifying tarball SHA256 checksum..."
    echo "${EXPECTED_SHA}  ${tmpdir}/${tarball}" | sha256sum -c -

    tar -xzf "${tmpdir}/${tarball}" -C "$tmpdir" "$inner"
    bin_tmp="$(mktemp "${LIB_DIR}/.sing-box.XXXXXX")"
    _CLEANUP_PATHS+=("$bin_tmp")
    install -m 0755 -o root -g root "${tmpdir}/${inner}" "$bin_tmp"
    mv -f "$bin_tmp" "$target"

    actual_bin_sha="$(sha256sum "$target" | awk '{print $1}')"
    sha_tmp="$(mktemp "${STATE_DIR}/.sing-box.sha256.XXXXXX")"
    _CLEANUP_PATHS+=("$sha_tmp")
    printf '%s  %s\n' "$actual_bin_sha" "$target" > "$sha_tmp"
    chown root:root "$sha_tmp"
    chmod 0600 "$sha_tmp"
    mv -f "$sha_tmp" "$bin_sha_file"

    tar_tmp="$(mktemp "${STATE_DIR}/.sing-box.tarball.sha256.XXXXXX")"
    _CLEANUP_PATHS+=("$tar_tmp")
    printf '%s\n' "$EXPECTED_SHA" > "$tar_tmp"
    chown root:root "$tar_tmp"
    chmod 0600 "$tar_tmp"
    mv -f "$tar_tmp" "$tarball_sha_file"

    rm -rf "$tmpdir"
    echo "[install] Installed sing-box ${SING_BOX_VERSION} (${ARCH}) -> ${target} (sha256=${actual_bin_sha:0:12}...)"
}

install_singbox

# 5. Install library scripts & CLI symlinks (template ETC_DIR into emergency bypass helper)
install -m 0755 -o root -g root \
    "${SCRIPT_DIR}/lib/"{adapters.sh,vpn-ctl.sh,vpn-watchdog.sh,vpn-diag.sh,vpn-sub-updater.py,vpn-status-server.py} \
    "${LIB_DIR}/"
_install_templated_file "${SCRIPT_DIR}/lib/vpn-emergency-bypass.sh" "${LIB_DIR}/vpn-emergency-bypass.sh" 0755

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

# 7. Install Polkit policy atomically (render exec.path from $LIB_DIR)
if [[ -d "$(dirname "$POLKIT_DIR")" ]]; then
    install -d -m 0755 -o root -g root "$POLKIT_DIR"
    _install_templated_file "${SCRIPT_DIR}/polkit/io.hostvpn.vpn.policy" "${POLKIT_DIR}/io.hostvpn.vpn.policy" 0644
fi

# 8. Install roaming & sleep hooks
if [[ -d "$NM_HOOK_DIR" ]]; then
    install -m 0755 -o root -g root "${SCRIPT_DIR}/hooks/90-host-vpn" "${NM_HOOK_DIR}/90-host-vpn"
fi
if [[ -d "$(dirname "$SLEEP_HOOK_DIR")" ]]; then
    install -d -m 0755 -o root -g root "$SLEEP_HOOK_DIR"
    install -m 0755 -o root -g root "${SCRIPT_DIR}/hooks/host-vpn-sleep" "${SLEEP_HOOK_DIR}/host-vpn-sleep"
fi

# 9. Install templated systemd units & optionally enable autostart
SYSTEMD_UNITS=(
    host-vpn.target
    host-vpn-killswitch.service
    host-vpn-killswitch-failclosed.service
    host-vpn-sing-box.service
    host-vpn-updater.service
    host-vpn-updater.timer
    host-vpn-watchdog.service
    host-vpn-status.service
)
if [[ "$INIT_BACKEND" == "systemd" && -d "$SYSTEMD_DIR" ]]; then
    for unit in "${SYSTEMD_UNITS[@]}"; do
        _install_templated_file "${SCRIPT_DIR}/systemd/${unit}" "${SYSTEMD_DIR}/${unit}" 0644
    done
    systemctl daemon-reload
    if [[ "$NO_ENABLE" -eq 0 ]]; then
        systemctl enable host-vpn.target host-vpn-killswitch.service host-vpn-updater.timer
        echo "[install] Enabled systemd autostart (host-vpn.target + Before=network-pre.target kill-switch)."
    fi
    if systemctl is-active --quiet host-vpn-sing-box.service \
        || { [[ "$MIGRATED_DNS_PORT" -eq 1 ]] && systemctl is-active --quiet host-vpn-killswitch.service; }; then
        echo "[install] Restarting active host-vpn services to apply updated units/scripts..."
        "${BIN_DIR}/vpn-ctl" restart
    else
        for u in host-vpn-status.service host-vpn-watchdog.service; do
            if systemctl is-active --quiet "$u"; then
                systemctl restart "$u"
            fi
        done
    fi
else
    echo "[install] ERROR: systemd directory '${SYSTEMD_DIR}' unavailable." >&2
    exit 1
fi

echo ""
echo "Installation complete!"
echo "Next steps:"
echo "  1. Edit subscription URL: sudo nano ${ETC_DIR}/vpn.env"
echo "  2. Start host VPN stack : sudo vpn-ctl start"
echo "  3. Verify full network  : sudo vpn-ctl diag"
echo "  4. Open local dashboard : http://127.0.0.1:${STATUS_PORT}"
