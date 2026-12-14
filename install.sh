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
SINGBOX_TARBALL="${VPN_SINGBOX_TARBALL:-}"
SINGBOX_URL="${VPN_SINGBOX_URL:-}"
SINGBOX_PROXY="${VPN_INSTALL_PROXY:-}"

usage() {
    cat <<EOF
Usage: sudo ./install.sh [OPTIONS]

Options:
  --dry-run                  Run preflight & print installation plan without modifying system
  --no-enable                Install binaries/units without enabling or starting systemd services
  --skip-singbox-download    Reuse existing sing-box binary at ${LIB_DIR}/sing-box (offline install)
  --singbox-tarball <path>   Install sing-box from a local .tar.gz file (SHA256 verified)
  --singbox-url <url>        Download sing-box tarball from a custom URL/mirror (SHA256 verified)
  --proxy <url>              Use an HTTP/SOCKS5 proxy for the sing-box download (e.g. socks5h://127.0.0.1:2080)
  -h, --help                 Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)               DRY_RUN=1; shift ;;
        --no-enable)             NO_ENABLE=1; shift ;;
        --skip-singbox-download) SKIP_SINGBOX_DOWNLOAD=1; shift ;;
        --singbox-tarball)       SINGBOX_TARBALL="${2:?--singbox-tarball requires a path}"; shift 2 ;;
        --singbox-url)           SINGBOX_URL="${2:?--singbox-url requires a URL}"; shift 2 ;;
        --proxy)                 SINGBOX_PROXY="${2:?--proxy requires a proxy URL}"; shift 2 ;;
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
ALLOW_STAGE_NONROOT=0
if [[ "${VPN_INSTALL_ALLOW_NONROOT:-0}" == "1" && "$LIB_DIR" != "/usr/local/lib/devinfra-vpn" && "$ETC_DIR" != "/etc/devinfra-vpn" ]]; then
    ALLOW_STAGE_NONROOT=1
fi
if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 && "$ALLOW_STAGE_NONROOT" -ne 1 ]]; then
    echo "[install] ERROR: Root privileges required. Run: sudo ./install.sh" >&2
    exit 1
fi
OWNER_ARGS=()
if [[ "$(id -u)" -eq 0 ]]; then
    OWNER_ARGS=(-o root -g root)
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

for cmd in python3 curl ip; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "[preflight] ERROR: Required dependency '${cmd}' not found." >&2
        [[ "$DRY_RUN" -eq 0 ]] && exit 1
    fi
done

BRIDGES="$(detect_docker_bridges || true)"
FOREIGN_VPNS="$(detect_foreign_vpns || true)"
SYS_PROXIES="$(detect_system_proxies || true)"
PORT_CONFLICTS="$(detect_port_conflicts 9090 9099 2080 1053 || true)"

[[ -n "$BRIDGES" ]] && echo "[preflight] Docker/Podman    : detected ($(echo "$BRIDGES" | tr '\n' ',' | sed 's/,$//'))"
[[ -n "$FOREIGN_VPNS" ]] && echo "[preflight] Foreign VPNs     : detected ($(echo "$FOREIGN_VPNS" | tr '\n' ',' | sed 's/,$//'))"
[[ -n "$SYS_PROXIES" ]] && echo "[preflight] System proxies   : detected (will be sanitized internally; configure VPN_UPSTREAM_PROXY to chain)"
if [[ -n "$PORT_CONFLICTS" ]]; then
    echo "[preflight] WARNING: Loopback port conflicts detected:" >&2
    printf '            %s\n' $PORT_CONFLICTS >&2
    echo "            Override VPN_CLASH_PORT / VPN_STATUS_PORT / VPN_MIXED_PORT / VPN_DNS_LISTEN_PORT in ${ETC_DIR}/vpn.env." >&2
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
    echo ""
    echo "[dry-run] Preflight complete. Planned targets:"
    echo "  - sing-box ${SING_BOX_VERSION} (${ARCH}, sha256=${EXPECTED_SHA:0:12}...) -> ${LIB_DIR}/sing-box"
    echo "  - scripts, adapters & ubuntu_vpn package -> ${LIB_DIR}/ + symlink ${BIN_DIR}/vpn-ctl"
    echo "  - config template    -> ${ETC_DIR}/vpn.env (0600 root:root)"
    echo "  - Polkit policy      -> ${POLKIT_DIR}/io.devinfra.vpn.policy"
    echo "  - systemd units      -> ${SYSTEMD_DIR}/devinfra-vpn* (init=${INIT_BACKEND})"
    echo "  - roaming/sleep hooks-> ${NM_HOOK_DIR} & ${SLEEP_HOOK_DIR}"
    exit 0
fi

# 2. Create unprivileged vpnstatus service user (read-only status dashboard)
if [[ "$(id -u)" -eq 0 ]]; then
    if ! id -u vpnstatus >/dev/null 2>&1; then
        useradd -r -s /usr/sbin/nologin -d /nonexistent vpnstatus 2>/dev/null \
            || adduser -S -D -H -s /sbin/nologin vpnstatus 2>/dev/null || true
    fi
    # ST-G4: grant read-only journal access to vpnstatus if systemd-journal group exists
    if getent group systemd-journal >/dev/null 2>&1 && command -v usermod >/dev/null 2>&1; then
        usermod -aG systemd-journal vpnstatus 2>/dev/null || true
    fi
fi

# 3. Create FHS directories with least-privilege permissions
install -d -m 0750 "$ETC_DIR"
install -d -m 0755 "$LIB_DIR" "$BIN_DIR" "$RUN_DIR" "$LOG_DIR"
install -d -m 0700 "$STATE_DIR"

# 4. Install pinned sing-box 1.12.8 with mandatory SHA256 verification
install_singbox() {
    local target="${LIB_DIR}/sing-box"
    if [[ "$SKIP_SINGBOX_DOWNLOAD" -eq 1 && -x "$target" ]]; then
        echo "[install] Reusing existing sing-box binary at ${target}"
        return 0
    fi
    if [[ -z "$SINGBOX_TARBALL" && -x "$target" ]] && "$target" version 2>/dev/null | grep -q "${SING_BOX_VERSION}"; then
        echo "[install] Pinned sing-box ${SING_BOX_VERSION} already present at ${target}"
        return 0
    fi

    local tmpdir
    tmpdir="$(mktemp -d)"
    trap 'rm -rf "${tmpdir:-}"' RETURN

    local tarball="sing-box-${SING_BOX_VERSION}-linux-${ARCH}.tar.gz"
    local archive_path="${tmpdir}/${tarball}"
    local default_url="https://github.com/SagerNet/sing-box/releases/download/v${SING_BOX_VERSION}/${tarball}"
    local url="${SINGBOX_URL:-$default_url}"

    if [[ -n "$SINGBOX_TARBALL" ]]; then
        if [[ ! -f "$SINGBOX_TARBALL" ]]; then
            echo "[install] ERROR: Local sing-box tarball not found: ${SINGBOX_TARBALL}" >&2
            return 1
        fi
        echo "[install] Using local sing-box tarball: ${SINGBOX_TARBALL}"
        cp "$SINGBOX_TARBALL" "$archive_path"
    else
        echo "[install] Downloading sing-box ${SING_BOX_VERSION} (${ARCH}) from ${url}..."
        local -a curl_args=(
            -fL
            --connect-timeout 15
            --speed-time 30
            --speed-limit 1024
            -C -
            -o "$archive_path"
        )
        if [[ -t 2 ]]; then
            curl_args+=(--progress-bar)
        else
            curl_args+=(-sS)
        fi
        if [[ -n "$SINGBOX_PROXY" ]]; then
            curl_args+=(--proxy "$SINGBOX_PROXY")
        fi

        local attempt=1
        local max_attempts=6
        local downloaded=0
        while [[ "$attempt" -le "$max_attempts" ]]; do
            local rc=0
            curl "${curl_args[@]}" "$url" || rc=$?
            if [[ "$rc" -eq 0 ]]; then
                downloaded=1
                break
            fi
            if [[ "$rc" -eq 33 ]]; then
                rm -f "$archive_path"
            fi
            echo "[install] WARNING: Download interrupted (exit ${rc}, attempt ${attempt}/${max_attempts}); resuming in 3s..." >&2
            sleep 3
            attempt=$((attempt + 1))
        done

        if [[ "$downloaded" -ne 1 ]]; then
            echo "[install] ERROR: Failed to download ${tarball} after ${max_attempts} resumable attempts (GitHub release CDN may be throttled)." >&2
            echo "[install] Workaround: download ${tarball} on any device/proxy and run:" >&2
            echo "            sudo ./install.sh --singbox-tarball /path/to/${tarball}" >&2
            echo "            (or pass --proxy socks5h://127.0.0.1:<port> / --singbox-url <mirror-url>)" >&2
            return 1
        fi
    fi

    echo "[install] Verifying SHA256 checksum..."
    echo "${EXPECTED_SHA}  ${archive_path}" | sha256sum -c -

    tar -xzf "$archive_path" -C "$tmpdir"
    install -m 0755 "${OWNER_ARGS[@]}" "${tmpdir}/sing-box-${SING_BOX_VERSION}-linux-${ARCH}/sing-box" "$target"
    "$target" version
}

install_singbox

# 5. Install library scripts, ubuntu_vpn Python package & CLI symlinks
for f in adapters.sh vpn-ctl.sh vpn-watchdog.sh vpn-emergency-bypass.sh vpn-diag.sh; do
    install -m 0755 "${OWNER_ARGS[@]}" "${SCRIPT_DIR}/lib/${f}" "${LIB_DIR}/${f}"
done
for f in vpn-sub-updater.py vpn-status-server.py; do
    install -m 0755 "${OWNER_ARGS[@]}" "${SCRIPT_DIR}/lib/${f}" "${LIB_DIR}/${f}"
done

# Clean stale modules/__pycache__ from previous versions before installing ubuntu_vpn package
rm -rf "${LIB_DIR}/ubuntu_vpn"
while IFS= read -r -d '' pkg_dir; do
    rel_dir="${pkg_dir#"${SCRIPT_DIR}/lib/"}"
    [[ "$rel_dir" == *"__pycache__"* ]] && continue
    install -d -m 0755 "${OWNER_ARGS[@]}" "${LIB_DIR}/${rel_dir}"
done < <(find "${SCRIPT_DIR}/lib/ubuntu_vpn" -type d -print0)

while IFS= read -r -d '' py_src; do
    rel_py="${py_src#"${SCRIPT_DIR}/lib/"}"
    py_mode="0644"
    [[ -x "$py_src" ]] && py_mode="0755"
    install -m "$py_mode" "${OWNER_ARGS[@]}" "$py_src" "${LIB_DIR}/${rel_py}"
done < <(find "${SCRIPT_DIR}/lib/ubuntu_vpn" -type f -name '*.py' -not -path '*/__pycache__/*' -print0)

ln -sfn "${LIB_DIR}/vpn-ctl.sh" "${BIN_DIR}/vpn-ctl"
ln -sfn "${LIB_DIR}/vpn-diag.sh" "${BIN_DIR}/vpn-diag"

# 6. Install configuration templates (never overwrite existing user vpn.env or subscriptions.conf)
install -m 0644 "${OWNER_ARGS[@]}" "${SCRIPT_DIR}/config/vpn.env.example" "${ETC_DIR}/vpn.env.example"
install -m 0644 "${OWNER_ARGS[@]}" "${SCRIPT_DIR}/config/config.json.example" "${ETC_DIR}/config.json.example"
if [[ -f "${SCRIPT_DIR}/config/subscriptions.conf.example" ]]; then
    install -m 0644 "${OWNER_ARGS[@]}" "${SCRIPT_DIR}/config/subscriptions.conf.example" "${ETC_DIR}/subscriptions.conf.example"
fi
if [[ -f "${ETC_DIR}/subscriptions.conf" ]]; then
    chmod 0600 "${ETC_DIR}/subscriptions.conf"
    [[ "$(id -u)" -eq 0 ]] && chown root:root "${ETC_DIR}/subscriptions.conf"
fi
if [[ ! -f "${ETC_DIR}/vpn.env" ]]; then
    install -m 0600 "${OWNER_ARGS[@]}" "${SCRIPT_DIR}/config/vpn.env.example" "${ETC_DIR}/vpn.env"
    echo "[install] Created ${ETC_DIR}/vpn.env (0600 root:root) — add your VPN_SUBSCRIPTION_URL before starting."
else
    chmod 0600 "${ETC_DIR}/vpn.env"
    [[ "$(id -u)" -eq 0 ]] && chown root:root "${ETC_DIR}/vpn.env"
    if grep -qE '^[[:space:]]*VPN_DNS_LISTEN_PORT=["'\'']?5353["'\'']?([[:space:]]*(#.*)?)?$' "${ETC_DIR}/vpn.env"; then
        sed -i -E 's/^[[:space:]]*VPN_DNS_LISTEN_PORT=["'\'']?5353["'\'']?([[:space:]]*(#.*)?)?$/VPN_DNS_LISTEN_PORT=1053/' "${ETC_DIR}/vpn.env"
        echo "[install] Migrated legacy VPN_DNS_LISTEN_PORT=5353 -> 1053 in ${ETC_DIR}/vpn.env (avoids Avahi mDNS conflict)."
    fi
    if grep -qE '^[[:space:]]*VPN_AUTO_FAILOVER=["'\'']?1["'\'']?[[:space:]]*$' "${ETC_DIR}/vpn.env"; then
        sed -i -E 's/^[[:space:]]*VPN_AUTO_FAILOVER=["'\'']?1["'\'']?[[:space:]]*$/VPN_AUTO_FAILOVER=0/' "${ETC_DIR}/vpn.env"
        echo "[install] Migrated default VPN_AUTO_FAILOVER=1 -> 0 in ${ETC_DIR}/vpn.env (stops unwanted silent server switching; set VPN_AUTO_FAILOVER=1 # keep if desired)."
    fi
    echo "[install] Preserved existing ${ETC_DIR}/vpn.env (enforced 0600 root:root)."
fi

# 7. Install Polkit policy for password-protected pkexec emergency bypass (D3)
if [[ -d "$(dirname "$POLKIT_DIR")" ]]; then
    install -d -m 0755 "$POLKIT_DIR"
    install -m 0644 "${OWNER_ARGS[@]}" "${SCRIPT_DIR}/polkit/io.devinfra.vpn.policy" "${POLKIT_DIR}/io.devinfra.vpn.policy"
fi

# 8. Install roaming & sleep hooks
if [[ -d "$NM_HOOK_DIR" ]]; then
    install -m 0755 "${OWNER_ARGS[@]}" "${SCRIPT_DIR}/hooks/90-devinfra-vpn" "${NM_HOOK_DIR}/90-devinfra-vpn"
fi
if [[ -d "$(dirname "$SLEEP_HOOK_DIR")" ]]; then
    install -d -m 0755 "$SLEEP_HOOK_DIR"
    install -m 0755 "${OWNER_ARGS[@]}" "${SCRIPT_DIR}/hooks/devinfra-vpn-sleep" "${SLEEP_HOOK_DIR}/devinfra-vpn-sleep"
fi

# 9. Install & optionally enable systemd units
if [[ "$INIT_BACKEND" == "systemd" && -d "$SYSTEMD_DIR" ]]; then
    for unit in \
        devinfra-vpn.target \
        devinfra-vpn-killswitch.service \
        devinfra-sing-box.service \
        devinfra-vpn-updater.service \
        devinfra-vpn-updater.timer \
        devinfra-vpn-watchdog.service \
        devinfra-vpn-status.service; do
        install -m 0644 "${OWNER_ARGS[@]}" "${SCRIPT_DIR}/systemd/${unit}" "${SYSTEMD_DIR}/${unit}"
    done
    systemctl daemon-reload
    if [[ "$NO_ENABLE" -eq 0 ]]; then
        systemctl enable devinfra-vpn.target devinfra-vpn-killswitch.service devinfra-vpn-updater.timer
        echo "[install] Enabled systemd autostart (devinfra-vpn.target + Before=network-pre.target kill-switch)."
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
echo "  4. Open local dashboard : http://127.0.0.1:9099"
