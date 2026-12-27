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
SING_BOX_BIN_SHA256_AMD64="89126dde6342a6847254ae6062d3fcc5f509f89c10d35ab08da3c9a2a4c89dc8"
# Pin extracted arm64 binary SHA256 here once measured from the verified arm64 release tarball.
# While empty, existing arm64 binaries fail closed and must be extracted from the verified tarball.
SING_BOX_BIN_SHA256_ARM64=""

ETC_DIR="${HOST_VPN_ETC_DIR:-/etc/host-vpn}"
LIB_DIR="${HOST_VPN_LIB_DIR:-/usr/local/lib/host-vpn}"
BIN_DIR="${HOST_VPN_BIN_DIR:-/usr/local/bin}"
STATE_DIR="${HOST_VPN_STATE_DIR:-/var/lib/host-vpn}"
RUN_DIR="${HOST_VPN_RUN_DIR:-/run/host-vpn}"
LOG_DIR="${HOST_VPN_LOG_DIR:-/var/log/host-vpn}"
# === BEGIN LEGACY DEVINFRA MIGRATION (D7 / Red Line #7) ===
LEGACY_ETC_DIR="${HOST_VPN_LEGACY_ETC_DIR:-/etc/devinfra-vpn}"
LEGACY_STATE_DIR="${HOST_VPN_LEGACY_STATE_DIR:-/var/lib/devinfra-vpn}"
LEGACY_LIB_DIR="${HOST_VPN_LEGACY_LIB_DIR:-/usr/local/lib/devinfra-vpn}"
LEGACY_RUN_DIR="${HOST_VPN_LEGACY_RUN_DIR:-/run/devinfra-vpn}"
# === END LEGACY DEVINFRA MIGRATION ===
SYSTEMD_DIR="${HOST_VPN_SYSTEMD_DIR:-/etc/systemd/system}"
OPENRC_DIR="${HOST_VPN_OPENRC_DIR:-/etc/init.d}"
RUNIT_DIR="${HOST_VPN_RUNIT_DIR:-/etc/sv}"
if [[ -z "${HOST_VPN_RUNIT_SV_DIR:-}" && ! -d /var/service && -d /etc/service ]]; then
    RUNIT_SV_DIR="/etc/service"
else
    RUNIT_SV_DIR="${HOST_VPN_RUNIT_SV_DIR:-/var/service}"
fi
RUNIT_BOOT_DIR="${HOST_VPN_RUNIT_BOOT_DIR:-/etc/runit/core-services}"
SUPERVISOR_DIR="${HOST_VPN_SUPERVISOR_DIR:-/etc/supervisor/conf.d}"
POLKIT_DIR="${HOST_VPN_POLKIT_DIR:-/usr/share/polkit-1/actions}"
NM_HOOK_DIR="${HOST_VPN_NM_HOOK_DIR:-/etc/NetworkManager/dispatcher.d}"
SLEEP_HOOK_DIR="${HOST_VPN_SLEEP_HOOK_DIR:-/usr/lib/systemd/system-sleep}"
if [[ -z "${HOST_VPN_ELOGIND_HOOK_DIR:-}" && ! -d /usr/lib/elogind/system-sleep && -d /lib/elogind/system-sleep ]]; then
    ELOGIND_HOOK_DIR="/lib/elogind/system-sleep"
else
    ELOGIND_HOOK_DIR="${HOST_VPN_ELOGIND_HOOK_DIR:-/usr/lib/elogind/system-sleep}"
fi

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
OPENRC_SERVICES=(
    host-vpn-killswitch
    host-vpn-sing-box
    host-vpn-watchdog
    host-vpn-status
    host-vpn
)
RUNIT_SERVICES=(
    host-vpn-sing-box
    host-vpn-watchdog
    host-vpn-status
)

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
  --skip-singbox-download    Reuse SHA256-verified sing-box binary at ${LIB_DIR}/sing-box (offline install)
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

# Validate path overrides contain no newlines or control characters (safe templating)
for _p in "$ETC_DIR" "$LIB_DIR" "$BIN_DIR" "$STATE_DIR" "$RUN_DIR" "$LOG_DIR" \
    "$LEGACY_ETC_DIR" "$LEGACY_STATE_DIR" "$LEGACY_LIB_DIR" "$LEGACY_RUN_DIR" \
    "$SYSTEMD_DIR" "$OPENRC_DIR" "$RUNIT_DIR" "$RUNIT_SV_DIR" "$RUNIT_BOOT_DIR" \
    "$SUPERVISOR_DIR" "$POLKIT_DIR" "$NM_HOOK_DIR" "$SLEEP_HOOK_DIR" "$ELOGIND_HOOK_DIR"; do
    if [[ "$_p" != /* || "$_p" == "/" || "$_p" == *$'\n'* || "$_p" == *$'\r'* ]]; then
        echo "[install] ERROR: Invalid installation path override (must be single-line absolute non-root path)." >&2
        exit 1
    fi
done

# shellcheck source=/dev/null
source "${SCRIPT_DIR}/lib/adapters.sh"

echo "=================================================================="
echo "  host-vpn — Native Linux Host VPN Installer (sing-box ${SING_BOX_VERSION})"
echo "=================================================================="

# 1. Preflight checks
ALLOW_STAGE_NONROOT=0
if [[ "${VPN_INSTALL_ALLOW_NONROOT:-0}" == "1" && "$LIB_DIR" != "/usr/local/lib/host-vpn" && "$ETC_DIR" != "/etc/host-vpn" ]]; then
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
    x86_64|amd64)  ARCH="amd64"; EXPECTED_SHA="$SING_BOX_SHA256_AMD64"; EXPECTED_BIN_SHA="$SING_BOX_BIN_SHA256_AMD64" ;;
    aarch64|arm64) ARCH="arm64"; EXPECTED_SHA="$SING_BOX_SHA256_ARM64"; EXPECTED_BIN_SHA="$SING_BOX_BIN_SHA256_ARM64" ;;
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

# Stage 3 preflight guards: support iptables-nft/iptables-legacy/iptables + native nftables, and systemd/openrc/runit/supervisor
case "$FW_BACKEND" in
    nftables|nftables-only|nft)
        if ! command -v "${VPN_NFT_BIN:-nft}" >/dev/null 2>&1; then
            echo "[preflight] ERROR: Firewall backend '${FW_BACKEND}' selected, but 'nft' binary not found." >&2
            [[ "$DRY_RUN" -eq 0 ]] && exit 1
        fi
        ;;
    none)
        echo "[preflight] ERROR: Neither iptables-nft, iptables-legacy, nor nft found." >&2
        [[ "$DRY_RUN" -eq 0 ]] && exit 1
        ;;
    *iptables-nft|*iptables-legacy|*iptables)
        _expected_ip6=""
        case "$FW_BACKEND" in
            *iptables-nft)    _expected_ip6="${FW_BACKEND/iptables-nft/ip6tables-nft}" ;;
            *iptables-legacy) _expected_ip6="${FW_BACKEND/iptables-legacy/ip6tables-legacy}" ;;
            *)                _expected_ip6="ip6tables" ;;
        esac
        if ! command -v "$_expected_ip6" >/dev/null 2>&1; then
            echo "[preflight] ERROR: Matching IPv6 firewall tool '${_expected_ip6}' not found for '${FW_BACKEND}' (required for zero-IPv6-leak kill-switch)." >&2
            [[ "$DRY_RUN" -eq 0 && "$ALLOW_STAGE_NONROOT" -ne 1 ]] && exit 1
        fi
        ;;
    *)
        echo "[preflight] ERROR: Unsupported firewall backend '${FW_BACKEND}' (supported: iptables-nft, iptables-legacy, iptables, nftables, nftables-only, nft)." >&2
        [[ "$DRY_RUN" -eq 0 ]] && exit 1
        ;;
esac

case "$INIT_BACKEND" in
    systemd|openrc|runit|supervisor)
        ;;
    *)
        if [[ "$DRY_RUN" -eq 0 && "$ALLOW_STAGE_NONROOT" -ne 1 ]]; then
            echo "[preflight] ERROR: Init backend '${INIT_BACKEND}' is not supported (supported: systemd, openrc, runit, supervisor)." >&2
            exit 1
        elif [[ "$ALLOW_STAGE_NONROOT" -ne 1 ]]; then
            echo "[preflight] WARNING: Init backend '${INIT_BACKEND}' is not supported (supported: systemd, openrc, runit, supervisor)." >&2
        fi
        ;;
esac

for cmd in python3 curl ip sha256sum; do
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
    echo "  - log isolation      -> ${LOG_DIR}/sing-box.log (0640 root:vpnstatus, no systemd-journal)"
    echo "  - Polkit policy      -> ${POLKIT_DIR}/io.hostvpn.vpn.policy (templated exec.path)"
    case "$INIT_BACKEND" in
        systemd)    echo "  - systemd units      -> ${SYSTEMD_DIR}/host-vpn* (init=${INIT_BACKEND}, fw=${FW_BACKEND})" ;;
        openrc)     echo "  - OpenRC services    -> ${OPENRC_DIR}/host-vpn-* (init=${INIT_BACKEND}, fw=${FW_BACKEND})" ;;
        runit)      echo "  - runit services     -> ${RUNIT_DIR}/host-vpn-* + ${RUNIT_BOOT_DIR}/host-vpn-killswitch.sh (init=${INIT_BACKEND}, fw=${FW_BACKEND})" ;;
        supervisor) echo "  - supervisor config  -> ${SUPERVISOR_DIR}/host-vpn.conf (init=${INIT_BACKEND}, fw=${FW_BACKEND})" ;;
        *)          echo "  - init templates     -> none (init=${INIT_BACKEND}, fw=${FW_BACKEND})" ;;
    esac
    echo "  - roaming/sleep hooks-> ${NM_HOOK_DIR} & ${SLEEP_HOOK_DIR}$([[ -d "$ELOGIND_HOOK_DIR" ]] && printf ' & %s' "$ELOGIND_HOOK_DIR")"
    exit 0
fi

# 2. Create unprivileged vpnstatus service user (strictly isolated: NEVER in systemd-journal!)
if [[ "$(id -u)" -eq 0 ]]; then
    if ! id -u vpnstatus >/dev/null 2>&1; then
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
        if command -v useradd >/dev/null 2>&1; then
            useradd -r -g vpnstatus -s /usr/sbin/nologin -d /nonexistent vpnstatus
        elif command -v adduser >/dev/null 2>&1; then
            adduser -S -D -H -G vpnstatus -s /sbin/nologin vpnstatus
        else
            echo "[install] ERROR: Neither useradd nor adduser available to create vpnstatus user." >&2
            exit 1
        fi
    fi
    if ! id -u vpnstatus >/dev/null 2>&1 || ! getent group vpnstatus >/dev/null 2>&1; then
        echo "[install] ERROR: Failed to verify unprivileged vpnstatus user/group." >&2
        exit 1
    fi
    # D4: actively revoke systemd-journal membership from legacy upgrades (vpnstatus reads sing-box.log only)
    if id -nG vpnstatus 2>/dev/null | tr ' ' '\n' | grep -qx 'systemd-journal'; then
        if command -v gpasswd >/dev/null 2>&1; then
            gpasswd -d vpnstatus systemd-journal
            echo "[install] Removed vpnstatus from systemd-journal group (D4 log isolation)."
        else
            echo "[install] ERROR: gpasswd not found; cannot remove vpnstatus from systemd-journal." >&2
            exit 1
        fi
    fi
fi

# 3. Create FHS directories with least-privilege permissions (D4: log dir 0750 root:vpnstatus)
install -d -m 0750 "$ETC_DIR"
install -d -m 0755 "$LIB_DIR" "$BIN_DIR" "$RUN_DIR"
install -d -m 0700 "$STATE_DIR"
if [[ "$(id -u)" -eq 0 ]]; then
    install -d -o root -g vpnstatus -m 0750 "$LOG_DIR"
else
    install -d -m 0750 "$LOG_DIR"
fi

# Pre-create sing-box.log (0640 root:vpnstatus, refuse symlink)
SINGBOX_LOG="${LOG_DIR}/sing-box.log"
if [[ -L "$SINGBOX_LOG" ]]; then
    echo "[install] ERROR: Refusing symlink at ${SINGBOX_LOG}." >&2
    exit 1
fi
python3 -E -s -c '
import os, sys
p = sys.argv[1]
flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
fd = os.open(p, flags, 0o640)
try:
    os.fchmod(fd, 0o640)
finally:
    os.close(fd)
' "$SINGBOX_LOG"
if [[ "$(id -u)" -eq 0 ]]; then
    chown root:vpnstatus "$SINGBOX_LOG"
fi
chmod 0640 "$SINGBOX_LOG"

# === BEGIN LEGACY DEVINFRA MIGRATION (D7 / Red Line #7) ===
# 3a. Zero-config legacy devinfra -> host-vpn migration (fail closed on symlinks, never overwrite existing files)
for _leg_check in \
    "$LEGACY_ETC_DIR" \
    "${LEGACY_ETC_DIR}/vpn.env" \
    "${LEGACY_ETC_DIR}/subscriptions.conf" \
    "${LEGACY_ETC_DIR}/config.json" \
    "$LEGACY_STATE_DIR"; do
    if [[ -L "$_leg_check" ]]; then
        echo "[install] ERROR: Refusing legacy migration symlink at ${_leg_check}." >&2
        exit 1
    fi
done
if [[ -d "$LEGACY_STATE_DIR" ]]; then
    _leg_sym="$(find "$LEGACY_STATE_DIR" -mindepth 1 -maxdepth 1 -type l -print -quit 2>/dev/null || true)"
    if [[ -n "$_leg_sym" ]]; then
        echo "[install] ERROR: Refusing symlink inside legacy state directory: ${_leg_sym}." >&2
        exit 1
    fi
fi

_legacy_copy_atomic() {
    local src="$1"
    local dst="$2"
    local mode_oct="$3"
    local rewrite_state_from="${4:-}"
    local rewrite_state_to="${5:-}"
    local require_root_safe="${6:-0}"
    if [[ -L "$src" ]]; then
        echo "[install] ERROR: Refusing legacy symlink at ${src}." >&2
        exit 1
    fi
    if [[ ! -f "$src" || -e "$dst" || -L "$dst" ]]; then
        return 0
    fi
    python3 -E -s - "$src" "$dst" "$mode_oct" "$rewrite_state_from" "$rewrite_state_to" "$require_root_safe" <<'PY'
import json
import os
import stat
import sys
import tempfile

src, dst, mode_str, old_state, new_state, req_root_safe = sys.argv[1:7]
mode = int(mode_str, 8)
o_nofollow = getattr(os, "O_NOFOLLOW", 0)
o_cloexec = getattr(os, "O_CLOEXEC", 0)
o_nonblock = getattr(os, "O_NONBLOCK", 0)

in_fd = os.open(src, os.O_RDONLY | o_nofollow | o_cloexec | o_nonblock)
try:
    st = os.fstat(in_fd)
    if not stat.S_ISREG(st.st_mode):
        raise SystemExit(f"[install] ERROR: Legacy source is not a regular file: {src}")
    if req_root_safe == "1" and os.geteuid() == 0:
        if st.st_uid != 0 or (st.st_mode & 0o022) != 0:
            raise SystemExit(
                f"[install] ERROR: Refusing legacy config not owned by root or writable by group/other: {src}"
            )
    chunks = []
    while True:
        buf = os.read(in_fd, 65536)
        if not buf:
            break
        chunks.append(buf)
    data = b"".join(chunks)
finally:
    os.close(in_fd)

if old_state and new_state:
    text = data.decode("utf-8")
    new_prefix = new_state.rstrip("/")
    new_val = json.dumps(f"{new_prefix}/cache.db")[1:-1]
    for prefix in dict.fromkeys((old_state.rstrip("/"), "/var/lib/devinfra-vpn")):
        if prefix and prefix != new_prefix:
            old_val = json.dumps(f"{prefix}/cache.db")[1:-1]
            text = text.replace(old_val, new_val)
    data = text.encode("utf-8")

dst_dir = os.path.dirname(dst)
tmp_fd, tmp_path = tempfile.mkstemp(prefix=f".{os.path.basename(dst)}.tmp.", dir=dst_dir)
try:
    os.fchmod(tmp_fd, mode)
    if os.geteuid() == 0:
        os.fchown(tmp_fd, 0, 0)
    view = memoryview(data)
    written = 0
    while written < len(view):
        written += os.write(tmp_fd, view[written:])
    os.fsync(tmp_fd)
    os.close(tmp_fd)
    tmp_fd = -1
    if os.path.lexists(dst):
        os.unlink(tmp_path)
        sys.exit(0)
    os.replace(tmp_path, dst)
except BaseException:
    if tmp_fd >= 0:
        os.close(tmp_fd)
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    raise
PY
}

# Migrate legacy config files (0600, never overwrite existing destination)
if [[ -d "$LEGACY_ETC_DIR" && "$LEGACY_ETC_DIR" != "$ETC_DIR" ]]; then
    for _leg_cfg in vpn.env subscriptions.conf config.json; do
        _lsrc="${LEGACY_ETC_DIR}/${_leg_cfg}"
        _ldst="${ETC_DIR}/${_leg_cfg}"
        if [[ -f "$_lsrc" && ! -e "$_ldst" && ! -L "$_ldst" ]]; then
            _legacy_copy_atomic "$_lsrc" "$_ldst" 0600 "" "" 1
            echo "[install] Migrated legacy ${_lsrc} -> ${_ldst} (0600)."
        fi
    done
fi

# Migrate legacy state files (0600 secrets/state, 0644 non-secret caches)
if [[ -d "$LEGACY_STATE_DIR" && "$LEGACY_STATE_DIR" != "$STATE_DIR" ]]; then
    for _leg_sf in \
        hwid selected_node nodes.catalog.json config.active.json \
        config.last-good.json sources.state.json sources.cache.json \
        nodes.uris.txt locale_sync.orig.json; do
        _lsrc="${LEGACY_STATE_DIR}/${_leg_sf}"
        _ldst="${STATE_DIR}/${_leg_sf}"
        if [[ -L "$_lsrc" ]]; then
            echo "[install] ERROR: Refusing legacy symlink at ${_lsrc}." >&2
            exit 1
        fi
        if [[ -f "$_lsrc" && ! -e "$_ldst" && ! -L "$_ldst" ]]; then
            if [[ "$_leg_sf" == "config.active.json" || "$_leg_sf" == "config.last-good.json" ]]; then
                _legacy_copy_atomic "$_lsrc" "$_ldst" 0600 "$LEGACY_STATE_DIR" "$STATE_DIR"
            else
                _legacy_copy_atomic "$_lsrc" "$_ldst" 0600
            fi
            echo "[install] Migrated legacy ${_lsrc} -> ${_ldst} (0600)."
        fi
    done
    for _leg_cf in nodes.metrics.json ip_reputation_cache.json; do
        _lsrc="${LEGACY_STATE_DIR}/${_leg_cf}"
        _ldst="${STATE_DIR}/${_leg_cf}"
        if [[ -L "$_lsrc" ]]; then
            echo "[install] ERROR: Refusing legacy symlink at ${_lsrc}." >&2
            exit 1
        fi
        if [[ -f "$_lsrc" && ! -e "$_ldst" && ! -L "$_ldst" ]]; then
            _legacy_copy_atomic "$_lsrc" "$_ldst" 0644
            echo "[install] Migrated legacy ${_lsrc} -> ${_ldst} (0644)."
        fi
    done
fi
# NOTE: Legacy service stop/disable, file retirement, and devinfra_vpn/DEVINFRA_* teardown are
# deferred to Step 10b (after Step 4, Step 9 validation, and Step 10 install succeed) so a failed
# upgrade never leaves the host fail-open without its legacy kill-switch.
# === END LEGACY DEVINFRA MIGRATION ===

# 3b. Unified EXIT cleanup & full upgrade backup/rollback (OPS-09)
SINGBOX_TMPDIR=""
UPGRADE_BACKUP_DIR=""
UPGRADE_COMMITTED=0
STATE_BACKUP_FILES=(
    config.active.json
    config.last-good.json
    nodes.catalog.json
    nodes.metrics.json
    selected_node
    sources.state.json
    sources.cache.json
    ip_reputation_cache.json
    hwid
    nodes.uris.txt
    locale_sync.orig.json
)
ETC_BACKUP_FILES=(
    vpn.env
    subscriptions.conf
    vpn.env.example
    config.json.example
    subscriptions.conf.example
)
BIN_BACKUP_FILES=(
    vpn-ctl
    vpn-diag
)

_backup_one_file() {
    local src="$1"
    local dst_rel="$2"
    if [[ -e "$src" || -L "$src" ]]; then
        local dst="${UPGRADE_BACKUP_DIR}/files/${dst_rel}"
        mkdir -p "$(dirname "$dst")"
        cp -a "$src" "$dst"
        printf 'EX|%s|%s\n' "$src" "$dst_rel" >> "${UPGRADE_BACKUP_DIR}/manifest"
    else
        printf 'NEW|%s|%s\n' "$src" "$dst_rel" >> "${UPGRADE_BACKUP_DIR}/manifest"
    fi
}

cleanup_or_rollback_upgrade() {
    local exit_rc=$?
    if [[ -n "${SINGBOX_TMPDIR:-}" && -d "$SINGBOX_TMPDIR" ]]; then
        rm -rf "$SINGBOX_TMPDIR" 2>/dev/null || true
    fi
    if [[ -n "${UPGRADE_BACKUP_DIR:-}" && -d "$UPGRADE_BACKUP_DIR" ]]; then
        if [[ "$UPGRADE_COMMITTED" -ne 1 ]]; then
            echo "[install] ERROR: Upgrade failed (rc=${exit_rc}) — executing automatic rollback..." >&2
            if [[ -d "${UPGRADE_BACKUP_DIR}/lib" ]]; then
                find "$LIB_DIR" -mindepth 1 -maxdepth 1 -exec rm -rf {} + 2>/dev/null || true
                cp -a "${UPGRADE_BACKUP_DIR}/lib/." "${LIB_DIR}/" 2>/dev/null || true
            fi
            if [[ -f "${UPGRADE_BACKUP_DIR}/manifest" ]]; then
                local kind target rel
                while IFS='|' read -r kind target rel; do
                    [[ -n "$kind" && -n "$target" ]] || continue
                    if [[ "$kind" == "EX" && ( -e "${UPGRADE_BACKUP_DIR}/files/${rel}" || -L "${UPGRADE_BACKUP_DIR}/files/${rel}" ) ]]; then
                        rm -rf "$target" 2>/dev/null || true
                        mkdir -p "$(dirname "$target")" 2>/dev/null || true
                        cp -a "${UPGRADE_BACKUP_DIR}/files/${rel}" "$target" 2>/dev/null || true
                    elif [[ "$kind" == "NEW" ]]; then
                        rm -f "$target" 2>/dev/null || true
                    fi
                done < "${UPGRADE_BACKUP_DIR}/manifest"
            fi
            echo "[install] Rollback complete: previous library, state, env, bins, hooks, Polkit, and units restored." >&2
        fi
        rm -rf "$UPGRADE_BACKUP_DIR" 2>/dev/null || true
    fi
    return "$exit_rc"
}

trap cleanup_or_rollback_upgrade EXIT

_NEED_BACKUP=0
if [[ -f "${LIB_DIR}/vpn-ctl.sh" || -f "${LIB_DIR}/sing-box" || -f "${STATE_DIR}/config.active.json" || -f "${ETC_DIR}/vpn.env" || -f "${POLKIT_DIR}/io.hostvpn.vpn.policy" ]]; then
    _NEED_BACKUP=1
fi
for _u in "${SYSTEMD_UNITS[@]}"; do
    [[ -e "${SYSTEMD_DIR}/${_u}" ]] && _NEED_BACKUP=1
done
for _svc in "${OPENRC_SERVICES[@]}"; do
    [[ -e "${OPENRC_DIR}/${_svc}" ]] && _NEED_BACKUP=1
done
for _svc in "${RUNIT_SERVICES[@]}"; do
    [[ -e "${RUNIT_DIR}/${_svc}/run" || -e "${RUNIT_SV_DIR}/${_svc}" || -L "${RUNIT_SV_DIR}/${_svc}" ]] && _NEED_BACKUP=1
done
[[ -e "${RUNIT_BOOT_DIR}/host-vpn-killswitch.sh" ]] && _NEED_BACKUP=1
[[ -e "${SUPERVISOR_DIR}/host-vpn.conf" ]] && _NEED_BACKUP=1
[[ -e "${ELOGIND_HOOK_DIR}/host-vpn-sleep" ]] && _NEED_BACKUP=1

if [[ "$_NEED_BACKUP" -eq 1 ]]; then
    UPGRADE_BACKUP_DIR="$(mktemp -d "${STATE_DIR}/.upgrade-backup.XXXXXX")"
    chmod 0700 "$UPGRADE_BACKUP_DIR"
    mkdir -p "${UPGRADE_BACKUP_DIR}/lib" "${UPGRADE_BACKUP_DIR}/files"
    : > "${UPGRADE_BACKUP_DIR}/manifest"

    # Never swallow backup copy errors: fail before modifying the system!
    cp -al "${LIB_DIR}/." "${UPGRADE_BACKUP_DIR}/lib/" 2>/dev/null \
        || cp -a "${LIB_DIR}/." "${UPGRADE_BACKUP_DIR}/lib/"

    for _sf in "${STATE_BACKUP_FILES[@]}"; do
        _backup_one_file "${STATE_DIR}/${_sf}" "state/${_sf}"
    done
    for _ef in "${ETC_BACKUP_FILES[@]}"; do
        _backup_one_file "${ETC_DIR}/${_ef}" "etc/${_ef}"
    done
    for _bf in "${BIN_BACKUP_FILES[@]}"; do
        _backup_one_file "${BIN_DIR}/${_bf}" "bin/${_bf}"
    done
    _backup_one_file "${POLKIT_DIR}/io.hostvpn.vpn.policy" "polkit/io.hostvpn.vpn.policy"
    _backup_one_file "${NM_HOOK_DIR}/90-host-vpn" "hooks/90-host-vpn"
    _backup_one_file "${SLEEP_HOOK_DIR}/host-vpn-sleep" "hooks/host-vpn-sleep"
    _backup_one_file "${ELOGIND_HOOK_DIR}/host-vpn-sleep" "hooks/elogind-host-vpn-sleep"
    for _u in "${SYSTEMD_UNITS[@]}"; do
        _backup_one_file "${SYSTEMD_DIR}/${_u}" "systemd/${_u}"
    done
    for _svc in "${OPENRC_SERVICES[@]}"; do
        _backup_one_file "${OPENRC_DIR}/${_svc}" "openrc/${_svc}"
    done
    for _svc in "${RUNIT_SERVICES[@]}"; do
        _backup_one_file "${RUNIT_DIR}/${_svc}/run" "runit/${_svc}/run"
        _backup_one_file "${RUNIT_SV_DIR}/${_svc}" "runit-sv/${_svc}"
    done
    _backup_one_file "${RUNIT_BOOT_DIR}/host-vpn-killswitch.sh" "runit-boot/host-vpn-killswitch.sh"
    _backup_one_file "${SUPERVISOR_DIR}/host-vpn.conf" "supervisor/host-vpn.conf"
fi

# Helper: atomic XML/path-templated file installation via Python literal replacement (no sed injection)
install_templated_file() {
    local src="$1"
    local dst="$2"
    local mode="$3"
    local xml_escape="${4:-0}"
    if [[ ! -d "$(dirname "$dst")" ]]; then
        return 0
    fi
    local tmp_dst
    tmp_dst="$(mktemp "$(dirname "$dst")/.$(basename "$dst").tmp.XXXXXX")"
    python3 -E -s - "$src" "$tmp_dst" "$xml_escape" \
        "$LIB_DIR" "$BIN_DIR" "$ETC_DIR" "$STATE_DIR" "$RUN_DIR" "$LOG_DIR" <<'PY'
import sys
from xml.sax.saxutils import escape as xml_escape_fn

src, dst, do_xml, lib_dir, bin_dir, etc_dir, state_dir, run_dir, log_dir = sys.argv[1:10]
with open(src, "r", encoding="utf-8") as f:
    text = f.read()

replacements = [
    ("/usr/local/lib/host-vpn", lib_dir),
    ("/usr/local/bin", bin_dir),
    ("/etc/host-vpn", etc_dir),
    ("/var/lib/host-vpn", state_dir),
    ("/run/host-vpn", run_dir),
    ("/var/log/host-vpn", log_dir),
]
for old, new in replacements:
    rep = xml_escape_fn(new, {'"': "&quot;", "'": "&apos;"}) if do_xml == "1" else new
    text = text.replace(old, rep)

with open(dst, "w", encoding="utf-8", newline="\n") as f:
    f.write(text)
PY
    chmod "$mode" "$tmp_dst"
    if [[ "$(id -u)" -eq 0 ]]; then
        chown root:root "$tmp_dst"
    fi
    mv -f "$tmp_dst" "$dst"
}

# 4. Install pinned sing-box 1.12.8 with mandatory SHA256 verification BEFORE execution (OPS-09)
verify_existing_singbox_binary() {
    local bin="$1"
    [[ -f "$bin" && ! -L "$bin" && -x "$bin" ]] || return 1

    if [[ -z "$EXPECTED_BIN_SHA" ]]; then
        echo "[install] WARNING: No pinned extracted sing-box binary SHA256 for linux/${ARCH}; refusing to execute unverified ${bin}." >&2
        return 1
    fi

    # Verify SHA256 strictly BEFORE executing the binary!
    local actual_sha=""
    actual_sha="$(sha256sum "$bin" 2>/dev/null | awk '{print $1}')"
    if [[ -z "$actual_sha" || "$actual_sha" != "$EXPECTED_BIN_SHA" ]]; then
        return 1
    fi

    "$bin" version 2>/dev/null | grep -q "${SING_BOX_VERSION}" || return 1
    printf '%s  %s\n' "$actual_sha" "$bin" > "${LIB_DIR}/.sing-box.sha256"
    chmod 0644 "${LIB_DIR}/.sing-box.sha256"
    echo "[install] Verified existing sing-box ${SING_BOX_VERSION} SHA256 (${actual_sha:0:12}...) at ${bin}"
    return 0
}

install_singbox() {
    local target="${LIB_DIR}/sing-box"
    if [[ -z "$SINGBOX_TARBALL" && -e "$target" ]]; then
        if verify_existing_singbox_binary "$target"; then
            return 0
        fi
        if [[ "$SKIP_SINGBOX_DOWNLOAD" -eq 1 ]]; then
            echo "[install] ERROR: --skip-singbox-download specified, but existing ${target} failed SHA256 verification." >&2
            return 1
        fi
        echo "[install] WARNING: Existing ${target} failed SHA256 verification; reinstalling clean sing-box ${SING_BOX_VERSION}..." >&2
    elif [[ "$SKIP_SINGBOX_DOWNLOAD" -eq 1 ]]; then
        echo "[install] ERROR: --skip-singbox-download specified, but ${target} is missing." >&2
        return 1
    fi

    SINGBOX_TMPDIR="$(mktemp -d)"

    local tarball="sing-box-${SING_BOX_VERSION}-linux-${ARCH}.tar.gz"
    local archive_path="${SINGBOX_TMPDIR}/${tarball}"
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
        local max_attempts="${VPN_INSTALL_CURL_ATTEMPTS:-6}"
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

    tar -xzf "$archive_path" -C "$SINGBOX_TMPDIR"
    local extracted="${SINGBOX_TMPDIR}/sing-box-${SING_BOX_VERSION}-linux-${ARCH}/sing-box"
    install -m 0755 "${OWNER_ARGS[@]}" "$extracted" "$target"
    sha256sum "$target" > "${LIB_DIR}/.sing-box.sha256"
    chmod 0644 "${LIB_DIR}/.sing-box.sha256"
    "$target" version

    rm -rf "$SINGBOX_TMPDIR"
    SINGBOX_TMPDIR=""
}

install_singbox

# 5. Install library scripts, ubuntu_vpn Python package & CLI symlinks
for f in adapters.sh vpn-ctl.sh vpn-watchdog.sh vpn-emergency-bypass.sh vpn-diag.sh; do
    install -m 0755 "${OWNER_ARGS[@]}" "${SCRIPT_DIR}/lib/${f}" "${LIB_DIR}/${f}"
done
for f in vpn-sub-updater.py vpn-status-server.py; do
    install -m 0755 "${OWNER_ARGS[@]}" "${SCRIPT_DIR}/lib/${f}" "${LIB_DIR}/${f}"
done
install -m 0755 "${OWNER_ARGS[@]}" "${SCRIPT_DIR}/scripts/check-browser-consistency.sh" "${LIB_DIR}/check-browser-consistency.sh"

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

# 7. Install Polkit policy with atomically templated exec.path (V3-NEW-23)
if [[ -d "$(dirname "$POLKIT_DIR")" ]]; then
    install -d -m 0755 "$POLKIT_DIR"
    install_templated_file "${SCRIPT_DIR}/polkit/io.hostvpn.vpn.policy" "${POLKIT_DIR}/io.hostvpn.vpn.policy" 0644 1
fi

# 8. Install roaming & sleep hooks
if [[ -d "$NM_HOOK_DIR" ]]; then
    install -m 0755 "${OWNER_ARGS[@]}" "${SCRIPT_DIR}/hooks/90-host-vpn" "${NM_HOOK_DIR}/90-host-vpn"
fi
if [[ -d "$(dirname "$SLEEP_HOOK_DIR")" ]]; then
    install -d -m 0755 "$SLEEP_HOOK_DIR"
    install -m 0755 "${OWNER_ARGS[@]}" "${SCRIPT_DIR}/hooks/host-vpn-sleep" "${SLEEP_HOOK_DIR}/host-vpn-sleep"
fi
if [[ -d "$ELOGIND_HOOK_DIR" ]]; then
    install -m 0755 "${OWNER_ARGS[@]}" "${SCRIPT_DIR}/hooks/host-vpn-sleep" "${ELOGIND_HOOK_DIR}/host-vpn-sleep"
fi

# 9. Post-upgrade validation gate (`vpn-ctl sync-config` / `init` + `sing-box check -c`) before committing upgrade
VPN_CTL_ALLOW_NONROOT_TEST="${ALLOW_STAGE_NONROOT}" \
HOST_VPN_ETC_DIR="$ETC_DIR" \
HOST_VPN_LIB_DIR="$LIB_DIR" \
HOST_VPN_STATE_DIR="$STATE_DIR" \
HOST_VPN_RUN_DIR="$RUN_DIR" \
HOST_VPN_LOG_DIR="$LOG_DIR" \
    "${LIB_DIR}/vpn-ctl.sh" sync-config

if "${LIB_DIR}/sing-box" check -h >/dev/null 2>&1; then
    "${LIB_DIR}/sing-box" check -c "${ETC_DIR}/config.json.example"
    if [[ -f "${STATE_DIR}/config.active.json" ]]; then
        echo "[install] Validating active configuration (${STATE_DIR}/config.active.json) with sing-box check..."
        "${LIB_DIR}/sing-box" check -c "${STATE_DIR}/config.active.json"
    fi
fi

if [[ "${VPN_INSTALL_VERIFY_INIT:-0}" == "1" ]] || [[ "$(id -u)" -eq 0 && "$NO_ENABLE" -eq 0 ]]; then
    echo "[install] Validating host firewall & runtime initialization (vpn-ctl init)..."
    HOST_VPN_ETC_DIR="$ETC_DIR" \
    HOST_VPN_LIB_DIR="$LIB_DIR" \
    HOST_VPN_STATE_DIR="$STATE_DIR" \
    HOST_VPN_RUN_DIR="$RUN_DIR" \
    HOST_VPN_LOG_DIR="$LOG_DIR" \
    SING_BOX_BIN="${LIB_DIR}/sing-box" \
        "${LIB_DIR}/vpn-ctl.sh" init
fi

# 10. Install (with atomically templated FHS paths) & optionally enable init templates (systemd/openrc/runit/supervisor)
case "$INIT_BACKEND" in
    systemd)
        if [[ -d "$SYSTEMD_DIR" ]]; then
            for unit in "${SYSTEMD_UNITS[@]}"; do
                install_templated_file "${SCRIPT_DIR}/systemd/${unit}" "${SYSTEMD_DIR}/${unit}" 0644 0
            done
            systemctl daemon-reload
            if [[ "$NO_ENABLE" -eq 0 ]]; then
                systemctl enable host-vpn.target host-vpn-killswitch.service host-vpn-updater.timer
                echo "[install] Enabled systemd autostart (host-vpn.target + Before=network-pre.target kill-switch)."
            fi
        fi
        ;;
    openrc)
        if [[ -d "$OPENRC_DIR" ]]; then
            for svc in "${OPENRC_SERVICES[@]}"; do
                install_templated_file "${SCRIPT_DIR}/init/openrc/${svc}" "${OPENRC_DIR}/${svc}" 0755 0
            done
            if [[ "$NO_ENABLE" -eq 0 && "$(id -u)" -eq 0 ]] && command -v rc-update >/dev/null 2>&1; then
                rc-update add host-vpn-killswitch boot || true
                rc-update add host-vpn-sing-box default || true
                rc-update add host-vpn-watchdog default || true
                rc-update add host-vpn-status default || true
                rc-update add host-vpn default || true
                echo "[install] Enabled OpenRC autostart (host-vpn-killswitch in boot; VPN stack in default)."
            fi
        fi
        ;;
    runit)
        if [[ -d "$RUNIT_DIR" ]]; then
            for svc in "${RUNIT_SERVICES[@]}"; do
                install -d -m 0755 "${OWNER_ARGS[@]}" "${RUNIT_DIR}/${svc}"
                install_templated_file "${SCRIPT_DIR}/init/runit/${svc}/run" "${RUNIT_DIR}/${svc}/run" 0755 0
            done
        fi
        if [[ -d "$RUNIT_BOOT_DIR" ]]; then
            install_templated_file "${SCRIPT_DIR}/init/runit/host-vpn-killswitch.sh" "${RUNIT_BOOT_DIR}/host-vpn-killswitch.sh" 0755 0
        fi
        if [[ "$NO_ENABLE" -eq 0 && -d "$RUNIT_DIR" && -d "$RUNIT_SV_DIR" ]]; then
            for svc in "${RUNIT_SERVICES[@]}"; do
                ln -sfn "${RUNIT_DIR}/${svc}" "${RUNIT_SV_DIR}/${svc}"
            done
            echo "[install] Enabled runit services in ${RUNIT_SV_DIR}."
        fi
        ;;
    supervisor)
        if [[ -d "$SUPERVISOR_DIR" ]]; then
            install_templated_file "${SCRIPT_DIR}/init/supervisor/host-vpn.conf" "${SUPERVISOR_DIR}/host-vpn.conf" 0644 0
            if [[ "$NO_ENABLE" -eq 0 && "$(id -u)" -eq 0 ]] && command -v supervisorctl >/dev/null 2>&1; then
                supervisorctl reread || true
                supervisorctl update || true
                echo "[install] Reloaded Supervisor configuration (host-vpn group)."
            fi
        fi
        ;;
    *)
        echo "[install] Staging/no-init mode (${INIT_BACKEND}); init templates left in ${SCRIPT_DIR}/systemd/ and ${SCRIPT_DIR}/init/."
        ;;
esac

# === BEGIN LEGACY DEVINFRA MIGRATION (D7 / Red Line #7) ===
# 10b. Retire legacy services, hooks/Polkit/units, and devinfra_vpn/DEVINFRA_* firewall rules
# only AFTER Step 4, Step 9 validation, and Step 10 template installation succeed.
if [[ "$ALLOW_STAGE_NONROOT" -ne 1 ]]; then
    if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
        systemctl stop \
            devinfra-vpn.target \
            devinfra-sing-box.service \
            devinfra-vpn-watchdog.service \
            devinfra-vpn-status.service \
            devinfra-vpn-updater.timer \
            devinfra-vpn-updater.service \
            devinfra-vpn-killswitch.service \
            devinfra-vpn-killswitch-failclosed.service 2>/dev/null || true
        systemctl disable \
            devinfra-vpn.target \
            devinfra-vpn-killswitch.service \
            devinfra-sing-box.service \
            devinfra-vpn-watchdog.service \
            devinfra-vpn-status.service \
            devinfra-vpn-updater.timer 2>/dev/null || true
    fi
    if [[ -d /run/openrc ]] && command -v rc-service >/dev/null 2>&1; then
        for _leg_svc in devinfra-vpn devinfra-vpn-watchdog devinfra-vpn-status devinfra-sing-box devinfra-vpn-killswitch; do
            rc-service "$_leg_svc" stop 2>/dev/null || true
        done
    fi
    if command -v rc-update >/dev/null 2>&1; then
        for _leg_svc in devinfra-vpn devinfra-vpn-watchdog devinfra-vpn-status devinfra-sing-box; do
            rc-update del "$_leg_svc" default 2>/dev/null || true
        done
        rc-update del devinfra-vpn-killswitch boot 2>/dev/null || true
    fi
    if command -v sv >/dev/null 2>&1; then
        for _leg_svc in devinfra-sing-box devinfra-vpn-watchdog devinfra-vpn-status; do
            sv down "${RUNIT_SV_DIR}/${_leg_svc}" 2>/dev/null || sv down "$_leg_svc" 2>/dev/null || true
        done
    fi
    if command -v supervisorctl >/dev/null 2>&1; then
        supervisorctl stop devinfra-vpn: 2>/dev/null || true
    fi
fi

_leg_had_nullglob=0
if shopt -q nullglob; then
    _leg_had_nullglob=1
fi
shopt -s nullglob
_leg_retire_files=(
    "${NM_HOOK_DIR}/90-devinfra-vpn"
    "${SLEEP_HOOK_DIR}/devinfra-vpn-sleep"
    "${ELOGIND_HOOK_DIR}/devinfra-vpn-sleep"
    "${POLKIT_DIR}/io.devinfra.vpn.policy"
    "${SYSTEMD_DIR}/devinfra-vpn.target"
    "${SYSTEMD_DIR}/devinfra-sing-box.service"
    "${SYSTEMD_DIR}/devinfra-vpn-killswitch.service"
    "${SYSTEMD_DIR}/devinfra-vpn-killswitch-failclosed.service"
    "${SYSTEMD_DIR}/devinfra-vpn-updater.service"
    "${SYSTEMD_DIR}/devinfra-vpn-updater.timer"
    "${SYSTEMD_DIR}/devinfra-vpn-watchdog.service"
    "${SYSTEMD_DIR}/devinfra-vpn-status.service"
    "${OPENRC_DIR}"/devinfra-vpn*
    "${OPENRC_DIR}/devinfra-sing-box"
    "${RUNIT_BOOT_DIR}/devinfra-vpn-killswitch.sh"
    "${SUPERVISOR_DIR}/devinfra-vpn.conf"
)
_leg_retire_dirs=(
    "${RUNIT_SV_DIR}"/devinfra-*
    "${RUNIT_DIR}"/devinfra-*
)
if [[ "$_leg_had_nullglob" -eq 0 ]]; then
    shopt -u nullglob
fi
_leg_systemd_retired=0
if [[ "${#_leg_retire_files[@]}" -gt 0 ]]; then
    for _leg_path in "${_leg_retire_files[@]}"; do
        if [[ -e "$_leg_path" || -L "$_leg_path" ]]; then
            rm -f -- "$_leg_path"
            [[ "$_leg_path" == "${SYSTEMD_DIR}/"* ]] && _leg_systemd_retired=1
            echo "[install] Retired legacy file: ${_leg_path}"
        fi
    done
fi
if [[ "${#_leg_retire_dirs[@]}" -gt 0 ]]; then
    for _leg_dir in "${_leg_retire_dirs[@]}"; do
        if [[ -L "$_leg_dir" ]]; then
            rm -f -- "$_leg_dir"
            echo "[install] Retired legacy runit symlink: ${_leg_dir}"
        elif [[ -e "$_leg_dir" ]]; then
            rm -rf -- "$_leg_dir"
            echo "[install] Retired legacy runit entry: ${_leg_dir}"
        fi
    done
fi
if [[ "$_leg_systemd_retired" -eq 1 && "$ALLOW_STAGE_NONROOT" -ne 1 && -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload 2>/dev/null || true
fi

# Retire legacy nftables table and DEVINFRA_* chains (never flush ruleset or -F OUTPUT!)
if [[ "$ALLOW_STAGE_NONROOT" -ne 1 || "${VPN_INSTALL_TEST_LEGACY_FW_CLEANUP:-0}" == "1" ]]; then
    _leg_nft="${VPN_NFT_BIN:-nft}"
    if command -v "$_leg_nft" >/dev/null 2>&1; then
        "$_leg_nft" delete table inet devinfra_vpn 2>/dev/null || true
    fi

    _leg_delete_chains() {
        local bin="$1" table="$2"
        shift 2
        command -v "$bin" >/dev/null 2>&1 || return 0
        local ch
        for ch in "$@"; do
            if "$bin" -w 5 -t "$table" -S "$ch" >/dev/null 2>&1; then
                "$bin" -w 5 -t "$table" -F "$ch" 2>/dev/null || true
                "$bin" -w 5 -t "$table" -X "$ch" 2>/dev/null || true
            fi
        done
    }

    _leg_ipt4=""
    for _cand in "${VPN_IPTABLES_BIN:-}" iptables-nft iptables-legacy iptables; do
        [[ -n "$_cand" ]] && command -v "$_cand" >/dev/null 2>&1 && { _leg_ipt4="$_cand"; break; }
    done
    _leg_ipt6=""
    if [[ -n "${VPN_IP6TABLES_BIN:-}" ]]; then
        _leg_ipt6="$VPN_IP6TABLES_BIN"
    else
        case "$_leg_ipt4" in
            *iptables-nft)    _leg_ipt6="${_leg_ipt4/iptables-nft/ip6tables-nft}" ;;
            *iptables-legacy) _leg_ipt6="${_leg_ipt4/iptables-legacy/ip6tables-legacy}" ;;
            *)                _leg_ipt6="ip6tables" ;;
        esac
    fi
    if [[ -n "$_leg_ipt4" ]]; then
        for _leg_pair in "OUTPUT:DEVINFRA_OUT" "FORWARD:DEVINFRA_FWD"; do
            _lp="${_leg_pair%%:*}"
            _lc="${_leg_pair#*:}"
            while "$_leg_ipt4" -w 5 -t filter -D "$_lp" -j "$_lc" 2>/dev/null; do :; done
        done
        for _leg_pair in "OUTPUT:DEVINFRA_DNS_NAT" "POSTROUTING:DEVINFRA_MASQ"; do
            _lp="${_leg_pair%%:*}"
            _lc="${_leg_pair#*:}"
            while "$_leg_ipt4" -w 5 -t nat -D "$_lp" -j "$_lc" 2>/dev/null; do :; done
        done
        while "$_leg_ipt4" -w 5 -t mangle -D FORWARD -j DEVINFRA_MSS 2>/dev/null; do :; done
        _leg_delete_chains "$_leg_ipt4" filter DEVINFRA_OUT DEVINFRA_BS DEVINFRA_CP DEVINFRA_FWD DEVINFRA_PROBE
        _leg_delete_chains "$_leg_ipt4" nat DEVINFRA_DNS_NAT DEVINFRA_MASQ
        _leg_delete_chains "$_leg_ipt4" mangle DEVINFRA_MSS
    fi
    if [[ -n "$_leg_ipt6" ]] && command -v "$_leg_ipt6" >/dev/null 2>&1; then
        for _leg_pair in "OUTPUT:DEVINFRA_OUT6" "FORWARD:DEVINFRA_FWD6"; do
            _lp="${_leg_pair%%:*}"
            _lc="${_leg_pair#*:}"
            while "$_leg_ipt6" -w 5 -t filter -D "$_lp" -j "$_lc" 2>/dev/null; do :; done
        done
        while "$_leg_ipt6" -w 5 -t mangle -D FORWARD -j DEVINFRA_MSS6 2>/dev/null; do :; done
        _leg_delete_chains "$_leg_ipt6" filter DEVINFRA_OUT6 DEVINFRA_FWD6
        _leg_delete_chains "$_leg_ipt6" mangle DEVINFRA_MSS6
    fi
fi
# === END LEGACY DEVINFRA MIGRATION ===

UPGRADE_COMMITTED=1

echo ""
echo "Installation complete!"
echo "Next steps:"
echo "  1. Edit subscription URL: sudo nano ${ETC_DIR}/vpn.env"
echo "  2. Start host VPN stack : sudo vpn-ctl start"
echo "  3. Verify full network  : vpn-ctl diag"
echo "  4. Open local dashboard : http://127.0.0.1:9099"
