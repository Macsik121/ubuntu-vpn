#!/usr/bin/env bash
# ==============================================================================
# host-vpn — Clean Native Linux Host Uninstaller
#
# Stops services, removes ONLY dedicated DEVINFRA_* iptables chains & reverts DNS
# (leaving host UFW / firewalld / Docker / Tailscale untouched), disables systemd
# units, and removes installed files. Use --purge to also delete /etc/devinfra-vpn.
# ==============================================================================
set -euo pipefail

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

PURGE=0
DRY_RUN=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --purge)   PURGE=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help)
            echo "Usage: sudo ./uninstall.sh [--purge] [--dry-run]"
            exit 0
            ;;
        *) echo "Unknown option: $1" >&2; exit 1 ;;
    esac
done

ALLOW_STAGE_NONROOT=0
if [[ "${VPN_INSTALL_ALLOW_NONROOT:-0}" == "1" && "$LIB_DIR" != "/usr/local/lib/devinfra-vpn" && "$ETC_DIR" != "/etc/devinfra-vpn" ]]; then
    ALLOW_STAGE_NONROOT=1
fi
if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 && "$ALLOW_STAGE_NONROOT" -ne 1 ]]; then
    echo "[uninstall] ERROR: Root privileges required. Run: sudo ./uninstall.sh" >&2
    exit 1
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] Would stop devinfra-vpn.target, run vpn-ctl teardown, remove systemd units, hooks, Polkit policy, and ${LIB_DIR} (including ubuntu_vpn package)."
    [[ "$PURGE" -eq 1 ]] && echo "[dry-run] Would also purge ${ETC_DIR}, ${STATE_DIR}, and ${LOG_DIR}."
    exit 0
fi

# 1. Stop services & tear down dedicated firewall/DNS rules cleanly
if [[ "${VPN_INIT_BACKEND:-auto}" != "none" ]] && command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    systemctl stop devinfra-vpn.target devinfra-sing-box.service devinfra-vpn-watchdog.service devinfra-vpn-status.service devinfra-vpn-updater.timer 2>/dev/null || true
    systemctl disable devinfra-vpn.target devinfra-vpn-killswitch.service devinfra-sing-box.service devinfra-vpn-watchdog.service devinfra-vpn-status.service devinfra-vpn-updater.timer 2>/dev/null || true
fi

if [[ "$ALLOW_STAGE_NONROOT" -ne 1 ]]; then
    if [[ -x "${BIN_DIR}/vpn-ctl" ]]; then
        "${BIN_DIR}/vpn-ctl" teardown 2>/dev/null || true
    elif [[ -x "${LIB_DIR}/vpn-ctl.sh" ]]; then
        "${LIB_DIR}/vpn-ctl.sh" teardown 2>/dev/null || true
    fi
fi

# 2. Remove systemd units
for unit in \
    devinfra-vpn.target \
    devinfra-vpn-killswitch.service \
    devinfra-sing-box.service \
    devinfra-vpn-updater.service \
    devinfra-vpn-updater.timer \
    devinfra-vpn-watchdog.service \
    devinfra-vpn-status.service; do
    rm -f "${SYSTEMD_DIR}/${unit}"
done
if [[ "${VPN_INIT_BACKEND:-auto}" != "none" ]] && command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    systemctl daemon-reload 2>/dev/null || true
fi

# 3. Remove Polkit policy, hooks, symlinks, ubuntu_vpn package, and binaries
rm -f "${POLKIT_DIR}/io.devinfra.vpn.policy"
rm -f "${NM_HOOK_DIR}/90-devinfra-vpn"
rm -f "${SLEEP_HOOK_DIR}/devinfra-vpn-sleep"
rm -f "${BIN_DIR}/vpn-ctl" "${BIN_DIR}/vpn-diag"
rm -rf "${LIB_DIR}/ubuntu_vpn" "${LIB_DIR}" "${RUN_DIR}"

if [[ "$PURGE" -eq 1 ]]; then
    rm -rf "${ETC_DIR}" "${STATE_DIR}" "${LOG_DIR}"
    echo "[uninstall] Purged config, state, and log directories."
else
    echo "[uninstall] Preserved ${ETC_DIR}/vpn.env (re-run with --purge to delete configs)."
fi

echo "[uninstall] host-vpn removed cleanly; direct ISP networking restored."
