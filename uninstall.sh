#!/usr/bin/env bash
# ==============================================================================
# host-vpn — Clean Native Linux Host Uninstaller
#
# Removes hooks and persists mode=direct BEFORE stopping services and tearing
# down dedicated HOSTVPN_* chains & DNS rules. Refuses to delete vpn-ctl,
# LIB_DIR, or RUN_DIR if teardown fails (unless --force is passed) to prevent
# lock-out. Always removes vpnstatus from systemd-journal if present (D4).
# ==============================================================================
set -euo pipefail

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

PURGE=0
DRY_RUN=0
FORCE=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --purge)   PURGE=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --force)   FORCE=1; shift ;;
        -h|--help)
            echo "Usage: sudo ./uninstall.sh [--purge] [--force] [--dry-run]"
            exit 0
            ;;
        *) echo "Unknown option: $1" >&2; exit 1 ;;
    esac
done

if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
    echo "[uninstall] ERROR: Root privileges required. Run: sudo ./uninstall.sh" >&2
    exit 1
fi

UNITS=(
    host-vpn.target
    host-vpn-killswitch.service
    host-vpn-killswitch-failclosed.service
    host-vpn-sing-box.service
    host-vpn-updater.service
    host-vpn-updater.timer
    host-vpn-watchdog.service
    host-vpn-status.service
)

V4_CHAIN_SPECS=(
    "filter:OUTPUT:HOSTVPN_OUT"
    "filter::HOSTVPN_BS"
    "filter:FORWARD:HOSTVPN_FWD"
    "mangle:FORWARD:HOSTVPN_MSS"
    "nat:OUTPUT:HOSTVPN_DNS_NAT"
    "nat:POSTROUTING:HOSTVPN_MASQ"
)
V6_CHAIN_SPECS=(
    "filter:OUTPUT:HOSTVPN_OUT6"
    "filter:FORWARD:HOSTVPN_FWD6"
    "mangle:FORWARD:HOSTVPN_MSS"
)

_has_hostvpn_chain() {
    local b spec tbl _parent ch
    for b in iptables-nft iptables-legacy iptables; do
        command -v "$b" >/dev/null 2>&1 || continue
        for spec in "${V4_CHAIN_SPECS[@]}"; do
            IFS=':' read -r tbl _parent ch <<< "$spec"
            "$b" -t "$tbl" -nL "$ch" >/dev/null 2>&1 && return 0
        done
    done
    for b in ip6tables-nft ip6tables-legacy ip6tables; do
        command -v "$b" >/dev/null 2>&1 || continue
        for spec in "${V6_CHAIN_SPECS[@]}"; do
            IFS=':' read -r tbl _parent ch <<< "$spec"
            "$b" -t "$tbl" -nL "$ch" >/dev/null 2>&1 && return 0
        done
    done
    return 1
}

_unlink_flush_delete_chain() {
    local bin="$1" tbl="$2" parent="$3" ch="$4" i rc=0
    if [[ -n "$parent" ]]; then
        for ((i = 0; i < 20; i++)); do
            "$bin" -t "$tbl" -D "$parent" -j "$ch" 2>/dev/null || break
        done
    fi
    if "$bin" -t "$tbl" -nL "$ch" >/dev/null 2>&1; then
        "$bin" -t "$tbl" -F "$ch" || rc=1
        "$bin" -t "$tbl" -X "$ch" || rc=1
    fi
    return "$rc"
}

_remove_all_hostvpn_chains() {
    local b spec tbl parent ch rc=0
    for b in iptables-nft iptables-legacy iptables; do
        command -v "$b" >/dev/null 2>&1 || continue
        for spec in "${V4_CHAIN_SPECS[@]}"; do
            IFS=':' read -r tbl parent ch <<< "$spec"
            _unlink_flush_delete_chain "$b" "$tbl" "$parent" "$ch" || rc=1
        done
    done
    for b in ip6tables-nft ip6tables-legacy ip6tables; do
        command -v "$b" >/dev/null 2>&1 || continue
        for spec in "${V6_CHAIN_SPECS[@]}"; do
            IFS=':' read -r tbl parent ch <<< "$spec"
            _unlink_flush_delete_chain "$b" "$tbl" "$parent" "$ch" || rc=1
        done
    done
    return "$rc"
}

_restore_all_rp_filter() {
    command -v sysctl >/dev/null 2>&1 || return 0
    local orig="" line iface val f
    if [[ -r "${RUN_DIR}/orig_all_rp_filter" ]]; then
        IFS= read -r orig < "${RUN_DIR}/orig_all_rp_filter" || true
        orig="${orig//[[:space:]]/}"
        [[ "$orig" =~ ^[0-2]$ ]] && sysctl -w "net.ipv4.conf.all.rp_filter=${orig}" >/dev/null 2>&1 || true
    fi
    if [[ -r "${RUN_DIR}/orig_bridge_rp_filter" ]]; then
        while IFS= read -r line || [[ -n "$line" ]]; do
            line="${line%$'\r'}"
            [[ -n "$line" ]] || continue
            if [[ "$line" =~ ^([a-zA-Z0-9_.-]+)[=:[:space:]]+([0-2])$ ]]; then
                iface="${BASH_REMATCH[1]}"
                val="${BASH_REMATCH[2]}"
                sysctl -w "net.ipv4.conf.${iface}.rp_filter=${val}" >/dev/null 2>&1 || true
            fi
        done < "${RUN_DIR}/orig_bridge_rp_filter"
    fi
    for f in "${RUN_DIR}"/orig_rp_filter_*; do
        [[ -r "$f" ]] || continue
        iface="${f##*/orig_rp_filter_}"
        IFS= read -r val < "$f" || true
        val="${val//[[:space:]]/}"
        if [[ "$iface" =~ ^[a-zA-Z0-9_.-]+$ && "$val" =~ ^[0-2]$ ]]; then
            sysctl -w "net.ipv4.conf.${iface}.rp_filter=${val}" >/dev/null 2>&1 || true
        fi
    done
}

_remove_vpnstatus_from_journal() {
    if id -u vpnstatus >/dev/null 2>&1 && id -nG vpnstatus 2>/dev/null | tr ' ' '\n' | grep -Fxq systemd-journal; then
        if command -v gpasswd >/dev/null 2>&1; then
            gpasswd -d vpnstatus systemd-journal >/dev/null 2>&1 || true
        elif command -v deluser >/dev/null 2>&1; then
            deluser vpnstatus systemd-journal >/dev/null 2>&1 || true
        fi
        echo "[uninstall] Removed vpnstatus from systemd-journal group."
    fi
}

_set_mode_direct() {
    [[ -d "$RUN_DIR" ]] || return 0
    local tmp
    tmp="$(mktemp "${RUN_DIR}/.mode.XXXXXX")" || return 1
    if printf 'direct\n' > "$tmp" && chmod 0644 "$tmp" && mv -f "$tmp" "${RUN_DIR}/mode"; then
        return 0
    fi
    rm -f "$tmp"
    return 1
}

if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] Would remove hooks (${NM_HOOK_DIR}/90-host-vpn, ${SLEEP_HOOK_DIR}/host-vpn-sleep), set mode=direct, stop & disable (${UNITS[*]}), run teardown, delete all 8 HOSTVPN_* chains, restore saved rp_filter values, remove vpnstatus from systemd-journal, and remove units/Polkit/${BIN_DIR}/{vpn-ctl,vpn-diag}/${LIB_DIR}/${RUN_DIR}."
    [[ "$PURGE" -eq 1 ]] && echo "[dry-run] Would also purge ${ETC_DIR}, ${STATE_DIR}, ${LOG_DIR}, and vpnstatus user/group."
    exit 0
fi

# 1. Remove roaming & sleep hooks and persist mode=direct BEFORE teardown (prevents re-arm race)
rm -f "${NM_HOOK_DIR}/90-host-vpn" "${SLEEP_HOOK_DIR}/host-vpn-sleep"
_set_mode_direct || echo "[uninstall] WARNING: Could not set ${RUN_DIR}/mode to direct." >&2

# 2. Stop & disable services (systemd + best-effort non-systemd)
SYSTEMD_ACTIVE=0
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    SYSTEMD_ACTIVE=1
    systemctl stop "${UNITS[@]}" 2>/dev/null || true
    systemctl disable "${UNITS[@]}" 2>/dev/null || true
elif [[ -r "${LIB_DIR}/adapters.sh" ]]; then
    # shellcheck source=/dev/null
    source "${LIB_DIR}/adapters.sh"
    init_stop_stack >/dev/null 2>&1 || init_stop_singbox >/dev/null 2>&1 || true
fi

# 3. Run teardown WITHOUT swallowing failure (preserve rollback tooling unless --force)
TEARDOWN_FAILED=0
if [[ "$SYSTEMD_ACTIVE" -eq 0 ]] || _has_hostvpn_chain || [[ -s "${RUN_DIR}/resolv.conf.orig" ]] || [[ -e "${RUN_DIR}/orig_all_rp_filter" ]] || [[ -e "${RUN_DIR}/orig_bridge_rp_filter" ]]; then
    CTL_CMD=""
    if [[ -x "${BIN_DIR}/vpn-ctl" ]]; then
        CTL_CMD="${BIN_DIR}/vpn-ctl"
    elif [[ -x "${LIB_DIR}/vpn-ctl.sh" ]]; then
        CTL_CMD="${LIB_DIR}/vpn-ctl.sh"
    fi
    if [[ -n "$CTL_CMD" ]]; then
        if ! "$CTL_CMD" teardown; then
            TEARDOWN_FAILED=1
        fi
    fi
fi

# 4. Restore per-bridge rp_filter & explicitly unlink/flush/delete ALL 8 HOSTVPN_* chains
_restore_all_rp_filter
if ! _remove_all_hostvpn_chains; then
    TEARDOWN_FAILED=1
fi
if _has_hostvpn_chain; then
    TEARDOWN_FAILED=1
fi

if [[ "$TEARDOWN_FAILED" -ne 0 && "$FORCE" -eq 0 ]]; then
    cat >&2 <<EOF
[uninstall] ERROR: Firewall/DNS teardown did not complete cleanly!
[uninstall] Refusing to delete ${BIN_DIR}/vpn-ctl, ${LIB_DIR}, or ${RUN_DIR} to prevent network lock-out.
[uninstall] Rollback / recovery steps:
  1. Retry teardown : sudo ${BIN_DIR}/vpn-ctl teardown
  2. Inspect chains : sudo ${BIN_DIR}/vpn-ctl diag
  3. Restore DNS    : check ${RUN_DIR}/resolv.conf.orig before removing ${RUN_DIR}
  4. Override only if you accept manual cleanup: sudo ./uninstall.sh --force
EOF
    exit 1
elif [[ "$TEARDOWN_FAILED" -ne 0 ]]; then
    echo "[uninstall] WARNING: --force specified; continuing after teardown failure." >&2
fi

# 5. Always drop vpnstatus from systemd-journal if present from a prior install (D4)
_remove_vpnstatus_from_journal

# 6. Remove systemd units & clear failed unit state
for unit in "${UNITS[@]}"; do
    rm -f "${SYSTEMD_DIR}/${unit}"
done
if [[ "$SYSTEMD_ACTIVE" -eq 1 ]]; then
    systemctl daemon-reload 2>/dev/null || true
    systemctl reset-failed "${UNITS[@]}" 2>/dev/null || true
fi

# 7. Remove Polkit policy, symlinks, binaries, and runtime state
rm -f "${POLKIT_DIR}/io.hostvpn.vpn.policy"
rm -f "${BIN_DIR}/vpn-ctl" "${BIN_DIR}/vpn-diag"
rm -rf "${LIB_DIR}" "${RUN_DIR}"

if [[ "$PURGE" -eq 1 ]]; then
    rm -rf "${ETC_DIR}" "${STATE_DIR}" "${LOG_DIR}"
    if id -u vpnstatus >/dev/null 2>&1; then
        userdel vpnstatus 2>/dev/null || deluser vpnstatus 2>/dev/null || true
    fi
    if getent group vpnstatus >/dev/null 2>&1; then
        groupdel vpnstatus 2>/dev/null || delgroup vpnstatus 2>/dev/null || true
    fi
    echo "[uninstall] Purged config, state, log directories, and vpnstatus user/group."
else
    echo "[uninstall] Preserved ${ETC_DIR}, ${STATE_DIR}, and ${LOG_DIR} (re-run with --purge to delete configs, state, logs, and vpnstatus user)."
fi

echo "[uninstall] host-vpn removed cleanly; direct ISP networking restored."
