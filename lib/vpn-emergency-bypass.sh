#!/usr/bin/env bash
# ==============================================================================
# host-vpn — Polkit Emergency Bypass Helper (D3, OPS-12)
#
# Invoked strictly via Polkit `pkexec` (auth_admin) when the user explicitly
# approves bypassing a dead VPN with their administrator password.
#
# Security guarantees:
#   - Hardcoded trusted PATH and sanitized shell environment (ignores all caller
#     overrides including HOST_VPN_LIB_DIR, VPN_CTL_BIN, HOST_VPN_ENV_FILE, and
#     VPN_PKEXEC_ALLOW_NONROOT_TEST).
#   - Ignores ALL untrusted CLI arguments (single fixed action: vpn-ctl direct).
#   - Unconditionally enforces EUID == 0 and honors VPN_PKEXEC_BYPASS=0 in vpn.env.
#   - Audits every invocation (including sanitized PKEXEC_UID) to syslog via logger.
# ==============================================================================
set -euo pipefail

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
IFS=$' \t\n'
umask 077

# Strip any caller-controlled overrides before sourcing or exec'ing anything
unset BASH_ENV ENV CDPATH LD_PRELOAD LD_LIBRARY_PATH \
    HOST_VPN_LIB_DIR HOST_VPN_ETC_DIR HOST_VPN_ENV_FILE HOST_VPN_RUN_DIR \
    HOST_VPN_STATE_DIR HOST_VPN_LOG_DIR VPN_CTL_BIN VPN_PKEXEC_ALLOW_NONROOT_TEST \
    VPN_INIT_BACKEND VPN_DNS_BACKEND VPN_FW_BACKEND VPN_NOTIFY_BACKEND \
    VPN_ADAPTER_DRY_RUN VPN_IPTABLES_BIN VPN_IP6TABLES_BIN VPN_NFT_BIN \
    VPN_PKEXEC_BYPASS

if [[ "$EUID" -ne 0 || "$(id -u)" -ne 0 ]]; then
    echo "[vpn-emergency-bypass] ERROR: Must be executed as root via pkexec." >&2
    exit 1
fi

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}")"
readonly HOST_VPN_LIB_DIR="$(dirname "$SCRIPT_PATH")"
readonly HOST_VPN_ENV_FILE="/etc/host-vpn/vpn.env"

VPN_CTL_RESOLVED="/usr/local/bin/vpn-ctl"
if [[ ! -x "$VPN_CTL_RESOLVED" ]]; then
    VPN_CTL_RESOLVED="${HOST_VPN_LIB_DIR}/vpn-ctl.sh"
fi
readonly VPN_CTL_BIN="$VPN_CTL_RESOLVED"

if [[ ! -r "${HOST_VPN_LIB_DIR}/adapters.sh" ]]; then
    echo "[vpn-emergency-bypass] ERROR: Missing adapters library at ${HOST_VPN_LIB_DIR}/adapters.sh." >&2
    exit 1
fi

# shellcheck source=/dev/null
source "${HOST_VPN_LIB_DIR}/adapters.sh"

sanitize_proxy_env
load_host_vpn_env "$HOST_VPN_ENV_FILE" || true

_is_bypass_enabled() {
    local v="${1:-1}"
    v="${v,,}"
    case "$v" in
        1|true|yes|on) return 0 ;;
        0|false|no|off) return 1 ;;
        *) return 1 ;;
    esac
}

if ! _is_bypass_enabled "${VPN_PKEXEC_BYPASS:-1}"; then
    echo "[vpn-emergency-bypass] ERROR: Emergency pkexec bypass is disabled (VPN_PKEXEC_BYPASS=0)." >&2
    exit 1
fi

CALLER_UID="${PKEXEC_UID:-${SUDO_UID:-unknown}}"
[[ "$CALLER_UID" =~ ^[0-9]+$ ]] || CALLER_UID="unknown"
if command -v logger >/dev/null 2>&1; then
    logger -t host-vpn -p authpriv.notice \
        "Emergency VPN bypass authorized via pkexec by UID=${CALLER_UID}; switching host to DIRECT ISP egress." || true
fi

exec "$VPN_CTL_BIN" direct
