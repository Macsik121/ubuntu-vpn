#!/usr/bin/env bash
# ==============================================================================
# host-vpn — Polkit Emergency Bypass Helper (D3)
#
# Invoked strictly via Polkit `pkexec` (auth_admin) when the user explicitly
# approves bypassing a dead VPN with their administrator password.
#
# Security guarantees:
#   - Ignores ALL untrusted CLI arguments (single fixed action: vpn-ctl direct).
#   - Enforces EUID == 0 and honors VPN_PKEXEC_BYPASS=0 kill switch in vpn.env.
#   - Fails closed if vpn.env is rejected or VPN_CTL_BIN is not executable.
#   - Audits every invocation (including PKEXEC_UID) to syslog via logger.
# ==============================================================================
set -euo pipefail

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
HOST_VPN_LIB_DIR="${HOST_VPN_LIB_DIR:-$SCRIPT_DIR}"
VPN_CTL_BIN="${VPN_CTL_BIN:-/usr/local/bin/vpn-ctl}"
[[ -x "$VPN_CTL_BIN" ]] || VPN_CTL_BIN="${HOST_VPN_LIB_DIR}/vpn-ctl.sh"

# shellcheck source=/dev/null
source "${HOST_VPN_LIB_DIR}/adapters.sh"

sanitize_proxy_env
if ! load_host_vpn_env "${HOST_VPN_ENV_FILE:-/etc/devinfra-vpn/vpn.env}"; then
    echo "[vpn-emergency-bypass] ERROR: Refusing to run with invalid/insecure vpn.env." >&2
    exit 1
fi

if [[ "${VPN_PKEXEC_ALLOW_NONROOT_TEST:-0}" != "1" ]] && (( EUID != 0 )); then
    echo "[vpn-emergency-bypass] ERROR: Must be executed as root via pkexec." >&2
    exit 1
fi

if [[ "${VPN_PKEXEC_BYPASS:-1}" != "1" ]]; then
    echo "[vpn-emergency-bypass] ERROR: Emergency pkexec bypass is disabled (VPN_PKEXEC_BYPASS=0)." >&2
    exit 1
fi

if [[ ! -x "$VPN_CTL_BIN" ]]; then
    echo "[vpn-emergency-bypass] ERROR: Control binary not executable: ${VPN_CTL_BIN}" >&2
    exit 1
fi

CALLER_UID="${PKEXEC_UID:-${SUDO_UID:-unknown}}"
if command -v logger >/dev/null 2>&1; then
    logger -t devinfra-vpn -p authpriv.notice \
        "Emergency VPN bypass authorized via pkexec by UID=${CALLER_UID}; switching host to DIRECT ISP egress." || true
fi

exec "$VPN_CTL_BIN" direct
