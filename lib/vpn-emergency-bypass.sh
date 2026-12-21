#!/usr/bin/env bash
# ==============================================================================
# host-vpn — Polkit Emergency Bypass Helper (D3)
#
# Invoked strictly via Polkit `pkexec` (auth_admin) when the user explicitly
# approves bypassing a dead VPN with their administrator password.
#
# Security guarantees:
#   - Hardcoded safe PATH; ignores caller-supplied path/binary/test env vars.
#   - Ignores ALL untrusted CLI arguments (single fixed action: vpn-ctl direct).
#   - Enforces EUID == 0 and honors VPN_PKEXEC_BYPASS=0 kill switch in vpn.env.
#   - Fails closed if vpn.env is rejected or control script is not executable.
#   - Audits every invocation (including PKEXEC_UID) to syslog via logger.
# ==============================================================================
set -euo pipefail

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
unset HOST_VPN_LIB_DIR VPN_CTL_BIN HOST_VPN_ENV_FILE VPN_PKEXEC_ALLOW_NONROOT_TEST

readonly SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
readonly FIXED_LIB_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
readonly FIXED_ENV_FILE="/etc/host-vpn/vpn.env"
readonly FIXED_CTL_BIN="${FIXED_LIB_DIR}/vpn-ctl.sh"

# shellcheck source=/dev/null
source "${FIXED_LIB_DIR}/adapters.sh"

sanitize_proxy_env
if ! load_host_vpn_env "$FIXED_ENV_FILE"; then
    echo "[vpn-emergency-bypass] ERROR: Refusing to run with invalid/insecure vpn.env." >&2
    exit 1
fi

if (( EUID != 0 )); then
    echo "[vpn-emergency-bypass] ERROR: Must be executed as root via pkexec." >&2
    exit 1
fi

if [[ "${VPN_PKEXEC_BYPASS:-1}" != "1" ]]; then
    echo "[vpn-emergency-bypass] ERROR: Emergency pkexec bypass is disabled (VPN_PKEXEC_BYPASS=0)." >&2
    exit 1
fi

if [[ ! -x "$FIXED_CTL_BIN" ]]; then
    echo "[vpn-emergency-bypass] ERROR: Control binary not executable: ${FIXED_CTL_BIN}" >&2
    exit 1
fi

CALLER_UID="${PKEXEC_UID:-${SUDO_UID:-unknown}}"
if command -v logger >/dev/null 2>&1; then
    logger -t host-vpn -p authpriv.notice \
        "Emergency VPN bypass authorized via pkexec by UID=${CALLER_UID}; switching host to DIRECT ISP egress." || true
fi

exec "$FIXED_CTL_BIN" direct
