#!/usr/bin/env bash
# ==============================================================================
# host-vpn — Tunnel-Only Browser & Host Consistency Verifier (Stage 4A)
#
# Checks whether host timezone, locale, DNS routing, and IPv6 policy match the
# active VPN tunnel exit GeoIP without leaking the real IP or mutating state.
# Queries GeoIP strictly over socks5h://127.0.0.1:${VPN_MIXED_PORT} (HTTPS only,
# SSRF-guarded, no redirects, no direct fallback).
# ==============================================================================
set -euo pipefail

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"

if [[ -r "${SCRIPT_DIR}/adapters.sh" ]]; then
    _DEFAULT_LIB_DIR="$SCRIPT_DIR"
elif [[ -r "${SCRIPT_DIR}/../lib/adapters.sh" ]]; then
    _DEFAULT_LIB_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)/lib"
else
    _DEFAULT_LIB_DIR="${HOST_VPN_LIB_DIR:-/usr/local/lib/devinfra-vpn}"
fi

HOST_VPN_LIB_DIR="${HOST_VPN_LIB_DIR:-$_DEFAULT_LIB_DIR}"
ADAPTERS_FILE="${HOST_VPN_LIB_DIR}/adapters.sh"
if [[ ! -r "$ADAPTERS_FILE" && -r "${_DEFAULT_LIB_DIR}/adapters.sh" ]]; then
    ADAPTERS_FILE="${_DEFAULT_LIB_DIR}/adapters.sh"
fi
if [[ ! -r "$ADAPTERS_FILE" ]]; then
    echo "[consistency] ERROR: adapters.sh not found (checked ${ADAPTERS_FILE})." >&2
    exit 1
fi

if [[ -d "${HOST_VPN_LIB_DIR}/ubuntu_vpn" ]]; then
    UVPN_PKG_DIR="$HOST_VPN_LIB_DIR"
elif [[ -d "${_DEFAULT_LIB_DIR}/ubuntu_vpn" ]]; then
    UVPN_PKG_DIR="$_DEFAULT_LIB_DIR"
elif [[ -d "${SCRIPT_DIR}/../lib/ubuntu_vpn" ]]; then
    UVPN_PKG_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)/lib"
else
    UVPN_PKG_DIR="/usr/local/lib/devinfra-vpn"
fi

# shellcheck source=/dev/null
source "$ADAPTERS_FILE"

sanitize_proxy_env
load_host_vpn_env "${HOST_VPN_ENV_FILE:-/etc/devinfra-vpn/vpn.env}" || true

DRY_RUN=0
JSON_OUT=0

usage() {
    cat <<EOF
Usage: check-browser-consistency.sh [OPTIONS]

Verify host timezone, locale, DNS routing, and IPv6 policy consistency against
the active VPN tunnel exit GeoIP (strictly via local socks5h proxy, HTTPS only).

Options:
  --json       Emit a single-document JSON report to stdout
  --dry-run    Print planned consistency checks without network or system calls
  -h, --help   Show this help and exit
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)  DRY_RUN=1; shift ;;
        --json)     JSON_OUT=1; shift ;;
        -h|--help)  usage; exit 0 ;;
        *)
            echo "[consistency] ERROR: Unknown option '$1'." >&2
            usage >&2
            exit 2
            ;;
    esac
done

RUN_VPN_DIR="${HOST_VPN_RUN_DIR:-/run/devinfra-vpn}"
STATE_DIR="${HOST_VPN_STATE_DIR:-/var/lib/devinfra-vpn}"
MIXED_PORT="${VPN_MIXED_PORT:-2080}"
IPV6_MODE_RAW="${VPN_IPV6_MODE:-block}"
IPV6_MODE="${IPV6_MODE_RAW,,}"
SYNC_LOCALE=0
is_truthy "${VPN_SYNC_LOCALE:-0}" && SYNC_LOCALE=1

if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] check-browser-consistency plan:"
    echo "[dry-run]   1. Read VPN mode from ${RUN_VPN_DIR}/mode (refuse GeoIP probe if direct)"
    echo "[dry-run]   2. Validate VPN_GEOIP_API_URL (HTTPS only, SSRF-guarded via ubuntu_vpn.config)"
    echo "[dry-run]   3. Query GeoIP strictly via socks5h://127.0.0.1:${MIXED_PORT} (curl -4 --proto '=https', no -L)"
    echo "[dry-run]   4. Compare host timezone (timedatectl / /etc/timezone / /etc/localtime) vs exit_timezone"
    echo "[dry-run]   5. Compare host locale (${RUN_VPN_DIR}/locale.env / LC_ALL / LANG / locale) vs expected country locale (VPN_SYNC_LOCALE=${SYNC_LOCALE})"
    echo "[dry-run]   6. Inspect ${STATE_DIR}/config.active.json for DNS (dns-remote, hijack-dns) and IPv6 (mode=${IPV6_MODE})"
    echo "[dry-run]   7. Report MATCH / WARN / MISMATCH (browser JS APIs remain at profile/CDP layer)"
    exit 0
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "[consistency] ERROR: python3 is required." >&2
    exit 1
fi

if ! _is_valid_port "$MIXED_PORT"; then
    echo "[consistency] ERROR: Invalid VPN_MIXED_PORT '${MIXED_PORT}' (must be 1..65535)." >&2
    exit 1
fi

_MAX_GEOIP_BYTES=262144

_read_mode() {
    local mode_file="${RUN_VPN_DIR}/mode"
    local raw="strict"
    if [[ -r "$mode_file" && ! -L "$mode_file" ]]; then
        raw="$(tr -d '\r\n' < "$mode_file" 2>/dev/null | head -c 64 || true)"
        raw="$(printf '%s' "$raw" | tr -d '\000-\037\177')"
        raw="${raw#"${raw%%[![:space:]]*}"}"
        raw="${raw%"${raw##*[![:space:]]}"}"
    fi
    [[ -n "$raw" ]] || raw="strict"
    printf '%s' "${raw,,}"
}

_emit_report() {
    local geoip_body_path="$1"
    local mode_val="$2"
    local geoip_failed="$3"
    local early_error="$4"
    local geoip_source="$5"

    local py_rc=0
    python3 -E -s - \
        "$UVPN_PKG_DIR" \
        "$RUN_VPN_DIR" \
        "$STATE_DIR" \
        "$mode_val" \
        "$IPV6_MODE" \
        "$SYNC_LOCALE" \
        "$JSON_OUT" \
        "$geoip_failed" \
        "$early_error" \
        "$geoip_source" \
        "$geoip_body_path" <<'PY' || py_rc=$?
import json
import os
import re
import shutil
import stat
import subprocess
import sys

(
    pkg_dir,
    run_dir,
    state_dir,
    mode_val,
    ipv6_mode,
    sync_locale_raw,
    json_out_raw,
    geoip_failed_raw,
    early_error,
    geoip_source,
    geoip_body_path,
) = sys.argv[1:12]

sys.path.insert(0, pkg_dir)
from ubuntu_vpn.locale_sync import COUNTRY_LOCALE_MAP, _extract_geoip_fields, map_country_to_locale

sync_locale = sync_locale_raw == "1"
json_out = json_out_raw == "1"
geoip_failed = geoip_failed_raw == "1"

_ANSI_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


def clean_str(val):
    if val is None:
        return ""
    s = str(val)
    s = _ANSI_OSC_RE.sub("", s)
    s = _ANSI_CSI_RE.sub("", s)
    s = s.replace("\x1b", "")
    s = _CTRL_RE.sub("", s)
    return s.strip()


def read_regular_text(path):
    """Returns (content_or_None, error_kind) where error_kind is None|'missing'|'perm'|'unsafe'|'io'."""
    if not os.path.lexists(path):
        return None, "missing"
    try:
        st = os.lstat(path)
    except PermissionError:
        return None, "perm"
    except OSError:
        return None, "io"
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return None, "unsafe"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except PermissionError:
        return None, "perm"
    except OSError:
        return None, "io"
    try:
        with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as f:
            return f.read(), None
    except PermissionError:
        return None, "perm"
    except OSError:
        return None, "io"


def detect_host_timezone():
    td_bin = shutil.which("timedatectl")
    if td_bin:
        try:
            res = subprocess.run(
                [td_bin, "show", "-p", "Timezone", "--value"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if res.returncode == 0:
                tz = clean_str(res.stdout)
                if tz:
                    return tz
        except (OSError, subprocess.SubprocessError):
            pass

    tz_text, tz_err = read_regular_text("/etc/timezone")
    if tz_err is None and tz_text:
        for line in tz_text.splitlines():
            cand = clean_str(line)
            if cand and not cand.startswith("#"):
                return cand

    try:
        resolved = os.path.realpath("/etc/localtime")
        if "/zoneinfo/" in resolved:
            cand = clean_str(resolved.split("/zoneinfo/", 1)[1])
            if cand:
                return cand
    except OSError:
        pass
    return ""


def parse_locale_kv(text):
    lc_all = ""
    lang = ""
    for line in (text or "").splitlines():
        s = clean_str(line)
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        k = k.strip()
        if k.startswith("export "):
            k = k[len("export "):].strip()
        v = clean_str(v.strip().strip('"').strip("'"))
        if k == "LC_ALL" and v:
            lc_all = v
        elif k == "LANG" and v and not lang:
            lang = v
    return lc_all or lang


def detect_host_locale():
    loc_env_text, loc_env_err = read_regular_text(os.path.join(run_dir, "locale.env"))
    if loc_env_err is None and loc_env_text:
        val = parse_locale_kv(loc_env_text)
        if val:
            return val

    for key in ("LC_ALL", "LANG"):
        val = clean_str(os.environ.get(key))
        if val:
            return val

    loc_bin = shutil.which("locale")
    if loc_bin:
        try:
            res = subprocess.run([loc_bin], capture_output=True, text=True, timeout=3)
            if res.returncode == 0:
                val = parse_locale_kv(res.stdout)
                if val:
                    return val
        except (OSError, subprocess.SubprocessError):
            pass
    return ""


def normalize_locale_pair(raw):
    cleaned = clean_str(raw)
    if not cleaned:
        return "", ""
    base = cleaned.split("@", 1)[0].split(".", 1)[0].strip()
    upper = base.upper()
    if upper in ("", "C", "POSIX"):
        return "", ""
    norm = base.replace("-", "_")
    if "_" in norm:
        lang, cc = norm.split("_", 1)
        return lang.lower(), cc.upper()
    return norm.lower(), ""


def locales_match(host_loc, exp_loc):
    hl, hc = normalize_locale_pair(host_loc)
    el, ec = normalize_locale_pair(exp_loc)
    if not hl or not el:
        return False
    if hl != el:
        return False
    if ec and hc:
        return hc == ec
    return True


def inspect_active_config(cfg_path, ipv6_mode_val):
    raw_text, err = read_regular_text(cfg_path)
    if err == "perm":
        hint = f"Cannot read {cfg_path} (permission denied); run with sudo for DNS/IPv6 config inspection."
        return "WARN", "WARN", [hint]
    if err == "missing":
        hint = f"Active config {cfg_path} not found; run with sudo once VPN is configured for DNS/IPv6 inspection."
        return "WARN", "WARN", [hint]
    if err is not None or raw_text is None:
        return "WARN", "WARN", [f"Unable to read {cfg_path} safely ({err}); run with sudo to inspect DNS/IPv6 config."]

    try:
        cfg = json.loads(raw_text)
    except ValueError as exc:
        msg = f"Invalid JSON in {cfg_path}: {clean_str(exc)}"
        return "MISMATCH", "MISMATCH", [msg]
    if not isinstance(cfg, dict):
        msg = f"Unexpected non-object JSON in {cfg_path}."
        return "MISMATCH", "MISMATCH", [msg]

    warns = []
    route = cfg.get("route") if isinstance(cfg.get("route"), dict) else {}
    dns = cfg.get("dns") if isinstance(cfg.get("dns"), dict) else {}
    rules = route.get("rules") if isinstance(route.get("rules"), list) else []
    inbounds = cfg.get("inbounds") if isinstance(cfg.get("inbounds"), list) else []

    dns_issues = []
    if route.get("default_domain_resolver") != "dns-remote":
        dns_issues.append(f"route.default_domain_resolver={clean_str(route.get('default_domain_resolver')) or 'unset'}")
    if dns.get("final") != "dns-remote":
        dns_issues.append(f"dns.final={clean_str(dns.get('final')) or 'unset'}")
    has_hijack_dns = any(isinstance(r, dict) and r.get("action") == "hijack-dns" for r in rules)
    if not has_hijack_dns:
        dns_issues.append("missing hijack-dns route rule")
    if dns_issues:
        dns_status = "MISMATCH"
        warns.append("DNS config mismatch: " + ", ".join(dns_issues) + ".")
    else:
        dns_status = "MATCH"

    if ipv6_mode_val == "block":
        v6_issues = []
        if dns.get("strategy") != "ipv4_only":
            v6_issues.append(f"dns.strategy={clean_str(dns.get('strategy')) or 'unset'}")
        has_v6_reject = any(
            isinstance(r, dict) and r.get("ip_version") == 6 and r.get("action") == "reject"
            for r in rules
        )
        if not has_v6_reject:
            v6_issues.append("missing ip_version=6 reject rule")
        if v6_issues:
            ipv6_status = "MISMATCH"
            warns.append("IPv6 block mismatch: " + ", ".join(v6_issues) + ".")
        else:
            ipv6_status = "MATCH"
    elif ipv6_mode_val == "tunnel":
        has_tun_v6 = False
        for ib in inbounds:
            if not isinstance(ib, dict) or str(ib.get("type") or "").lower() != "tun":
                continue
            addrs = ib.get("address")
            if isinstance(addrs, list) and any(":" in str(a) for a in addrs):
                has_tun_v6 = True
                break
            if isinstance(ib.get("inet6_address"), str) and ":" in ib.get("inet6_address"):
                has_tun_v6 = True
                break
            if isinstance(ib.get("inet6_address"), list) and any(":" in str(a) for a in ib.get("inet6_address")):
                has_tun_v6 = True
                break
        if has_tun_v6:
            ipv6_status = "MATCH"
        else:
            ipv6_status = "MISMATCH"
            warns.append("IPv6 tunnel mismatch: VPN_IPV6_MODE=tunnel but tun inbound has no IPv6 address.")
    else:
        ipv6_status = "MISMATCH"
        warns.append(f"Invalid VPN_IPV6_MODE='{clean_str(ipv6_mode_val)}' (expected 'block' or 'tunnel').")

    return dns_status, ipv6_status, warns


warnings = []
mode_clean = clean_str(mode_val) or "strict"
ipv6_clean = clean_str(ipv6_mode) or "block"

exit_ip = ""
exit_country = ""
exit_timezone = ""
host_timezone = ""
timezone_status = "MISMATCH"
host_locale = ""
expected_locale = ""
locale_status = "MISMATCH"
dns_status = "WARN"
ipv6_status = "WARN"

if early_error:
    warnings.append(clean_str(early_error))
    # Still avoid false MATCH or network access when mode=direct or GeoIP URL rejected.
    if mode_clean == "direct":
        host_timezone = ""
        host_locale = ""
    dns_status = "WARN"
    ipv6_status = "WARN"
    overall = "MISMATCH"
else:
    raw_body = ""
    if geoip_body_path and os.path.isfile(geoip_body_path):
        with open(geoip_body_path, "r", encoding="utf-8", errors="replace") as f:
            raw_body = f.read()
    try:
        geoip_data = json.loads(raw_body) if raw_body.strip() else {}
    except ValueError:
        geoip_data = {}
    if not isinstance(geoip_data, dict):
        geoip_data = {}

    raw_tz, raw_cc = _extract_geoip_fields(geoip_data)
    exit_ip = clean_str(geoip_data.get("ip") or geoip_data.get("query") or "")
    exit_country = clean_str(raw_cc).upper()
    exit_timezone = clean_str(raw_tz)

    host_timezone = detect_host_timezone()
    if exit_timezone and host_timezone and host_timezone == exit_timezone:
        timezone_status = "MATCH"
    else:
        timezone_status = "MISMATCH"
        warnings.append(
            f"Timezone mismatch (host={host_timezone or 'unknown'}, exit={exit_timezone or 'unknown'}): "
            "run 'sudo vpn-ctl locale-sync apply' and disable GNOME Automatic Time Zone "
            "(gsettings set org.gnome.desktop.datetime automatic-timezone false)."
        )

    host_locale = detect_host_locale()
    if exit_country:
        expected_locale = map_country_to_locale(exit_country)
        if exit_country not in COUNTRY_LOCALE_MAP:
            locale_status = "WARN"
            warnings.append(
                f"No exact locale mapping for exit country '{exit_country}'; defaulted expected_locale={expected_locale}. "
                "Verify browser profile Accept-Language / navigator.languages manually."
            )
        elif locales_match(host_locale, expected_locale):
            locale_status = "MATCH"
        elif sync_locale:
            locale_status = "MISMATCH"
            warnings.append(
                f"Locale mismatch (host={host_locale or 'unknown'}, expected={expected_locale}, VPN_SYNC_LOCALE=1): "
                "run 'sudo vpn-ctl locale-sync apply' and align browser profile Accept-Language / navigator.languages."
            )
        else:
            locale_status = "WARN"
            warnings.append(
                f"Locale differs (host={host_locale or 'unknown'}, expected={expected_locale}, VPN_SYNC_LOCALE=0): "
                "match browser profile Accept-Language / navigator.languages or enable VPN_SYNC_LOCALE=1."
            )
    else:
        locale_status = "WARN"
        warnings.append(
            "Exit country unavailable from GeoIP response; verify locale and browser Accept-Language manually."
        )

    cfg_path = os.path.join(state_dir, "config.active.json")
    dns_status, ipv6_status, cfg_warns = inspect_active_config(cfg_path, ipv6_clean)
    warnings.extend(cfg_warns)

    statuses = (timezone_status, locale_status, dns_status, ipv6_status)
    if geoip_failed or "MISMATCH" in statuses:
        overall = "MISMATCH"
    elif "WARN" in statuses:
        overall = "WARN"
    else:
        overall = "MATCH"

report = {
    "mode": mode_clean,
    "exit_ip": exit_ip,
    "exit_country": exit_country,
    "exit_timezone": exit_timezone,
    "host_timezone": host_timezone,
    "timezone_status": timezone_status,
    "host_locale": host_locale,
    "expected_locale": expected_locale,
    "locale_status": locale_status,
    "dns_status": dns_status,
    "ipv6_mode": ipv6_clean,
    "ipv6_status": ipv6_status,
    "overall": overall,
    "warnings": warnings,
}

if json_out:
    print(json.dumps(report, indent=2, ensure_ascii=False))
else:
    print("Browser & Host Consistency Check")
    print(f"  Mode          : {mode_clean}")
    if geoip_source:
        print(f"  GeoIP Source  : {clean_str(geoip_source)}")
    print(f"  Exit IP       : {exit_ip or 'n/a'}")
    print(f"  Exit Country  : {exit_country or 'n/a'}")
    print(f"  Exit Timezone : {exit_timezone or 'n/a'}")
    print(f"  Timezone      : {timezone_status} (host={host_timezone or 'unknown'}, exit={exit_timezone or 'unknown'})")
    print(f"  Locale        : {locale_status} (host={host_locale or 'unknown'}, expected={expected_locale or 'n/a'}, sync_locale={int(sync_locale)})")
    print(f"  DNS           : {dns_status}")
    print(f"  IPv6          : {ipv6_status} (mode={ipv6_clean})")
    print(f"  Overall       : {overall}")
    if warnings:
        print("  Warnings:")
        for w in warnings:
            print(f"    - {w}")
    print("  Browser Layer : JS Intl.DateTimeFormat, navigator.languages, Geolocation API, and WebRTC")
    print("                  belong to the browser profile/CDP extension layer.")

raise SystemExit(1 if overall == "MISMATCH" else 0)
PY
    return "$py_rc"
}

VPN_MODE="$(_read_mode)"

if [[ "$VPN_MODE" == "direct" ]]; then
    _emit_report "" "$VPN_MODE" "1" "VPN is in DIRECT mode; refusing GeoIP probe to prevent real IP exposure." ""
    exit $?
fi

# Validate VPN_GEOIP_API_URL strictly via ubuntu_vpn.config (HTTPS only, SSRF-guarded).
VAL_OUT=""
VAL_RC=0
VAL_OUT="$(python3 -E -s - "$UVPN_PKG_DIR" <<'PY'
import sys

sys.path.insert(0, sys.argv[1])
from ubuntu_vpn.config import DEFAULT_GEOIP_API_URL, FALLBACK_GEOIP_API_URL, get_geoip_api_url
from ubuntu_vpn.locale_sync import validate_geoip_url

primary = get_geoip_api_url()
ok, reason = validate_geoip_url(primary)
if not ok:
    print(f"ERR\tRejected unsafe VPN_GEOIP_API_URL '{primary}': {reason}")
    raise SystemExit(1)

fallback = ""
if primary.rstrip("/") == DEFAULT_GEOIP_API_URL.rstrip("/"):
    fb_ok, _fb_reason = validate_geoip_url(FALLBACK_GEOIP_API_URL)
    if fb_ok:
        fallback = FALLBACK_GEOIP_API_URL
print(f"OK\t{primary}\t{fallback}")
PY
)" || VAL_RC=$?

if [[ "$VAL_RC" -ne 0 ]]; then
    ERR_MSG="${VAL_OUT#ERR$'\t'}"
    [[ -n "$ERR_MSG" ]] || ERR_MSG="Rejected unsafe VPN_GEOIP_API_URL."
    _emit_report "" "$VPN_MODE" "1" "$ERR_MSG" ""
    exit $?
fi

IFS=$'\t' read -r _val_tag PRIMARY_URL FALLBACK_URL <<< "$VAL_OUT"

if ! command -v curl >/dev/null 2>&1; then
    _emit_report "" "$VPN_MODE" "1" "curl not found; cannot query GeoIP through tunnel." ""
    exit $?
fi

CANDIDATES=("$PRIMARY_URL")
if [[ -n "$FALLBACK_URL" ]]; then
    CANDIDATES+=("$FALLBACK_URL")
fi

_check_geoip_payload() {
    local body_path="$1"
    python3 -E -s - "$UVPN_PKG_DIR" "$_MAX_GEOIP_BYTES" "$body_path" <<'PY'
import json
import sys

pkg_dir, max_bytes, body_path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
sys.path.insert(0, pkg_dir)
from ubuntu_vpn.locale_sync import _extract_geoip_fields

with open(body_path, "rb") as f:
    raw_bytes = f.read(max_bytes + 1)
if len(raw_bytes) > max_bytes:
    raise SystemExit(2)
try:
    data = json.loads(raw_bytes.decode("utf-8", errors="replace"))
except ValueError:
    raise SystemExit(3)
if not isinstance(data, dict):
    raise SystemExit(3)
tz, _cc = _extract_geoip_fields(data)
if not tz:
    raise SystemExit(4)
raise SystemExit(0)
PY
}

ERR_TMP=""
BODY_TMP=""
trap 'rm -f -- "$ERR_TMP" "$BODY_TMP" 2>/dev/null || true' EXIT
ERR_TMP="$(mktemp "${TMPDIR:-/tmp}/host-vpn-consistency.err.XXXXXX")"
BODY_TMP="$(mktemp "${TMPDIR:-/tmp}/host-vpn-consistency.body.XXXXXX")"

GEOIP_OK=0
GEOIP_SOURCE=""
LAST_ERR=""

for url in "${CANDIDATES[@]}"; do
    : > "$ERR_TMP"
    : > "$BODY_TMP"
    curl_rc=0
    curl -4 -fsS --connect-timeout 4 --max-time 8 --max-filesize "$_MAX_GEOIP_BYTES" --proto '=https' \
        --proxy "socks5h://127.0.0.1:${MIXED_PORT}" "$url" \
        >"$BODY_TMP" 2>"$ERR_TMP" || curl_rc=$?
    if [[ "$curl_rc" -eq 0 ]]; then
        chk_rc=0
        _check_geoip_payload "$BODY_TMP" || chk_rc=$?
        if [[ "$chk_rc" -eq 0 ]]; then
            GEOIP_OK=1
            GEOIP_SOURCE="$url"
            break
        elif [[ "$chk_rc" -eq 2 ]]; then
            LAST_ERR="${url}: GeoIP response exceeded ${_MAX_GEOIP_BYTES} bytes"
        elif [[ "$chk_rc" -eq 4 ]]; then
            LAST_ERR="${url}: GeoIP response missing timezone field"
        else
            LAST_ERR="${url}: invalid GeoIP JSON response"
        fi
    else
        err_snip="$(tr '\r\n' ' ' < "$ERR_TMP" 2>/dev/null | head -c 240 || true)"
        LAST_ERR="${url}: ${err_snip:-curl exited ${curl_rc}}"
    fi
done

if [[ "$GEOIP_OK" -ne 1 ]]; then
    _emit_report "" "$VPN_MODE" "1" "GeoIP lookup through tunnel failed (${LAST_ERR})." ""
    exit $?
fi

_emit_report "$BODY_TMP" "$VPN_MODE" "0" "" "$GEOIP_SOURCE"
exit $?
