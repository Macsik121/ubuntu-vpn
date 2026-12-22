"""ubuntu-vpn module: ubuntu_vpn.locale_sync (Python 3.10+ stdlib only).

Tunnel-only, fail-soft timezone and optional locale synchronization:
- Queries GeoIP strictly through socks5h://127.0.0.1:${VPN_MIXED_PORT}.
- Rejects direct mode, dry-run mode, non-HTTPS URLs, and SSRF targets.
- Validates IANA timezones with regex + realpath containment under ZONEINFO_DIR.
- Backs up original host timezone/locale ONCE to ${HOST_VPN_STATE_DIR}/locale_sync.orig.json (0600, O_NOFOLLOW).
- Supports systemd (timedatectl/localectl) and non-systemd fallback (/etc/localtime symlink + locale.env).
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
import urllib.parse
from typing import Any, Dict, Generator, List, Mapping, Optional, Tuple

from ubuntu_vpn import SCHEMA_VERSION
from ubuntu_vpn.config import (
    DEFAULT_GEOIP_API_URL,
    ETC_DIR,
    FALLBACK_GEOIP_API_URL,
    RUN_VPN_DIR,
    STATE_DIR,
    fsync_dir,
    get_geoip_api_url,
    get_sync_locale,
    get_sync_timezone,
    is_ssrf_host,
    is_truthy,
    load_host_vpn_env,
    safe_port,
    write_atomic_bytes,
)

BACKUP_FILENAME = "locale_sync.orig.json"
STATE_FILENAME = "locale_sync.json"
LOCALE_ENV_FILENAME = "locale.env"
LOCK_FILENAME = "locale_sync.lock"
_LOCK_TIMEOUT_SEC = 5.0
DEFAULT_ZONEINFO_DIR = "/usr/share/zoneinfo"
DEFAULT_ETC_LOCALTIME = "/etc/localtime"
DEFAULT_ETC_TIMEZONE = "/etc/timezone"
DEFAULT_SYSTEMD_MARKER = "/run/systemd/system"
_MAX_GEOIP_BYTES = 262144  # 256 KiB cap

_PROXY_ENV_KEYS: Tuple[str, ...] = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
)

_TZ_RE = re.compile(r"^[A-Za-z0-9_+.-]+(?:/[A-Za-z0-9_+.-]+)*$")
_LOCALE_RE = re.compile(r"^[a-z]{2}_[A-Z]{2}\.UTF-8$")
_SAFE_ORIG_LOCALE_RE = re.compile(r"^(?:[a-z]{2}_[A-Z]{2}\.[A-Za-z0-9-]+|C\.UTF-8|C|POSIX)$")

COUNTRY_LOCALE_MAP: Dict[str, str] = {
    "US": "en_US.UTF-8",
    "GB": "en_GB.UTF-8",
    "UK": "en_GB.UTF-8",
    "CA": "en_CA.UTF-8",
    "AU": "en_AU.UTF-8",
    "NZ": "en_NZ.UTF-8",
    "IE": "en_IE.UTF-8",
    "DE": "de_DE.UTF-8",
    "AT": "de_AT.UTF-8",
    "CH": "de_CH.UTF-8",
    "FR": "fr_FR.UTF-8",
    "BE": "fr_BE.UTF-8",
    "NL": "nl_NL.UTF-8",
    "FI": "fi_FI.UTF-8",
    "SE": "sv_SE.UTF-8",
    "NO": "nb_NO.UTF-8",
    "DK": "da_DK.UTF-8",
    "ES": "es_ES.UTF-8",
    "IT": "it_IT.UTF-8",
    "PT": "pt_PT.UTF-8",
    "BR": "pt_BR.UTF-8",
    "PL": "pl_PL.UTF-8",
    "CZ": "cs_CZ.UTF-8",
    "SK": "sk_SK.UTF-8",
    "HU": "hu_HU.UTF-8",
    "RO": "ro_RO.UTF-8",
    "BG": "bg_BG.UTF-8",
    "GR": "el_GR.UTF-8",
    "TR": "tr_TR.UTF-8",
    "UA": "uk_UA.UTF-8",
    "RU": "ru_RU.UTF-8",
    "KZ": "kk_KZ.UTF-8",
    "EE": "et_EE.UTF-8",
    "LV": "lv_LV.UTF-8",
    "LT": "lt_LT.UTF-8",
    "IS": "is_IS.UTF-8",
    "JP": "ja_JP.UTF-8",
    "KR": "ko_KR.UTF-8",
    "CN": "zh_CN.UTF-8",
    "TW": "zh_TW.UTF-8",
    "HK": "zh_HK.UTF-8",
    "SG": "en_SG.UTF-8",
    "IN": "en_IN.UTF-8",
    "IL": "he_IL.UTF-8",
    "AE": "ar_AE.UTF-8",
    "MX": "es_MX.UTF-8",
    "AR": "es_AR.UTF-8",
}


def _warn(msg: str) -> None:
    sys.stderr.write(f"[locale-sync] {msg}\n")


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _resolve_paths(
    *,
    run_dir: Optional[str] = None,
    state_dir: Optional[str] = None,
    zoneinfo_dir: Optional[str] = None,
    etc_localtime: Optional[str] = None,
    etc_timezone: Optional[str] = None,
    systemd_marker: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
    env_map = os.environ if env is None else env
    eff_run = run_dir or env_map.get("HOST_VPN_RUN_DIR") or RUN_VPN_DIR
    eff_state = state_dir or env_map.get("HOST_VPN_STATE_DIR") or STATE_DIR
    eff_zi = zoneinfo_dir or env_map.get("ZONEINFO_DIR") or DEFAULT_ZONEINFO_DIR
    return {
        "run_dir": eff_run,
        "state_dir": eff_state,
        "zoneinfo_dir": eff_zi,
        "etc_localtime": etc_localtime or DEFAULT_ETC_LOCALTIME,
        "etc_timezone": etc_timezone or DEFAULT_ETC_TIMEZONE,
        "systemd_marker": systemd_marker or DEFAULT_SYSTEMD_MARKER,
        "mode_path": os.path.join(eff_run, "mode"),
        "state_file_path": os.path.join(eff_run, "state"),
        "backup_path": os.path.join(eff_state, BACKUP_FILENAME),
        "state_path": os.path.join(eff_run, STATE_FILENAME),
        "locale_env_path": os.path.join(eff_run, LOCALE_ENV_FILENAME),
        "lock_path": os.path.join(eff_run, LOCK_FILENAME),
        "lock_fallback_path": os.path.join(eff_state, LOCK_FILENAME),
    }


def _open_lock_fd(lock_path: str) -> int:
    parent = os.path.dirname(os.path.abspath(lock_path)) or "."
    os.makedirs(parent, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(lock_path, flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"Lock path is not a regular file: {lock_path}")
        if (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            os.fchmod(fd, 0o600)
        return fd
    except Exception:
        os.close(fd)
        raise


@contextlib.contextmanager
def _locale_sync_lock(paths: Dict[str, str], timeout: float = _LOCK_TIMEOUT_SEC) -> Generator[None, None, None]:
    """Serialize locale_sync apply/revert mutations with an exclusive O_NOFOLLOW flock."""
    primary = paths["lock_path"]
    fallback = paths["lock_fallback_path"]
    try:
        fd = _open_lock_fd(primary)
        active_path = primary
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EROFS, errno.ENOENT) and fallback != primary:
            fd = _open_lock_fd(fallback)
            active_path = fallback
        else:
            raise
    deadline = time.monotonic() + max(0.0, float(timeout))
    step = 0.01
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as exc:
                if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
                    raise
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Timed out waiting for lock {active_path}") from exc
                time.sleep(step)
                step = min(step * 1.5, 0.1)
        try:
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
    finally:
        os.close(fd)


def _inactive_reason(paths: Dict[str, str]) -> str:
    """Return a non-empty reason if VPN mode/state indicates tunnel is stopped or direct."""
    mode_raw, _ = _read_regular_text(paths["mode_path"])
    if mode_raw is not None and mode_raw.strip().lower() == "direct":
        return "VPN mode is 'direct'"
    state_raw, _ = _read_regular_text(paths["state_file_path"])
    if state_raw is not None and state_raw.strip().upper() in {"STOPPED", "DOWN"}:
        return f"VPN state is '{state_raw.strip().upper()}'"
    return ""


def _read_regular_text(path: str) -> Tuple[Optional[str], Optional[str]]:
    """Read a regular non-symlink file using O_NOFOLLOW."""
    if not os.path.lexists(path):
        return None, None
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        return None, str(exc)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            return None, f"{path} is not a regular file"
        with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as f:
            return f.read(), None
    except OSError as exc:
        return None, str(exc)


def _read_regular_json(path: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    raw, err = _read_regular_text(path)
    if err is not None:
        return None, err
    if raw is None:
        return None, None
    try:
        data = json.loads(raw)
        if not isinstance(data, dict):
            return None, f"{path} does not contain a JSON object"
        return data, None
    except ValueError as exc:
        return None, str(exc)


def validate_geoip_url(url: str) -> Tuple[bool, str]:
    """Enforce HTTPS-only URL and reject private/loopback/link-local/metadata SSRF targets."""
    raw = (url or "").strip()
    if not raw or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return False, "empty or contains invalid whitespace/control characters"
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError as exc:
        return False, f"malformed URL: {exc}"
    if (parsed.scheme or "").lower() != "https":
        return False, f"scheme must be https (got {parsed.scheme!r})"
    if parsed.username or parsed.password:
        return False, "embedded userinfo is not allowed"
    try:
        port = parsed.port
    except ValueError:
        return False, "invalid port"
    if port is not None and not (1 <= port <= 65535):
        return False, f"port out of range: {port}"
    host = (parsed.hostname or "").strip()
    if not host:
        return False, "missing hostname"
    if is_ssrf_host(host):
        return False, f"host '{host}' rejected by SSRF guard"
    return True, ""


def validate_timezone(tz: str, zoneinfo_dir: str = DEFAULT_ZONEINFO_DIR) -> bool:
    """Validate IANA timezone string and enforce realpath containment under zoneinfo_dir."""
    cand = str(tz or "")
    if not cand or cand.startswith("/") or cand.endswith("/") or "\\" in cand:
        return False
    if not _TZ_RE.fullmatch(cand):
        return False
    segments = cand.split("/")
    if any(seg in ("", ".", "..") for seg in segments):
        return False
    try:
        zi_root = os.path.realpath(zoneinfo_dir)
        resolved = os.path.realpath(os.path.join(zi_root, cand))
        if os.path.commonpath([zi_root, resolved]) != zi_root or resolved == zi_root:
            return False
        return os.path.isfile(resolved)
    except (OSError, ValueError):
        return False


def validate_locale(loc: str) -> bool:
    """Validate normalized UTF-8 locale strictly against ^[a-z]{2}_[A-Z]{2}\\.UTF-8$."""
    return bool(_LOCALE_RE.fullmatch(str(loc or "")))


def map_country_to_locale(country_code: str) -> str:
    """Map 2-letter ISO country code to a validated UTF-8 locale (fallback en_US.UTF-8)."""
    cc = str(country_code or "").strip().upper()
    loc = COUNTRY_LOCALE_MAP.get(cc, "en_US.UTF-8")
    return loc if validate_locale(loc) else "en_US.UTF-8"


def _strip_proxy_env(env: Mapping[str, str]) -> Dict[str, str]:
    clean = dict(env)
    for key in _PROXY_ENV_KEYS:
        clean.pop(key, None)
    return clean


def _extract_geoip_fields(data: Mapping[str, Any]) -> Tuple[str, str]:
    loc_obj = data.get("location") if isinstance(data.get("location"), dict) else {}
    tz = str(data.get("timezone") or loc_obj.get("timezone") or "").strip()
    cc = str(
        data.get("country")
        or data.get("country_code")
        or loc_obj.get("country_code")
        or loc_obj.get("country")
        or ""
    ).strip()
    return tz, cc


def _fetch_geoip_url(
    curl_bin: str,
    url: str,
    mixed_port: int,
    clean_env: Mapping[str, str],
) -> Tuple[Optional[Dict[str, Any]], str]:
    cmd = [
        curl_bin,
        "-4",
        "--proxy",
        f"socks5h://127.0.0.1:{mixed_port}",
        "--proto",
        "=https",
        "--max-filesize",
        str(_MAX_GEOIP_BYTES),
        "-fsS",
        "--connect-timeout",
        "3",
        "--max-time",
        "5",
        url,
    ]
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=8,
            env=dict(clean_env),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, str(exc)
    if res.returncode != 0:
        return None, (res.stderr or f"curl exited {res.returncode}").strip()
    try:
        parsed = json.loads(res.stdout or "")
    except ValueError as exc:
        return None, f"invalid JSON: {exc}"
    if not isinstance(parsed, dict):
        return None, "GeoIP response is not a JSON object"
    return parsed, ""


def _fetch_geoip(env: Mapping[str, str]) -> Tuple[Optional[Dict[str, Any]], str, str]:
    primary_url = get_geoip_api_url(env)
    ok, reason = validate_geoip_url(primary_url)
    if not ok:
        return None, primary_url, f"WARNING: Rejected unsafe VPN_GEOIP_API_URL '{primary_url}': {reason}"

    curl_bin = shutil.which("curl")
    if not curl_bin:
        return None, primary_url, "WARNING: curl not found; skipping GeoIP lookup"

    candidates: List[str] = [primary_url]
    if primary_url.rstrip("/") == DEFAULT_GEOIP_API_URL.rstrip("/"):
        candidates.append(FALLBACK_GEOIP_API_URL)

    mixed_port = safe_port(env.get("VPN_MIXED_PORT"), 2080)
    clean_env = _strip_proxy_env(env)
    errors: List[str] = []
    for cand_url in candidates:
        ok_c, reason_c = validate_geoip_url(cand_url)
        if not ok_c:
            errors.append(f"{cand_url}: {reason_c}")
            continue
        data, err = _fetch_geoip_url(curl_bin, cand_url, mixed_port, clean_env)
        if data is not None:
            tz, _cc = _extract_geoip_fields(data)
            if tz:
                return data, cand_url, ""
            errors.append(f"{cand_url}: missing timezone field")
        else:
            errors.append(f"{cand_url}: {err}")
    return None, primary_url, "WARNING: GeoIP lookup failed (" + "; ".join(errors) + ")"


def _is_systemd_active(systemd_marker: str) -> bool:
    return os.path.isdir(systemd_marker) and bool(shutil.which("timedatectl"))


def _normalize_locale_token(raw: str) -> str:
    return str(raw or "").strip().lower().replace("-", "")


def _is_locale_installed(target_locale: str) -> bool:
    locale_bin = shutil.which("locale")
    if not locale_bin:
        return False
    try:
        res = subprocess.run([locale_bin, "-a"], capture_output=True, text=True, timeout=3)
    except (OSError, subprocess.SubprocessError):
        return False
    if res.returncode != 0:
        return False
    want = _normalize_locale_token(target_locale)
    for line in (res.stdout or "").splitlines():
        if _normalize_locale_token(line) == want:
            return True
    return False


def _extract_tz_from_target(target: str, zoneinfo_dir: str) -> str:
    raw = (target or "").strip()
    if not raw:
        return ""
    for prefix in (os.path.realpath(zoneinfo_dir), os.path.abspath(zoneinfo_dir), DEFAULT_ZONEINFO_DIR):
        p = prefix.rstrip("/") + "/"
        if raw.startswith(p):
            cand = raw[len(p) :]
            if validate_timezone(cand, zoneinfo_dir):
                return cand
    if validate_timezone(raw, zoneinfo_dir):
        return raw
    return ""


def _detect_current_timezone(
    *,
    use_systemd: bool,
    zoneinfo_dir: str,
    etc_localtime: str,
    etc_timezone: str,
) -> str:
    if use_systemd:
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
                    tz = (res.stdout or "").strip()
                    if tz and validate_timezone(tz, zoneinfo_dir):
                        return tz
            except (OSError, subprocess.SubprocessError):
                pass
    try:
        if os.path.islink(etc_localtime):
            tz = _extract_tz_from_target(os.readlink(etc_localtime), zoneinfo_dir)
            if tz:
                return tz
    except OSError:
        pass
    raw_tz, err = _read_regular_text(etc_timezone)
    if err is None and raw_tz:
        first_line = raw_tz.splitlines()[0].strip()
        if validate_timezone(first_line, zoneinfo_dir):
            return first_line
    return ""


def _parse_lang_assignment(text: str) -> str:
    for line in (text or "").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("System Locale:"):
            stripped = stripped.split(":", 1)[1].strip()
        for part in stripped.split():
            if part.startswith("LANG="):
                val = part.split("=", 1)[1].strip().strip('"').strip("'")
                if _SAFE_ORIG_LOCALE_RE.fullmatch(val):
                    return val
    return ""


def _detect_current_locale(*, use_systemd: bool, env: Mapping[str, str]) -> str:
    if use_systemd:
        lc_bin = shutil.which("localectl")
        if lc_bin:
            try:
                res = subprocess.run([lc_bin, "status"], capture_output=True, text=True, timeout=3)
                if res.returncode == 0:
                    loc = _parse_lang_assignment(res.stdout or "")
                    if loc:
                        return loc
            except (OSError, subprocess.SubprocessError):
                pass
    for path in ("/etc/default/locale", "/etc/locale.conf"):
        raw, err = _read_regular_text(path)
        if err is None and raw:
            loc = _parse_lang_assignment(raw)
            if loc:
                return loc
    env_lang = str(env.get("LANG") or "").strip()
    if _SAFE_ORIG_LOCALE_RE.fullmatch(env_lang):
        return env_lang
    return ""


def _atomic_swap_symlink(link_path: str, target: str) -> None:
    parent = os.path.dirname(os.path.abspath(link_path)) or "."
    os.makedirs(parent, exist_ok=True)
    tmp_path = os.path.join(parent, f".{os.path.basename(link_path)}.{os.getpid()}.{time.monotonic_ns()}.tmp")
    try:
        os.symlink(target, tmp_path)
        os.replace(tmp_path, link_path)
        fsync_dir(parent)
    finally:
        if os.path.lexists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _is_safe_zoneinfo_target(target: str, zoneinfo_dir: str) -> bool:
    if not target or any(ch in ("\x00", "\r", "\n") for ch in target):
        return False
    try:
        zi_root = os.path.realpath(zoneinfo_dir)
        resolved = os.path.realpath(target)
        return os.path.commonpath([zi_root, resolved]) == zi_root and resolved != zi_root and os.path.isfile(resolved)
    except (OSError, ValueError):
        return False


def _detect_gnome_auto_tz(env: Mapping[str, str], *, dry_run: bool = False) -> bool:
    if dry_run or is_truthy(env.get("VPN_LOCALE_SYNC_SKIP_GSETTINGS", "0")):
        return False
    gs_bin = shutil.which("gsettings")
    if not gs_bin:
        return False
    try:
        res = subprocess.run(
            [gs_bin, "get", "org.gnome.desktop.datetime", "automatic-timezone"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2,
        )
        return res.returncode == 0 and (res.stdout or "").strip().lower() == "true"
    except (OSError, subprocess.SubprocessError):
        return False


def _write_locale_env(path: str, loc: str) -> None:
    content = f"LANG={loc}\nLC_TIME={loc}\n"
    write_atomic_bytes(path, content.encode("utf-8"), mode=0o644)


def _write_runtime_state(path: str, payload: Dict[str, Any]) -> None:
    raw = (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    write_atomic_bytes(path, raw, mode=0o644)


def _ensure_backup_once(
    paths: Dict[str, str],
    *,
    use_systemd: bool,
    env: Mapping[str, str],
) -> bool:
    """Create locale_sync.orig.json (0600) strictly once; never overwrite an existing backup."""
    backup_path = paths["backup_path"]
    if os.path.lexists(backup_path):
        try:
            st = os.lstat(backup_path)
        except OSError as exc:
            _warn(f"WARNING: Cannot inspect existing backup {backup_path}: {exc}")
            return False
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            _warn(f"WARNING: Refusing unsafe backup file {backup_path} (symlink or non-regular)")
            return False
        return True

    orig_tz = _detect_current_timezone(
        use_systemd=use_systemd,
        zoneinfo_dir=paths["zoneinfo_dir"],
        etc_localtime=paths["etc_localtime"],
        etc_timezone=paths["etc_timezone"],
    )
    orig_locale = _detect_current_locale(use_systemd=use_systemd, env=env)
    lt_target = ""
    try:
        if os.path.islink(paths["etc_localtime"]):
            lt_target = os.readlink(paths["etc_localtime"])
    except OSError:
        lt_target = ""

    tz_file_existed = False
    tz_file_content = ""
    if os.path.lexists(paths["etc_timezone"]):
        try:
            st = os.lstat(paths["etc_timezone"])
            if not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode):
                raw_content, err = _read_regular_text(paths["etc_timezone"])
                if err is None and raw_content is not None:
                    tz_file_existed = True
                    tz_file_content = raw_content
        except OSError:
            pass

    backup_obj: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "timezone": orig_tz,
        "locale": orig_locale,
        "localtime_target": lt_target,
        "etc_timezone_existed": tz_file_existed,
        "etc_timezone_content": tz_file_content,
        "saved_at": _now_iso(),
    }
    try:
        raw = (json.dumps(backup_obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        write_atomic_bytes(backup_path, raw, mode=0o600)
        return True
    except (OSError, PermissionError) as exc:
        _warn(f"WARNING: Failed to create backup {backup_path}: {exc}")
        return False


def apply(
    *,
    run_dir: Optional[str] = None,
    state_dir: Optional[str] = None,
    zoneinfo_dir: Optional[str] = None,
    etc_localtime: Optional[str] = None,
    etc_timezone: Optional[str] = None,
    systemd_marker: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    lock_timeout: float = _LOCK_TIMEOUT_SEC,
) -> int:
    """Query exit-IP GeoIP over socks5h and fail-soft apply timezone (and optional locale)."""
    env_map = os.environ if env is None else env
    dry_run = is_truthy(env_map.get("VPN_ADAPTER_DRY_RUN", "0"))
    if dry_run:
        _warn("[dry-run] locale-sync apply skipped (no network or system changes)")
        return 0

    paths = _resolve_paths(
        run_dir=run_dir,
        state_dir=state_dir,
        zoneinfo_dir=zoneinfo_dir,
        etc_localtime=etc_localtime,
        etc_timezone=etc_timezone,
        systemd_marker=systemd_marker,
        env=env_map,
    )

    reason = _inactive_reason(paths)
    if reason:
        _warn(f"Refusing GeoIP lookup while {reason}")
        return 0

    sync_tz = get_sync_timezone(env_map)
    sync_locale = get_sync_locale(env_map)
    if not sync_tz and not sync_locale:
        return 0

    # Perform network lookup outside the lock so revert() on stop/direct never waits on curl.
    geoip, source_url, fetch_err = _fetch_geoip(env_map)
    if geoip is None:
        _warn(fetch_err)
        return 0

    tz, country_code = _extract_geoip_fields(geoip)
    if not tz or not validate_timezone(tz, paths["zoneinfo_dir"]):
        _warn(f"WARNING: Invalid or unknown timezone '{tz}' from {source_url}; skipping")
        return 0

    try:
        with _locale_sync_lock(paths, timeout=lock_timeout):
            # Re-check mode/state inside the lock so a stale backgrounded post-start
            # cannot re-apply VPN timezone after a concurrent stop/direct revert().
            late_reason = _inactive_reason(paths)
            if late_reason:
                _warn(f"Skipping locale-sync apply after GeoIP fetch because {late_reason}")
                return 0
            return _apply_locked(
                paths,
                tz=tz,
                country_code=country_code,
                source_url=source_url,
                sync_tz=sync_tz,
                sync_locale=sync_locale,
                dry_run=dry_run,
                env_map=env_map,
            )
    except (OSError, PermissionError, TimeoutError) as exc:
        _warn(f"WARNING: Could not acquire locale_sync lock: {exc}")
        return 0


def _apply_locked(
    paths: Dict[str, str],
    *,
    tz: str,
    country_code: str,
    source_url: str,
    sync_tz: bool,
    sync_locale: bool,
    dry_run: bool,
    env_map: Mapping[str, str],
) -> int:
    use_systemd = _is_systemd_active(paths["systemd_marker"])
    if not _ensure_backup_once(paths, use_systemd=use_systemd, env=env_map):
        return 0

    prev_state, _ = _read_regular_json(paths["state_path"])
    localectl_dirty = bool((prev_state or {}).get("locale_localectl_dirty", False))

    gnome_auto_tz = _detect_gnome_auto_tz(env_map, dry_run=dry_run)
    if gnome_auto_tz:
        _warn(
            "WARNING: GNOME Automatic Time Zone is enabled; disable it via: "
            "gsettings set org.gnome.desktop.datetime automatic-timezone false"
        )

    backend = "systemd" if use_systemd else "fallback"
    applied_tz = ""
    if sync_tz:
        if use_systemd:
            td_bin = shutil.which("timedatectl")
            try:
                res = subprocess.run([td_bin or "timedatectl", "set-timezone", tz], capture_output=True, text=True, timeout=5)
                if res.returncode != 0:
                    _warn(f"WARNING: timedatectl set-timezone {tz} failed: {(res.stderr or res.stdout).strip()}")
                    return 0
                applied_tz = tz
            except (OSError, subprocess.SubprocessError) as exc:
                _warn(f"WARNING: timedatectl failed: {exc}")
                return 0
        else:
            target = os.path.join(paths["zoneinfo_dir"], tz)
            try:
                _atomic_swap_symlink(paths["etc_localtime"], target)
                if os.path.lexists(paths["etc_timezone"]):
                    st = os.lstat(paths["etc_timezone"])
                    if not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode):
                        write_atomic_bytes(paths["etc_timezone"], (tz + "\n").encode("utf-8"), mode=0o644)
                applied_tz = tz
            except (OSError, PermissionError) as exc:
                _warn(f"WARNING: Failed to update {paths['etc_localtime']}: {exc}")
                return 0

    applied_locale = ""
    locale_method = "disabled"
    if sync_locale:
        target_loc = map_country_to_locale(country_code)
        if not validate_locale(target_loc):
            _warn(f"WARNING: Invalid mapped locale '{target_loc}'; skipping locale sync")
        else:
            lc_bin = shutil.which("localectl") if use_systemd else None
            if use_systemd and lc_bin and _is_locale_installed(target_loc):
                try:
                    res = subprocess.run(
                        [lc_bin, "set-locale", f"LANG={target_loc}"],
                        capture_output=True,
                        text=True,
                        timeout=5,
                    )
                    if res.returncode == 0:
                        applied_locale = target_loc
                        locale_method = "localectl"
                        localectl_dirty = True
                    else:
                        _warn(
                            f"WARNING: localectl set-locale LANG={target_loc} failed "
                            f"({(res.stderr or res.stdout).strip()}); writing {paths['locale_env_path']}"
                        )
                        _write_locale_env(paths["locale_env_path"], target_loc)
                        applied_locale = target_loc
                        locale_method = "locale.env"
                except (OSError, subprocess.SubprocessError) as exc:
                    _warn(f"WARNING: localectl failed ({exc}); writing {paths['locale_env_path']}")
                    _write_locale_env(paths["locale_env_path"], target_loc)
                    applied_locale = target_loc
                    locale_method = "locale.env"
            else:
                try:
                    _write_locale_env(paths["locale_env_path"], target_loc)
                    applied_locale = target_loc
                    locale_method = "locale.env"
                except (OSError, PermissionError) as exc:
                    _warn(f"WARNING: Failed to write {paths['locale_env_path']}: {exc}")

    state_obj: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "active": True,
        "timezone": applied_tz or tz,
        "locale": applied_locale,
        "country": country_code.upper(),
        "backend": backend,
        "locale_method": locale_method,
        "locale_localectl_dirty": localectl_dirty,
        "gnome_auto_tz": gnome_auto_tz,
        "source_url": source_url,
        "updated_at": _now_iso(),
    }
    try:
        _write_runtime_state(paths["state_path"], state_obj)
    except (OSError, PermissionError) as exc:
        _warn(f"WARNING: Failed to write runtime state {paths['state_path']}: {exc}")
    return 0


def revert(
    *,
    run_dir: Optional[str] = None,
    state_dir: Optional[str] = None,
    zoneinfo_dir: Optional[str] = None,
    etc_localtime: Optional[str] = None,
    etc_timezone: Optional[str] = None,
    systemd_marker: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    lock_timeout: float = _LOCK_TIMEOUT_SEC,
) -> int:
    """Restore original host timezone and locale from locale_sync.orig.json and remove backup."""
    env_map = os.environ if env is None else env
    if is_truthy(env_map.get("VPN_ADAPTER_DRY_RUN", "0")):
        _warn("[dry-run] locale-sync revert skipped")
        return 0

    paths = _resolve_paths(
        run_dir=run_dir,
        state_dir=state_dir,
        zoneinfo_dir=zoneinfo_dir,
        etc_localtime=etc_localtime,
        etc_timezone=etc_timezone,
        systemd_marker=systemd_marker,
        env=env_map,
    )
    try:
        with _locale_sync_lock(paths, timeout=lock_timeout):
            return _revert_locked(paths)
    except (OSError, PermissionError, TimeoutError) as exc:
        _warn(f"WARNING: Could not acquire locale_sync lock for revert: {exc}")
        return 0


def _revert_locked(paths: Dict[str, str]) -> int:
    backup_path = paths["backup_path"]
    if not os.path.lexists(backup_path):
        return 0

    backup, err = _read_regular_json(backup_path)
    if err is not None or backup is None:
        _warn(f"WARNING: Cannot read backup {backup_path}: {err or 'empty'}")
        return 0

    use_systemd = _is_systemd_active(paths["systemd_marker"])
    prev_state, _ = _read_regular_json(paths["state_path"])
    localectl_dirty = bool((prev_state or {}).get("locale_localectl_dirty", False)) or (
        (prev_state or {}).get("locale_method") == "localectl"
    )

    orig_tz = str(backup.get("timezone") or "").strip()
    orig_locale = str(backup.get("locale") or "").strip()
    orig_target = str(backup.get("localtime_target") or "").strip()
    restore_ok = True

    if orig_tz and validate_timezone(orig_tz, paths["zoneinfo_dir"]):
        if use_systemd:
            td_bin = shutil.which("timedatectl")
            try:
                res = subprocess.run([td_bin or "timedatectl", "set-timezone", orig_tz], capture_output=True, text=True, timeout=5)
                if res.returncode != 0:
                    _warn(f"WARNING: timedatectl revert to {orig_tz} failed: {(res.stderr or res.stdout).strip()}")
                    restore_ok = False
            except (OSError, subprocess.SubprocessError) as exc:
                _warn(f"WARNING: timedatectl revert failed: {exc}")
                restore_ok = False
        else:
            target = (
                orig_target
                if _is_safe_zoneinfo_target(orig_target, paths["zoneinfo_dir"])
                else os.path.join(paths["zoneinfo_dir"], orig_tz)
            )
            try:
                _atomic_swap_symlink(paths["etc_localtime"], target)
                if backup.get("etc_timezone_existed"):
                    if not os.path.lexists(paths["etc_timezone"]) or (
                        not stat.S_ISLNK(os.lstat(paths["etc_timezone"]).st_mode)
                        and stat.S_ISREG(os.lstat(paths["etc_timezone"]).st_mode)
                    ):
                        write_atomic_bytes(paths["etc_timezone"], (orig_tz + "\n").encode("utf-8"), mode=0o644)
            except (OSError, PermissionError) as exc:
                _warn(f"WARNING: Failed to restore {paths['etc_localtime']}: {exc}")
                restore_ok = False
    elif not use_systemd and _is_safe_zoneinfo_target(orig_target, paths["zoneinfo_dir"]):
        try:
            _atomic_swap_symlink(paths["etc_localtime"], orig_target)
        except (OSError, PermissionError) as exc:
            _warn(f"WARNING: Failed to restore {paths['etc_localtime']}: {exc}")
            restore_ok = False

    if localectl_dirty and use_systemd and orig_locale and _SAFE_ORIG_LOCALE_RE.fullmatch(orig_locale):
        lc_bin = shutil.which("localectl")
        if lc_bin:
            try:
                res = subprocess.run(
                    [lc_bin, "set-locale", f"LANG={orig_locale}"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if res.returncode != 0:
                    _warn(f"WARNING: localectl revert to {orig_locale} failed: {(res.stderr or res.stdout).strip()}")
                    restore_ok = False
            except (OSError, subprocess.SubprocessError) as exc:
                _warn(f"WARNING: localectl revert failed: {exc}")
                restore_ok = False

    locale_env_path = paths["locale_env_path"]
    if os.path.lexists(locale_env_path):
        try:
            st = os.lstat(locale_env_path)
            if stat.S_ISREG(st.st_mode):
                os.unlink(locale_env_path)
        except OSError as exc:
            _warn(f"WARNING: Failed to remove {locale_env_path}: {exc}")

    if restore_ok:
        try:
            os.unlink(backup_path)
        except OSError as exc:
            _warn(f"WARNING: Failed to remove backup {backup_path}: {exc}")

    state_obj: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "active": False,
        "timezone": orig_tz,
        "locale": orig_locale,
        "backend": "systemd" if use_systemd else "fallback",
        "locale_method": "disabled",
        "locale_localectl_dirty": False if restore_ok else localectl_dirty,
        "reverted_at": _now_iso(),
    }
    try:
        _write_runtime_state(paths["state_path"], state_obj)
    except (OSError, PermissionError) as exc:
        _warn(f"WARNING: Failed to update runtime state {paths['state_path']}: {exc}")
    return 0


def get_status(
    *,
    run_dir: Optional[str] = None,
    state_dir: Optional[str] = None,
    zoneinfo_dir: Optional[str] = None,
    etc_localtime: Optional[str] = None,
    etc_timezone: Optional[str] = None,
    systemd_marker: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Return structured locale_sync status without network access."""
    env_map = os.environ if env is None else env
    dry_run = is_truthy(env_map.get("VPN_ADAPTER_DRY_RUN", "0"))
    paths = _resolve_paths(
        run_dir=run_dir,
        state_dir=state_dir,
        zoneinfo_dir=zoneinfo_dir,
        etc_localtime=etc_localtime,
        etc_timezone=etc_timezone,
        systemd_marker=systemd_marker,
        env=env_map,
    )
    use_systemd = _is_systemd_active(paths["systemd_marker"])
    backup, _ = _read_regular_json(paths["backup_path"])
    state, _ = _read_regular_json(paths["state_path"])
    mode_raw, _ = _read_regular_text(paths["mode_path"])
    gnome_auto_tz = _detect_gnome_auto_tz(env_map, dry_run=dry_run)
    cur_tz = _detect_current_timezone(
        use_systemd=use_systemd,
        zoneinfo_dir=paths["zoneinfo_dir"],
        etc_localtime=paths["etc_localtime"],
        etc_timezone=paths["etc_timezone"],
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "sync_timezone_enabled": get_sync_timezone(env_map),
        "sync_locale_enabled": get_sync_locale(env_map),
        "geoip_api_url": get_geoip_api_url(env_map),
        "mode": (mode_raw or "").strip(),
        "backend": "systemd" if use_systemd else "fallback",
        "current_timezone": cur_tz,
        "backup_exists": backup is not None,
        "original_timezone": str((backup or {}).get("timezone") or ""),
        "original_locale": str((backup or {}).get("locale") or ""),
        "active": bool((state or {}).get("active", False)),
        "applied_timezone": str((state or {}).get("timezone") or ""),
        "applied_locale": str((state or {}).get("locale") or ""),
        "locale_method": str((state or {}).get("locale_method") or "disabled"),
        "locale_env_exists": os.path.isfile(paths["locale_env_path"]),
        "gnome_auto_tz": gnome_auto_tz,
    }


def status(
    *,
    run_dir: Optional[str] = None,
    state_dir: Optional[str] = None,
    zoneinfo_dir: Optional[str] = None,
    etc_localtime: Optional[str] = None,
    etc_timezone: Optional[str] = None,
    systemd_marker: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> int:
    """Print locale_sync status summary and warn on GNOME automatic-timezone conflict."""
    info = get_status(
        run_dir=run_dir,
        state_dir=state_dir,
        zoneinfo_dir=zoneinfo_dir,
        etc_localtime=etc_localtime,
        etc_timezone=etc_timezone,
        systemd_marker=systemd_marker,
        env=env,
    )
    print(f"Locale Sync     : {'ACTIVE' if info['active'] else 'INACTIVE'} (backend={info['backend']})")
    print(
        f"Settings        : sync_timezone={int(info['sync_timezone_enabled'])} "
        f"sync_locale={int(info['sync_locale_enabled'])} geoip_url={info['geoip_api_url']}"
    )
    print(f"Current TZ      : {info['current_timezone'] or 'unknown'}")
    if info["backup_exists"]:
        print(f"Original Backup : tz={info['original_timezone'] or 'n/a'} locale={info['original_locale'] or 'n/a'}")
    if info["applied_locale"]:
        print(f"Applied Locale  : {info['applied_locale']} (method={info['locale_method']})")
    if info["gnome_auto_tz"]:
        msg = (
            "WARNING: GNOME Automatic Time Zone is enabled; disable it via: "
            "gsettings set org.gnome.desktop.datetime automatic-timezone false"
        )
        print(f"GNOME Conflict  : {msg}")
        _warn(msg)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    action = (args[0] if args else "status").strip().lower()
    etc_dir = os.environ.get("HOST_VPN_ETC_DIR", ETC_DIR)
    env_file = os.environ.get("HOST_VPN_ENV_FILE") or os.path.join(etc_dir, "vpn.env")
    file_env = load_host_vpn_env(env_file, apply_to_environ=False)
    eff_env = {**file_env, **os.environ}
    if action == "apply":
        return apply(env=eff_env)
    if action == "revert":
        return revert(env=eff_env)
    if action == "status":
        return status(env=eff_env)
    sys.stderr.write("usage: locale-sync [apply|revert|status]\n")
    return 64


if __name__ == "__main__":
    raise SystemExit(main())
