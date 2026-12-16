"""ubuntu-vpn module: ubuntu_vpn.redaction (Python 3.10+ stdlib only)."""

from __future__ import annotations

from pathlib import Path
import json
import os
import re
import shutil
import stat
import subprocess
import time
import urllib.parse
from typing import Any, Dict, List, Tuple


def redact_url(url: str) -> str:
    """Redact credentials, path tokens, and query parameters from subscription URLs."""
    try:
        parsed = urllib.parse.urlsplit(url.strip())
        if not parsed.scheme or not parsed.hostname:
            return "<redacted-url>"
        port_part = f":{parsed.port}" if parsed.port else ""
        return f"{parsed.scheme}://{parsed.hostname}{port_part}/<redacted>"
    except Exception:
        return "<redacted-url>"


_SAFE_PUBLIC_PROBE_URLS = {
    "https://google.com",
    "https://github.com",
    "https://cloudflare.com",
    "https://ipinfo.io/json",
    "https://api.ip.sb/geoip",
    "https://ipwho.is/",
    "https://ifconfig.me/ip",
    "https://www.gstatic.com/generate_204",
    "https://cp.cloudflare.com/generate_204",
    "http://connectivitycheck.gstatic.com/generate_204",
    "https://api64.ipify.org",
    "https://api.ipapi.is/",
    "https://whoerip.com",
    "https://ipleak.net",
}
_PROXY_SHARE_URI_REDACT_RE = re.compile(
    r"\b(vless|hysteria2|hy2|trojan|ss|vmess|tuic|wireguard|wg|happ)://[^\s\"'<>]+",
    re.IGNORECASE,
)
_GENERIC_URL_REDACT_RE = re.compile(
    r"\b(https?|socks5h?)://[^\s\"'<>)\]]+",
    re.IGNORECASE,
)
_UUID_REDACT_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_AUTH_HEADER_REDACT_RE = re.compile(
    r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{4,}"
)
_SENSITIVE_KV_REDACT_RE = re.compile(
    r"(?i)\b(pbk|sid|pcs|public_key|publicKey|private_key|privateKey|peer_public_key|"
    r"pre_shared_key|presharedkey|short_id|shortId|password|passwd|secret|clash_secret|"
    r"token|access_token|auth|x-hwid|hwid|obfs-password|obfs_password|uuid)"
    r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s\"',;&|)\]]+)"
)
_SENSITIVE_ENV_KEY_RE = re.compile(
    r"(?i)(URL|URLS|TOKEN|SECRET|PASS|KEY|HWID|UUID|AUTH|CRED|UPSTREAM_PROXY)"
)
_SENSITIVE_JSON_KEYS_NORM = {
    "uuid",
    "password",
    "passwd",
    "secret",
    "clashsecret",
    "token",
    "accesstoken",
    "privatekey",
    "publickey",
    "peerpublickey",
    "presharedkey",
    "shortid",
    "pbk",
    "sid",
    "pcs",
    "hwid",
    "xhwid",
    "authorization",
    "bearer",
    "obfspassword",
    "auth",
    "authstr",
    "pinnedpeercertsha256",
    "pinnedpeercertificatechainsha256",
    "pinnedpeercertificatepublickeysha256",
    "certificate",
    "certificates",
}


def _redact_url_match(match: re.Match[str]) -> str:
    raw = match.group(0)
    trailing = ""
    while raw and raw[-1] in ".,;:":
        trailing = raw[-1] + trailing
        raw = raw[:-1]
    if raw in _SAFE_PUBLIC_PROBE_URLS:
        return raw + trailing
    try:
        parsed = urllib.parse.urlsplit(raw)
        host = (parsed.hostname or "").lower()
        # Preserve bare local dashboard URL without credentials or query secrets
        if (
            host in {"127.0.0.1", "localhost"}
            and not parsed.username
            and not parsed.password
            and not parsed.query
            and parsed.path in {"", "/", "/healthz", "/api/status", "/status"}
        ):
            return raw + trailing
    except Exception:
        pass
    return redact_url(raw) + trailing


def redact_text(text: str) -> str:
    """Layer-2 full-text regex sanitizer for diagnostic reports, logs, and error messages."""
    if not text:
        return ""
    cleaned = _PROXY_SHARE_URI_REDACT_RE.sub(lambda m: f"{m.group(1)}://<redacted>", text)
    cleaned = _GENERIC_URL_REDACT_RE.sub(_redact_url_match, cleaned)
    cleaned = _AUTH_HEADER_REDACT_RE.sub(r"\1 <redacted>", cleaned)
    cleaned = _UUID_REDACT_RE.sub("<uuid-redacted>", cleaned)
    cleaned = _SENSITIVE_KV_REDACT_RE.sub(r"\1\2<redacted>", cleaned)
    return cleaned


def redact_env_content(raw_text: str) -> str:
    """Layer-1 structural redactor for vpn.env and subscriptions.conf + Layer-2 regex pass."""
    out_lines: List[str] = []
    for raw_line in (raw_text or "").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            out_lines.append(redact_text(raw_line))
            continue
        # Pipe-delimited subscriptions.conf: name|url|profile|options
        if "|" in stripped and "=" not in stripped.split("|", 1)[0]:
            parts = raw_line.split("|")
            if len(parts) >= 2:
                url_val = parts[1].strip()
                parts[1] = redact_url(url_val) if "://" in url_val else ("<redacted>" if url_val else "")
                out_lines.append(redact_text("|".join(parts)))
                continue
        if "=" in raw_line:
            key_part, val_part = raw_line.split("=", 1)
            key_clean = key_part.strip()
            val_clean = val_part.strip().strip("\"'")
            if _SENSITIVE_ENV_KEY_RE.search(key_clean):
                if not val_clean:
                    out_lines.append(f"{key_clean}=")
                elif "://" in val_clean:
                    tokens = [tok for tok in re.split(r"([\s,]+)", val_clean) if tok]
                    masked_tokens: List[str] = []
                    for tok in tokens:
                        if re.fullmatch(r"[\s,]+", tok):
                            masked_tokens.append(tok)
                        elif "=" in tok and "://" in tok.split("=", 1)[1]:
                            n_k, u_v = tok.split("=", 1)
                            masked_tokens.append(f"{n_k}={redact_url(u_v)}")
                        elif "://" in tok:
                            masked_tokens.append(redact_url(tok))
                        else:
                            masked_tokens.append("<redacted>")
                    out_lines.append(f"{key_clean}={''.join(masked_tokens)}")
                else:
                    out_lines.append(f"{key_clean}=<redacted>")
                continue
        out_lines.append(redact_text(raw_line))
    return "\n".join(out_lines) + ("\n" if raw_text.endswith("\n") else "")


def redact_json_obj(obj: Any) -> Any:
    """Layer-1 structural redactor for JSON dicts/lists + Layer-2 regex pass on string leaves."""
    if isinstance(obj, dict):
        masked: Dict[str, Any] = {}
        for k, v in obj.items():
            norm_k = re.sub(r"[^a-z0-9]", "", str(k).lower())
            if norm_k in _SENSITIVE_JSON_KEYS_NORM:
                if v in ("", None, [], {}):
                    masked[k] = v
                elif isinstance(v, bool):
                    masked[k] = v
                else:
                    masked[k] = "<redacted>"
            elif norm_k == "id" and isinstance(v, str) and len(v.strip()) >= 8:
                masked[k] = "<redacted>"
            else:
                masked[k] = redact_json_obj(v)
        return masked
    if isinstance(obj, list):
        return [redact_json_obj(item) for item in obj]
    if isinstance(obj, str):
        return redact_text(obj)
    return obj


def redact_json_content(raw_json: str) -> str:
    """Parse JSON and structurally mask sensitive fields, falling back to Layer-2 regex if malformed."""
    if not raw_json or not raw_json.strip():
        return ""
    try:
        parsed = json.loads(raw_json)
        redacted = redact_json_obj(parsed)
        return redact_text(json.dumps(redacted, indent=2, ensure_ascii=False)) + "\n"
    except Exception:
        return redact_text(raw_json)


def _assert_no_symlink_components(path_obj: Path) -> None:
    """Reject any symlink along existing path components to prevent TOCTOU / symlink clobbering."""
    parts = path_obj.parts
    cur = Path(parts[0])
    for part in parts[1:]:
        cur = cur / part
        if os.path.lexists(cur):
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode):
                raise PermissionError(f"Refusing to traverse or overwrite symlink: {cur}")


def _write_secure_nofollow_file(target_path: Path, content: str) -> int:
    """Write content to target_path with O_NOFOLLOW and mode 0600, returning owner-safe open logic."""
    import stat as _stat_mod  # ensure local availability
    _ = _stat_mod
    _assert_no_symlink_components(target_path)
    parent = target_path.parent
    parent.mkdir(parents=True, exist_ok=True)
    _assert_no_symlink_components(parent)

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(target_path), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        data = content.encode("utf-8")
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
    finally:
        os.close(fd)
    return 0


def _grant_sudo_user_read_access(diag_base: Path, bundle_dir: Path, report_file: Path) -> None:
    """Safely grant read access to the invoking non-root $SUDO_USER while keeping 0600 base mode."""
    if os.geteuid() != 0:
        return
    sudo_user = (os.environ.get("SUDO_USER") or "").strip()
    if not sudo_user or sudo_user == "root" or not re.fullmatch(r"[a-zA-Z0-9._-]+", sudo_user):
        return
    try:
        import pwd
        pw = pwd.getpwnam(sudo_user)
    except Exception:
        return
    if pw.pw_uid == 0:
        return

    setfacl_bin = shutil.which("setfacl")
    if setfacl_bin:
        r1 = subprocess.run([setfacl_bin, "-m", f"u:{sudo_user}:rx", str(diag_base)], capture_output=True)
        r2 = subprocess.run([setfacl_bin, "-m", f"u:{sudo_user}:rx", str(bundle_dir)], capture_output=True)
        r3 = subprocess.run([setfacl_bin, "-m", f"u:{sudo_user}:r", str(report_file)], capture_output=True)
        if r1.returncode == 0 and r2.returncode == 0 and r3.returncode == 0:
            return

    # Fallback when filesystem ACLs are unavailable: transfer ownership of the verified non-symlink file (still 0600)
    try:
        if not os.path.islink(diag_base):
            os.chmod(diag_base, 0o755)
        if not os.path.islink(bundle_dir):
            os.chown(bundle_dir, pw.pw_uid, 0)
            os.chmod(bundle_dir, 0o700)
        if not os.path.islink(report_file):
            os.chown(report_file, pw.pw_uid, 0)
            os.chmod(report_file, 0o600)
    except OSError:
        pass


def save_diag_report_secure(
    raw_report: str,
    out_path: str = "",
    no_save: bool = False,
    keep_last: int = 10,
) -> Tuple[str, str]:
    """
    Sanitize raw_report with Layer-2 redact_text and optionally persist to disk (0600, O_NOFOLLOW)
    with 'latest' symlink and retention of the newest `keep_last` bundles.
    Returns (redacted_report, saved_file_path_or_empty).
    """
    redacted = redact_text(raw_report)
    if not redacted.endswith("\n"):
        redacted += "\n"

    if no_save and not out_path:
        return redacted, ""

    if out_path:
        target = Path(os.path.abspath(out_path))
        _write_secure_nofollow_file(target, redacted)
        if os.geteuid() == 0:
            _grant_sudo_user_read_access(target.parent, target.parent, target)
        return redacted, str(target)

    if os.geteuid() == 0:
        log_root = Path(os.environ.get("HOST_VPN_LOG_DIR", "/var/log/devinfra-vpn"))
        diag_base = log_root / "diag"
        base_mode = 0o755
    else:
        xdg_state = os.environ.get("XDG_STATE_HOME", "").strip()
        state_home = Path(xdg_state) if xdg_state else (Path.home() / ".local" / "state")
        diag_base = state_home / "ubuntu-vpn" / "diag"
        base_mode = 0o700

    _assert_no_symlink_components(diag_base)
    diag_base.mkdir(parents=True, exist_ok=True)
    os.chmod(diag_base, base_mode)

    ts = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    bundle_name = f"diag-{ts}"
    bundle_dir = diag_base / bundle_name
    suffix = 2
    while os.path.lexists(bundle_dir):
        bundle_name = f"diag-{ts}-{suffix:02d}"
        bundle_dir = diag_base / bundle_name
        suffix += 1

    os.mkdir(bundle_dir, 0o700)
    report_file = bundle_dir / "diag-report.txt"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(report_file), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        data = redacted.encode("utf-8")
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
    finally:
        os.close(fd)

    _grant_sudo_user_read_access(diag_base, bundle_dir, report_file)

    latest_link = diag_base / "latest"
    tmp_link = diag_base / f".latest.tmp.{os.getpid()}"
    try:
        if os.path.lexists(tmp_link):
            os.unlink(tmp_link)
        os.symlink(bundle_name, tmp_link)
        os.replace(tmp_link, latest_link)
    except OSError:
        if os.path.lexists(tmp_link):
            try:
                os.unlink(tmp_link)
            except OSError:
                pass

    # Rotate older diag-* directories, keeping newest `keep_last`
    try:
        bundles = sorted(
            [
                p
                for p in diag_base.iterdir()
                if p.name.startswith("diag-") and not os.path.islink(p) and p.is_dir()
            ],
            key=lambda p: p.name,
        )
        if keep_last > 0 and len(bundles) > keep_last:
            for stale in bundles[:-keep_last]:
                shutil.rmtree(stale, ignore_errors=True)
    except OSError:
        pass

    return redacted, str(report_file)
