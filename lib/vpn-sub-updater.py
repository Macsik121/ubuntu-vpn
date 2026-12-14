#!/usr/bin/env python3
"""
Native Linux Host sing-box 1.12 Subscription Updater (host-vpn, D1-D5).

Builds a distro-agnostic, leak-free sing-box 1.12 configuration for Linux hosts:
- Parses plain or base64 URI lists (vless:// TCP Reality & gRPC/WS TLS, hysteria2://).
- Enforces 5 MB download cap, 15s timeout, strict SSRF filtering, deduplication,
  VPN_ALLOW_INSECURE=0 default, RU/bridge deprioritization, balanced multi-protocol
  selection, and parallel SO_MARK=255 TCP reachability pre-probing.
- Strips inherited HTTP_PROXY/HTTPS_PROXY for internal fetches, with optional explicit
  VPN_UPSTREAM_PROXY chaining support (D5).
- Uses stack="mixed" (fast kernel TCP + stable gvisor UDP/QUIC), route_exclude_address
  (loopback + LAN + auto-detected Docker/Podman/Tailscale subnets), transparent local
  dns-in on 127.0.0.1:1053 (D4), interrupt_exist_connections=True, zero "direct" bypass
  in proxy-select, and atomic sing-box check validation before swapping config.active.json.
- Restarts sing-box cleanly through InitAdapter (systemd | openrc | runit | supervisor).
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import hashlib
import http.client
import ipaddress
import json
import os
import random
import re
import secrets
import shutil
import signal
import socket
import ssl
import stat
import struct
from pathlib import Path
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

_LIB_DIR = os.path.dirname(os.path.realpath(__file__))
if _LIB_DIR and _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from ubuntu_vpn.locking import (  # noqa: E402
    LockTimeoutError,
    acquire_ctl_lock,
    acquire_metrics_lock,
    bootstrap_hosts_window,
)

MAX_SUB_BYTES = 5 * 1024 * 1024  # 5 MB cap
FETCH_TIMEOUT = 15  # seconds
SO_MARK = 36  # Linux SO_MARK socket option (fwmark 0xff = 255)
DEFAULT_FWMARK = 255
DEFAULT_TUN_IFACE = "sing-tun"
DEFAULT_TUN_STACK = "mixed"
VALID_TUN_STACKS = ("mixed", "system", "gvisor")

# RFC 2544 / non-Docker benchmark TUN ranges
DEFAULT_TUN_ADDRESS = "198.18.0.1/30"
FALLBACK_TUN_ADDRESSES = (
    "198.18.0.1/30",
    "198.19.0.1/30",
    "198.18.10.1/30",
    "100.64.254.1/30",
)

LAN_EXCLUDE_CIDRS: Tuple[str, ...] = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
)
LOOPBACK_EXCLUDE_CIDRS: Tuple[str, ...] = ("127.0.0.0/8", "::1/128")
TAILSCALE_CGNAT_CIDR = "100.64.0.0/10"

LOW_PRIORITY_TAG_RE = re.compile(
    r"(lte\s*авто|мост|россия|беларусь|\bru\b|\bby\b|mobile|whitelist)",
    re.IGNORECASE,
)
LTE_NODE_TAG_RE = re.compile(
    r"(\blte\b|\b4g\b|\b5g\b|\bmobile\b|\bmob\b|\bcellular\b|lte\s*авто|мтс|мегафон|билайн|tele2|белый|whitelist)",
    re.IGNORECASE,
)

CATALOG_FILENAME = "nodes.catalog.json"
METRICS_FILENAME = "nodes.metrics.json"
HWID_FILENAME = "hwid"
RAW_URIS_FILENAME = "nodes.uris.txt"
ACTIVE_NODE_META_FILENAME = "active_node.json"
DEFAULT_SUB_USER_AGENT = "Happ/2.4.0"

# Host FHS default paths (overridable via environment)
RUN_VPN_DIR = os.environ.get("HOST_VPN_RUN_DIR", "/run/devinfra-vpn")
STATE_DIR = os.environ.get("HOST_VPN_STATE_DIR", "/var/lib/devinfra-vpn")
ETC_DIR = os.environ.get("HOST_VPN_ETC_DIR", "/etc/devinfra-vpn")
SING_BOX_BIN = os.environ.get("SING_BOX_BIN", "/usr/local/lib/devinfra-vpn/sing-box")
VPN_CTL_BIN = os.environ.get("VPN_CTL_BIN", "/usr/local/bin/vpn-ctl")
SINGBOX_UNIT = os.environ.get("HOST_VPN_SINGBOX_UNIT", "devinfra-sing-box.service")

INTERNAL_INFRA_EXACT_DOMAINS: Tuple[str, ...] = (
    "api.ip.sb",
    "ipwho.is",
    "ipinfo.io",
    "ip-api.com",
    "api.ipapi.is",
    "ifconfig.me",
    "www.gstatic.com",
    "cp.cloudflare.com",
)
AGENT_POLICY_PRESETS: Dict[str, Tuple[str, ...]] = {
    "ai": (
        "anthropic.com",
        "claude.ai",
        "openai.com",
        "googleapis.com",
        "openrouter.ai",
        "deepseek.com",
        "nvidia.com",
        "huggingface.co",
        "hf.co",
    ),
    "git": (
        "github.com",
        "githubusercontent.com",
        "githubassets.com",
        "github.io",
        "gitlab.com",
        "bitbucket.org",
    ),
    "pkg": (
        "npmjs.org",
        "npmjs.com",
        "yarnpkg.com",
        "pypi.org",
        "pythonhosted.org",
        "ubuntu.com",
        "debian.org",
        "launchpad.net",
        "docker.io",
        "docker.com",
        "ghcr.io",
        "crates.io",
        "pkg.go.dev",
        "proxy.golang.org",
    ),
    "docs": (
        "stackoverflow.com",
        "mozilla.org",
        "python.org",
        "nodejs.org",
        "postgresql.org",
        "kubernetes.io",
    ),
}
_VALID_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_DNS_REJECT_QTYPES: List[str] = ["A", "AAAA", "CNAME", "HTTPS", "SVCB", "TXT", "SRV", "MX"]
_DOCKER_BRIDGE_PREFIXES: Tuple[str, ...] = ("docker0", "br-", "podman", "cni", "virbr")


def log(msg: str) -> None:
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{ts}] [host-vpn-updater] {msg}", flush=True)


def sanitize_proxy_env() -> None:
    """Drop inherited system proxy env vars so internal fetches never loop into host proxies."""
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        os.environ.pop(key, None)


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
    r"(?i)\b(pbk|sid|public_key|publicKey|private_key|privateKey|peer_public_key|"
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


def is_truthy(val: Any) -> bool:
    if val is None:
        return False
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return val != 0
    return str(val).strip().lower() in {"1", "true", "yes", "on"}


def safe_port(raw: Optional[str], default: int) -> int:
    try:
        num = int(str(raw or "").strip())
        if 1 <= num <= 65535:
            return num
    except ValueError:
        pass
    return default


def is_ssrf_host(host: str) -> bool:
    """Reject loopback, unspecified, link-local, private, reserved, multicast, and localhost targets."""
    if not host:
        return True
    cleaned = host.strip().lower().strip("[]")
    if cleaned in {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}:
        return True
    if cleaned.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(cleaned)
        if (
            ip.is_loopback
            or ip.is_unspecified
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_private
            or ip.is_reserved
        ):
            return True
    except ValueError:
        if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
            return True
    return False


PROXY_URI_SCHEME_RE = re.compile(
    r"^(?:vless|hysteria2|hy2|trojan|ss|vmess|tuic|wireguard|wg|happ)://",
    re.IGNORECASE,
)


def decode_subscription_payload(raw_bytes: bytes) -> List[str]:
    """
    Decode plain proxy URI list or base64-encoded proxy URI list into raw URI lines.
    - Matches ONLY real proxy schemes (never random https:// URLs inside JSON or HTML).
    - Strips leading `#...` metadata comment lines before base64 decoding.
    """
    text = raw_bytes.decode("utf-8-sig", errors="ignore").strip()
    if not text:
        return []

    def extract_uris(content: str) -> List[str]:
        out: List[str] = []
        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if PROXY_URI_SCHEME_RE.match(line):
                out.append(line)
        return out

    direct_lines = extract_uris(text)
    if direct_lines:
        return direct_lines

    # Strip `#profile-title:` / `#subscription-userinfo:` headers before base64 decode
    non_comment = "\n".join(
        ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")
    )
    if not non_comment or non_comment.lstrip().startswith(("{", "[", "<")):
        return []

    compact = re.sub(r"\s+", "", non_comment)
    padding = (-len(compact)) % 4
    padded = compact + ("=" * padding)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = decoder(padded).decode("utf-8-sig", errors="ignore")
            lines = extract_uris(decoded)
            if lines:
                return lines
        except Exception:
            continue
    return []


def sanitize_tag(raw_tag: str, fallback: str) -> str:
    tag = urllib.parse.unquote(raw_tag or "").strip()
    tag = re.sub(r"[\r\n\t]+", " ", tag)
    tag = re.sub(r"[^\w\-\.\s\(\)\[\]/:+@]+", "", tag)
    tag = re.sub(r"\s+", " ", tag).strip()
    return tag[:64] if tag else fallback


def is_low_priority_tag(tag: str) -> bool:
    return bool(LOW_PRIORITY_TAG_RE.search(tag or ""))


def parse_vless_uri(
    uri: str, allow_insecure: bool, stats: Dict[str, int]
) -> Optional[Dict[str, Any]]:
    try:
        parsed = urllib.parse.urlsplit(uri)
    except ValueError:
        stats["skipped_invalid"] += 1
        return None

    uuid = urllib.parse.unquote(parsed.username or "").strip()
    host = parsed.hostname or ""
    try:
        port = parsed.port or 443
    except ValueError:
        stats["skipped_invalid"] += 1
        return None

    if not uuid or not host or not (1 <= port <= 65535):
        stats["skipped_invalid"] += 1
        return None
    if is_ssrf_host(host):
        stats["skipped_ssrf"] += 1
        return None

    q = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}
    security = (q.get("security") or "").strip().lower()
    net_type = (q.get("type") or "tcp").strip().lower()
    sni = (q.get("sni") or host).strip()
    fp = (q.get("fp") or "").strip()
    flow = (q.get("flow") or "").strip()
    pbk = (q.get("pbk") or "").strip().replace(" ", "+")
    sid = (q.get("sid") or "").strip()
    alpn_raw = (q.get("alpn") or "").strip()
    pcs = (q.get("pcs") or "").strip()
    service_name = (q.get("serviceName") or q.get("path") or "").strip()

    insecure_flag = (
        is_truthy(q.get("allowInsecure"))
        or is_truthy(q.get("insecure"))
        or (security == "tls" and bool(pcs))
    )
    if insecure_flag and not allow_insecure:
        stats["skipped_insecure"] += 1
        return None

    tag = sanitize_tag(parsed.fragment, f"vless-{host}-{port}")
    outbound: Dict[str, Any] = {
        "type": "vless",
        "tag": tag,
        "server": host,
        "server_port": port,
        "uuid": uuid,
        "domain_resolver": "dns-direct",
    }

    if flow and net_type == "tcp":
        outbound["flow"] = flow

    if security in {"tls", "reality"}:
        tls_cfg: Dict[str, Any] = {
            "enabled": True,
            "server_name": sni,
        }
        if security == "reality":
            if not pbk:
                stats["skipped_invalid"] += 1
                return None
            tls_cfg["utls"] = {"enabled": True, "fingerprint": fp or "chrome"}
            reality_cfg: Dict[str, Any] = {"enabled": True, "public_key": pbk}
            if sid:
                reality_cfg["short_id"] = sid
            tls_cfg["reality"] = reality_cfg
        else:
            if fp:
                tls_cfg["utls"] = {"enabled": True, "fingerprint": fp}
            if alpn_raw:
                alpn_list = [item.strip() for item in alpn_raw.split(",") if item.strip()]
                if alpn_list:
                    tls_cfg["alpn"] = alpn_list
            if insecure_flag and allow_insecure:
                tls_cfg["insecure"] = True
        outbound["tls"] = tls_cfg

    if net_type == "grpc":
        transport: Dict[str, Any] = {"type": "grpc"}
        if service_name:
            transport["service_name"] = service_name
        outbound["transport"] = transport
    elif net_type == "ws":
        transport = {"type": "ws"}
        if q.get("path"):
            transport["path"] = q["path"]
        if q.get("host"):
            transport["headers"] = {"Host": q["host"]}
        outbound["transport"] = transport
    elif net_type == "httpupgrade":
        transport = {"type": "httpupgrade"}
        if q.get("path"):
            transport["path"] = q["path"]
        if q.get("host"):
            transport["host"] = q["host"]
        outbound["transport"] = transport
    elif net_type in {"http", "h2"}:
        transport = {"type": "http"}
        if q.get("path"):
            transport["path"] = q["path"]
        if q.get("host"):
            hosts = [h.strip() for h in q["host"].split(",") if h.strip()]
            if hosts:
                transport["host"] = hosts
        outbound["transport"] = transport
    elif net_type in {"xhttp", "splithttp"}:
        stats["skipped_xhttp"] = stats.get("skipped_xhttp", 0) + 1
        stats["skipped_unsupported"] = stats.get("skipped_unsupported", 0) + 1
        return None
    elif net_type not in {"tcp", "raw", ""}:
        stats["skipped_unsupported"] += 1
        return None

    return outbound


def parse_hysteria2_uri(
    uri: str, allow_insecure: bool, stats: Dict[str, int]
) -> Optional[Dict[str, Any]]:
    try:
        parsed = urllib.parse.urlsplit(uri)
    except ValueError:
        stats["skipped_invalid"] += 1
        return None

    password = urllib.parse.unquote(parsed.username or "").strip()
    if parsed.password:
        password = f"{password}:{urllib.parse.unquote(parsed.password)}"
    host = parsed.hostname or ""
    try:
        port = parsed.port or 443
    except ValueError:
        stats["skipped_invalid"] += 1
        return None

    if not password or not host or not (1 <= port <= 65535):
        stats["skipped_invalid"] += 1
        return None
    if is_ssrf_host(host):
        stats["skipped_ssrf"] += 1
        return None

    q = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}
    sni = (q.get("sni") or host).strip()
    alpn_raw = (q.get("alpn") or "").strip()
    obfs_type = (q.get("obfs") or "").strip()
    obfs_pass = (q.get("obfs-password") or "").strip()
    insecure_flag = is_truthy(q.get("insecure")) or is_truthy(q.get("allowInsecure"))

    if insecure_flag and not allow_insecure:
        stats["skipped_insecure"] += 1
        return None

    tag = sanitize_tag(parsed.fragment, f"hy2-{host}-{port}")
    tls_cfg: Dict[str, Any] = {"enabled": True, "server_name": sni}
    if alpn_raw:
        alpn_list = [item.strip() for item in alpn_raw.split(",") if item.strip()]
        if alpn_list:
            tls_cfg["alpn"] = alpn_list
    if insecure_flag and allow_insecure:
        tls_cfg["insecure"] = True

    outbound: Dict[str, Any] = {
        "type": "hysteria2",
        "tag": tag,
        "server": host,
        "server_port": port,
        "password": password,
        "domain_resolver": "dns-direct",
        "tls": tls_cfg,
    }
    if obfs_type:
        outbound["obfs"] = {"type": obfs_type, "password": obfs_pass}
    return outbound


def parse_trojan_uri(
    uri: str, allow_insecure: bool, stats: Dict[str, int]
) -> Optional[Dict[str, Any]]:
    try:
        parsed = urllib.parse.urlsplit(uri)
    except ValueError:
        stats["skipped_invalid"] += 1
        return None

    password = urllib.parse.unquote(parsed.username or "").strip()
    if parsed.password:
        password = f"{password}:{urllib.parse.unquote(parsed.password)}"
    host = parsed.hostname or ""
    try:
        port = parsed.port or 443
    except ValueError:
        stats["skipped_invalid"] += 1
        return None

    if not password or not host or not (1 <= port <= 65535):
        stats["skipped_invalid"] += 1
        return None
    if is_ssrf_host(host):
        stats["skipped_ssrf"] += 1
        return None

    q = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}
    sni = (q.get("sni") or q.get("peer") or host).strip()
    fp = (q.get("fp") or "").strip()
    alpn_raw = (q.get("alpn") or "").strip()
    net_type = (q.get("type") or "tcp").strip().lower()
    insecure_flag = is_truthy(q.get("allowInsecure")) or is_truthy(q.get("insecure"))
    if insecure_flag and not allow_insecure:
        stats["skipped_insecure"] += 1
        return None

    tls_cfg: Dict[str, Any] = {"enabled": True, "server_name": sni}
    if fp:
        tls_cfg["utls"] = {"enabled": True, "fingerprint": fp}
    if alpn_raw:
        alpn_list = [item.strip() for item in alpn_raw.split(",") if item.strip()]
        if alpn_list:
            tls_cfg["alpn"] = alpn_list
    if insecure_flag and allow_insecure:
        tls_cfg["insecure"] = True

    outbound: Dict[str, Any] = {
        "type": "trojan",
        "tag": sanitize_tag(parsed.fragment, f"trojan-{host}-{port}"),
        "server": host,
        "server_port": port,
        "password": password,
        "domain_resolver": "dns-direct",
        "tls": tls_cfg,
    }
    if net_type == "ws":
        transport: Dict[str, Any] = {"type": "ws"}
        if q.get("path"):
            transport["path"] = q["path"]
        if q.get("host"):
            transport["headers"] = {"Host": q["host"]}
        outbound["transport"] = transport
    elif net_type == "grpc":
        transport = {"type": "grpc"}
        svc = (q.get("serviceName") or q.get("path") or "").strip()
        if svc:
            transport["service_name"] = svc
        outbound["transport"] = transport
    elif net_type == "httpupgrade":
        transport = {"type": "httpupgrade"}
        if q.get("path"):
            transport["path"] = q["path"]
        if q.get("host"):
            transport["host"] = q["host"]
        outbound["transport"] = transport
    elif net_type in {"xhttp", "splithttp"}:
        stats["skipped_xhttp"] = stats.get("skipped_xhttp", 0) + 1
        stats["skipped_unsupported"] = stats.get("skipped_unsupported", 0) + 1
        return None
    elif net_type not in {"tcp", "raw", ""}:
        stats["skipped_unsupported"] += 1
        return None
    return outbound


def parse_shadowsocks_uri(
    uri: str, allow_insecure: bool, stats: Dict[str, int]
) -> Optional[Dict[str, Any]]:
    _ = allow_insecure
    try:
        parsed = urllib.parse.urlsplit(uri)
    except ValueError:
        stats["skipped_invalid"] += 1
        return None

    tag = sanitize_tag(parsed.fragment, "")
    method = ""
    password = ""
    host = ""
    port = 0

    if parsed.hostname and parsed.port:
        host = parsed.hostname
        port = int(parsed.port)
        user_raw = urllib.parse.unquote(parsed.username or "")
        if parsed.password is not None:
            method = user_raw.strip()
            password = urllib.parse.unquote(parsed.password)
        else:
            compact = user_raw.strip()
            padded = compact + ("=" * ((-len(compact)) % 4))
            decoded = ""
            for dec in (base64.urlsafe_b64decode, base64.b64decode):
                try:
                    decoded = dec(padded).decode("utf-8", errors="strict")
                    break
                except Exception:
                    continue
            if ":" in decoded:
                method, password = decoded.split(":", 1)
    else:
        body = uri[len("ss://") :].split("#", 1)[0].split("?", 1)[0].strip()
        padded = body + ("=" * ((-len(body)) % 4))
        decoded = ""
        for dec in (base64.urlsafe_b64decode, base64.b64decode):
            try:
                decoded = dec(padded).decode("utf-8", errors="strict")
                break
            except Exception:
                continue
        if "@" in decoded and ":" in decoded:
            creds, hostport = decoded.rsplit("@", 1)
            if ":" in creds and ":" in hostport:
                method, password = creds.split(":", 1)
                h_part, p_part = hostport.rsplit(":", 1)
                host = h_part.strip("[]")
                port = safe_port(p_part, 0)

    if not method or not password or not host or not (1 <= port <= 65535):
        stats["skipped_invalid"] += 1
        return None
    if is_ssrf_host(host):
        stats["skipped_ssrf"] += 1
        return None

    return {
        "type": "shadowsocks",
        "tag": tag or f"ss-{host}-{port}",
        "server": host,
        "server_port": port,
        "method": method.strip(),
        "password": password,
        "domain_resolver": "dns-direct",
    }


def parse_vmess_uri(
    uri: str, allow_insecure: bool, stats: Dict[str, int]
) -> Optional[Dict[str, Any]]:
    body = uri[len("vmess://") :].split("#", 1)[0].strip()
    padded = body + ("=" * ((-len(body)) % 4))
    data: Optional[Dict[str, Any]] = None
    for dec in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            obj = json.loads(dec(padded).decode("utf-8", errors="ignore"))
            if isinstance(obj, dict):
                data = obj
                break
        except Exception:
            continue
    if not data:
        stats["skipped_invalid"] += 1
        return None

    host = str(data.get("add") or "").strip()
    port = safe_port(str(data.get("port") or ""), 0)
    uuid = str(data.get("id") or "").strip()
    if not host or not uuid or not (1 <= port <= 65535):
        stats["skipped_invalid"] += 1
        return None
    if is_ssrf_host(host):
        stats["skipped_ssrf"] += 1
        return None

    net_type = str(data.get("net") or "tcp").strip().lower()
    tls_val = str(data.get("tls") or "").strip().lower()
    sni = str(data.get("sni") or data.get("host") or host).strip()
    fp = str(data.get("fp") or "").strip()
    insecure_flag = is_truthy(str(data.get("allowInsecure") or "")) or is_truthy(str(data.get("insecure") or ""))
    if insecure_flag and not allow_insecure:
        stats["skipped_insecure"] += 1
        return None

    outbound: Dict[str, Any] = {
        "type": "vmess",
        "tag": sanitize_tag(str(data.get("ps") or ""), f"vmess-{host}-{port}"),
        "server": host,
        "server_port": port,
        "uuid": uuid,
        "security": str(data.get("scy") or "auto").strip() or "auto",
        "alter_id": int(data.get("aid") or 0),
        "domain_resolver": "dns-direct",
    }
    if tls_val in {"tls", "1", "true"}:
        tls_cfg: Dict[str, Any] = {"enabled": True, "server_name": sni}
        if fp:
            tls_cfg["utls"] = {"enabled": True, "fingerprint": fp}
        if insecure_flag and allow_insecure:
            tls_cfg["insecure"] = True
        outbound["tls"] = tls_cfg

    if net_type == "ws":
        transport: Dict[str, Any] = {"type": "ws"}
        if data.get("path"):
            transport["path"] = str(data["path"])
        if data.get("host"):
            transport["headers"] = {"Host": str(data["host"])}
        outbound["transport"] = transport
    elif net_type == "grpc":
        transport = {"type": "grpc"}
        if data.get("path"):
            transport["service_name"] = str(data["path"])
        outbound["transport"] = transport
    elif net_type == "httpupgrade":
        transport = {"type": "httpupgrade"}
        if data.get("path"):
            transport["path"] = str(data["path"])
        if data.get("host"):
            transport["host"] = str(data["host"])
        outbound["transport"] = transport
    elif net_type in {"xhttp", "splithttp"}:
        stats["skipped_xhttp"] = stats.get("skipped_xhttp", 0) + 1
        stats["skipped_unsupported"] = stats.get("skipped_unsupported", 0) + 1
        return None
    elif net_type not in {"tcp", "raw", ""}:
        stats["skipped_unsupported"] += 1
        return None
    return outbound


def parse_tuic_uri(
    uri: str, allow_insecure: bool, stats: Dict[str, int]
) -> Optional[Dict[str, Any]]:
    try:
        parsed = urllib.parse.urlsplit(uri)
    except ValueError:
        stats["skipped_invalid"] += 1
        return None

    raw_user = urllib.parse.unquote(parsed.username or "").strip()
    raw_pass = urllib.parse.unquote(parsed.password or "").strip()
    if not raw_pass and ":" in raw_user:
        uuid_part, pwd_part = raw_user.split(":", 1)
    else:
        uuid_part, pwd_part = raw_user, raw_pass

    host = parsed.hostname or ""
    try:
        port = parsed.port or 443
    except ValueError:
        stats["skipped_invalid"] += 1
        return None

    if not uuid_part or not host or not (1 <= port <= 65535):
        stats["skipped_invalid"] += 1
        return None
    if is_ssrf_host(host):
        stats["skipped_ssrf"] += 1
        return None

    q = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}
    sni = (q.get("sni") or host).strip()
    alpn_raw = (q.get("alpn") or "h3").strip()
    cc = (q.get("congestion_control") or "bbr").strip().lower()
    if cc not in {"cubic", "new_reno", "bbr"}:
        cc = "bbr"
    udp_mode = (q.get("udp_relay_mode") or "").strip().lower()
    insecure_flag = (
        is_truthy(q.get("allow_insecure"))
        or is_truthy(q.get("allowInsecure"))
        or is_truthy(q.get("insecure"))
    )
    if insecure_flag and not allow_insecure:
        stats["skipped_insecure"] += 1
        return None

    tls_cfg: Dict[str, Any] = {"enabled": True, "server_name": sni}
    alpn_list = [item.strip() for item in alpn_raw.split(",") if item.strip()]
    if alpn_list:
        tls_cfg["alpn"] = alpn_list
    if insecure_flag and allow_insecure:
        tls_cfg["insecure"] = True

    outbound: Dict[str, Any] = {
        "type": "tuic",
        "tag": sanitize_tag(parsed.fragment, f"tuic-{host}-{port}"),
        "server": host,
        "server_port": port,
        "uuid": uuid_part,
        "password": pwd_part,
        "congestion_control": cc,
        "domain_resolver": "dns-direct",
        "tls": tls_cfg,
    }
    if udp_mode in {"native", "quic"}:
        outbound["udp_relay_mode"] = udp_mode
    return outbound


def parse_wireguard_uri(
    uri: str, allow_insecure: bool, stats: Dict[str, int]
) -> Optional[Dict[str, Any]]:
    _ = allow_insecure
    try:
        parsed = urllib.parse.urlsplit(uri)
    except ValueError:
        stats["skipped_invalid"] += 1
        return None

    priv_key = urllib.parse.unquote(parsed.username or "").strip().replace(" ", "+")
    host = parsed.hostname or ""
    try:
        port = parsed.port or 51820
    except ValueError:
        stats["skipped_invalid"] += 1
        return None

    q = {k.lower(): v[0] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}
    pub_key = (
        q.get("publickey") or q.get("public_key") or q.get("peer_public_key") or ""
    ).strip().replace(" ", "+")
    psk = (q.get("presharedkey") or q.get("pre_shared_key") or q.get("psk") or "").strip().replace(" ", "+")
    addr_raw = (q.get("address") or q.get("ip") or "10.7.0.2/32").strip()
    addrs = [a.strip() for a in addr_raw.split(",") if a.strip()]
    addrs = [(a if "/" in a else (f"{a}/128" if ":" in a else f"{a}/32")) for a in addrs] or ["10.7.0.2/32"]
    wg_mtu = max(1200, min(1500, safe_port(q.get("mtu"), 1280)))

    if not priv_key or not pub_key or not host or not (1 <= port <= 65535):
        stats["skipped_invalid"] += 1
        return None
    if is_ssrf_host(host):
        stats["skipped_ssrf"] += 1
        return None

    reserved_vals: Optional[List[int]] = None
    res_raw = (q.get("reserved") or "").strip()
    if res_raw:
        parts = [p.strip() for p in res_raw.split(",") if p.strip()]
        if len(parts) == 3 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
            reserved_vals = [int(p) for p in parts]

    node: Dict[str, Any] = {
        "type": "wireguard",
        "tag": sanitize_tag(parsed.fragment, f"wg-{host}-{port}"),
        "server": host,
        "server_port": port,
        "private_key": priv_key,
        "peer_public_key": pub_key,
        "local_address": addrs,
        "mtu": wg_mtu,
        "domain_resolver": "dns-direct",
    }
    if psk:
        node["pre_shared_key"] = psk
    if reserved_vals is not None:
        node["reserved"] = reserved_vals
    return node


def _node_to_singbox_wireguard_endpoint(node: Dict[str, Any]) -> Dict[str, Any]:
    """Convert canonical internal WireGuard node dict into sing-box 1.12 native endpoint object."""
    peer: Dict[str, Any] = {
        "address": str(node["server"]),
        "port": int(node["server_port"]),
        "public_key": str(node["peer_public_key"]),
        "allowed_ips": ["0.0.0.0/0", "::/0"],
    }
    if node.get("pre_shared_key"):
        peer["pre_shared_key"] = str(node["pre_shared_key"])
    if isinstance(node.get("reserved"), list) and len(node["reserved"]) == 3:
        peer["reserved"] = [int(x) for x in node["reserved"]]

    ep: Dict[str, Any] = {
        "type": "wireguard",
        "tag": str(node["tag"]),
        "system": False,
        "mtu": max(1200, min(1500, int(node.get("mtu") or 1280))),
        "address": list(node.get("local_address") or ["10.7.0.2/32"]),
        "private_key": str(node["private_key"]),
        "domain_resolver": str(node.get("domain_resolver") or "dns-direct"),
        "peers": [peer],
    }
    if node.get("detour"):
        ep["detour"] = str(node["detour"])
    return ep


SINGBOX_UTLS_FINGERPRINTS = {
    "chrome",
    "firefox",
    "edge",
    "safari",
    "360",
    "qq",
    "ios",
    "android",
    "random",
    "randomized",
}

XRAY_TLS_PIN_VALUE_KEYS_NORM = {
    "pinnedpeercertsha256",
    "pinnedpeercertificatechainsha256",
    "pinnedpeercertificatepublickeysha256",
    "verifypeercertbyname",
    "verifypeercertinnames",
    "certificates",
}

XRAY_TLS_PIN_BOOL_KEYS_NORM = {
    "disablesystemroot",
    "allowinsecureifpinnedpeercertificate",
}


def _normalize_utls_fingerprint(fp: str) -> str:
    """Map Xray-only uTLS fingerprint aliases onto sing-box 1.12 supported values."""
    low = (fp or "").strip().lower()
    if not low or low == "none":
        return ""
    if low in SINGBOX_UTLS_FINGERPRINTS:
        return low
    for prefix in ("chrome", "firefox", "safari", "edge", "ios", "android", "qq", "360", "randomized", "random"):
        if low.startswith(prefix):
            return prefix
    return "chrome"


def _has_xray_tls_pin_or_verify_override(ts: Dict[str, Any]) -> bool:
    """
    Detect Xray-core v25/v26+ TLS certificate-pinning or custom peer-name verification
    fields (e.g. decoy SNI + self-signed .home.arpa cert verified via pinnedPeerCertSha256
    or verifyPeerCertByName). sing-box 1.12.8 lacks leaf-cert SHA256 pinning / peer-name
    override fields, so dropping them causes x509 hostname verification failures on every node.
    """
    for raw_k, val in ts.items():
        norm_k = str(raw_k).strip().lower().replace("_", "")
        if norm_k in XRAY_TLS_PIN_VALUE_KEYS_NORM:
            if isinstance(val, str) and val.strip():
                return True
            if isinstance(val, list) and any(
                (isinstance(item, dict) and bool(item)) or (item is not None and not isinstance(item, dict) and str(item).strip())
                for item in val
            ):
                return True
        elif norm_k in XRAY_TLS_PIN_BOOL_KEYS_NORM:
            if is_truthy(val):
                return True
    return False


def _convert_xray_outbound_to_singbox(
    ob: Dict[str, Any],
    fallback_remark: str,
    allow_insecure: bool,
    stats: Dict[str, int],
    allow_pinned_tls_compat: bool = True,
) -> Optional[Dict[str, Any]]:
    """Convert an Xray-core outbound JSON dict (Remnawave XRAY_JSON / Happ format) to sing-box 1.12."""
    proto = str(ob.get("protocol") or "").strip().lower()
    if proto in {"freedom", "blackhole", "dns", "loopback", ""}:
        return None
    settings = ob.get("settings") if isinstance(ob.get("settings"), dict) else {}
    stream = ob.get("streamSettings") if isinstance(ob.get("streamSettings"), dict) else {}
    raw_tag = fallback_remark or str(ob.get("tag") or "")

    outbound: Optional[Dict[str, Any]] = None
    host = ""
    port = 0

    if proto == "vless":
        vnext = settings.get("vnext")
        if not isinstance(vnext, list) or not vnext or not isinstance(vnext[0], dict):
            stats["skipped_invalid"] += 1
            return None
        srv = vnext[0]
        users = srv.get("users")
        if not isinstance(users, list) or not users or not isinstance(users[0], dict):
            stats["skipped_invalid"] += 1
            return None
        usr = users[0]
        host = str(srv.get("address") or "").strip()
        port = safe_port(str(srv.get("port") or ""), 0)
        uuid = str(usr.get("id") or "").strip()
        if not host or not uuid or not (1 <= port <= 65535):
            stats["skipped_invalid"] += 1
            return None
        if is_ssrf_host(host):
            stats["skipped_ssrf"] += 1
            return None
        outbound = {
            "type": "vless",
            "tag": sanitize_tag(raw_tag, f"vless-{host}-{port}"),
            "server": host,
            "server_port": port,
            "uuid": uuid,
            "domain_resolver": "dns-direct",
        }
        flow = str(usr.get("flow") or "").strip()
        net = str(stream.get("network") or "tcp").strip().lower()
        if flow and net in {"tcp", "raw", ""}:
            outbound["flow"] = flow
    elif proto == "trojan":
        srvs = settings.get("servers")
        if not isinstance(srvs, list) or not srvs or not isinstance(srvs[0], dict):
            stats["skipped_invalid"] += 1
            return None
        srv = srvs[0]
        host = str(srv.get("address") or "").strip()
        port = safe_port(str(srv.get("port") or ""), 0)
        pwd = str(srv.get("password") or "").strip()
        if not host or not pwd or not (1 <= port <= 65535):
            stats["skipped_invalid"] += 1
            return None
        if is_ssrf_host(host):
            stats["skipped_ssrf"] += 1
            return None
        outbound = {
            "type": "trojan",
            "tag": sanitize_tag(raw_tag, f"trojan-{host}-{port}"),
            "server": host,
            "server_port": port,
            "password": pwd,
            "domain_resolver": "dns-direct",
        }
    elif proto == "shadowsocks":
        srvs = settings.get("servers")
        if not isinstance(srvs, list) or not srvs or not isinstance(srvs[0], dict):
            stats["skipped_invalid"] += 1
            return None
        srv = srvs[0]
        host = str(srv.get("address") or "").strip()
        port = safe_port(str(srv.get("port") or ""), 0)
        method = str(srv.get("method") or "").strip()
        pwd = str(srv.get("password") or "").strip()
        if not host or not method or not pwd or not (1 <= port <= 65535):
            stats["skipped_invalid"] += 1
            return None
        if is_ssrf_host(host):
            stats["skipped_ssrf"] += 1
            return None
        outbound = {
            "type": "shadowsocks",
            "tag": sanitize_tag(raw_tag, f"ss-{host}-{port}"),
            "server": host,
            "server_port": port,
            "method": method,
            "password": pwd,
            "domain_resolver": "dns-direct",
        }
    elif proto == "vmess":
        vnext = settings.get("vnext")
        if not isinstance(vnext, list) or not vnext or not isinstance(vnext[0], dict):
            stats["skipped_invalid"] += 1
            return None
        srv = vnext[0]
        users = srv.get("users")
        if not isinstance(users, list) or not users or not isinstance(users[0], dict):
            stats["skipped_invalid"] += 1
            return None
        usr = users[0]
        host = str(srv.get("address") or "").strip()
        port = safe_port(str(srv.get("port") or ""), 0)
        uuid = str(usr.get("id") or "").strip()
        if not host or not uuid or not (1 <= port <= 65535):
            stats["skipped_invalid"] += 1
            return None
        if is_ssrf_host(host):
            stats["skipped_ssrf"] += 1
            return None
        outbound = {
            "type": "vmess",
            "tag": sanitize_tag(raw_tag, f"vmess-{host}-{port}"),
            "server": host,
            "server_port": port,
            "uuid": uuid,
            "security": str(usr.get("security") or "auto"),
            "alter_id": int(usr.get("alterId") or 0),
            "domain_resolver": "dns-direct",
        }
    else:
        stats["skipped_unsupported"] += 1
        return None

    # Stream security (TLS / Reality)
    sec = str(stream.get("security") or "").strip().lower()
    if sec == "reality":
        rs = stream.get("realitySettings") if isinstance(stream.get("realitySettings"), dict) else {}
        pbk = str(rs.get("publicKey") or rs.get("password") or "").strip()
        if not pbk:
            stats["skipped_invalid"] += 1
            return None
        sni = str(rs.get("serverName") or host).strip()
        fp = _normalize_utls_fingerprint(str(rs.get("fingerprint") or "chrome")) or "chrome"
        sid = str(rs.get("shortId") or "").strip()
        reality_cfg: Dict[str, Any] = {"enabled": True, "public_key": pbk}
        if sid:
            reality_cfg["short_id"] = sid
        outbound["tls"] = {
            "enabled": True,
            "server_name": sni,
            "utls": {"enabled": True, "fingerprint": fp},
            "reality": reality_cfg,
        }
    elif sec == "tls" or proto == "trojan":
        ts = stream.get("tlsSettings") if isinstance(stream.get("tlsSettings"), dict) else {}
        insecure_flag = is_truthy(ts.get("allowInsecure"))
        has_pin_override = _has_xray_tls_pin_or_verify_override(ts)
        need_insecure_compat = False
        if has_pin_override:
            if allow_pinned_tls_compat or allow_insecure:
                need_insecure_compat = True
                stats["pinned_tls_compat"] = stats.get("pinned_tls_compat", 0) + 1
            else:
                stats["skipped_insecure"] += 1
                return None
        elif insecure_flag:
            if not allow_insecure:
                stats["skipped_insecure"] += 1
                return None
            need_insecure_compat = True
        sni = str(ts.get("serverName") or host).strip()
        tls_cfg: Dict[str, Any] = {"enabled": True, "server_name": sni}
        fp = _normalize_utls_fingerprint(str(ts.get("fingerprint") or ""))
        if fp:
            tls_cfg["utls"] = {"enabled": True, "fingerprint": fp}
        alpn = ts.get("alpn")
        if isinstance(alpn, list) and alpn:
            tls_cfg["alpn"] = [str(a) for a in alpn if str(a).strip()]
        if need_insecure_compat:
            tls_cfg["insecure"] = True
        outbound["tls"] = tls_cfg

    # Stream transport
    net = str(stream.get("network") or "tcp").strip().lower()
    if net == "grpc":
        gs = stream.get("grpcSettings") if isinstance(stream.get("grpcSettings"), dict) else {}
        tr: Dict[str, Any] = {"type": "grpc"}
        if gs.get("serviceName"):
            tr["service_name"] = str(gs["serviceName"])
        outbound["transport"] = tr
    elif net == "ws":
        ws = stream.get("wsSettings") if isinstance(stream.get("wsSettings"), dict) else {}
        tr = {"type": "ws"}
        if ws.get("path"):
            tr["path"] = str(ws["path"])
        hdrs = ws.get("headers") if isinstance(ws.get("headers"), dict) else {}
        ws_host = hdrs.get("Host") or hdrs.get("host") or ws.get("host")
        if ws_host:
            tr["headers"] = {"Host": str(ws_host)}
        outbound["transport"] = tr
    elif net == "httpupgrade":
        hu = stream.get("httpupgradeSettings") if isinstance(stream.get("httpupgradeSettings"), dict) else {}
        tr = {"type": "httpupgrade"}
        if hu.get("path"):
            tr["path"] = str(hu["path"])
        if hu.get("host"):
            tr["host"] = str(hu["host"])
        outbound["transport"] = tr
    elif net in {"http", "h2"}:
        hs = stream.get("httpSettings") if isinstance(stream.get("httpSettings"), dict) else {}
        tr = {"type": "http"}
        if hs.get("path"):
            tr["path"] = str(hs["path"])
        if isinstance(hs.get("host"), list) and hs["host"]:
            tr["host"] = [str(h) for h in hs["host"] if str(h).strip()]
        elif isinstance(hs.get("host"), str) and hs["host"].strip():
            tr["host"] = [hs["host"].strip()]
        outbound["transport"] = tr
    elif net in {"xhttp", "splithttp"}:
        stats["skipped_xhttp"] = stats.get("skipped_xhttp", 0) + 1
        stats["skipped_unsupported"] = stats.get("skipped_unsupported", 0) + 1
        return None
    elif net not in {"tcp", "raw", ""}:
        stats["skipped_unsupported"] += 1
        return None

    return outbound


def _normalize_singbox_outbound(
    ob: Dict[str, Any],
    allow_insecure: bool,
    stats: Dict[str, int],
) -> Optional[Dict[str, Any]]:
    """Validate & normalize a native sing-box proxy outbound or WireGuard endpoint from a sing-box JSON subscription."""
    ptype = str(ob.get("type") or "").strip().lower()
    if ptype in {"selector", "urltest", "direct", "block", "dns", ""}:
        return None
    if ptype == "wireguard":
        peers = ob.get("peers") if isinstance(ob.get("peers"), list) else []
        peer0 = peers[0] if (peers and isinstance(peers[0], dict)) else {}
        host = str(peer0.get("address") or peer0.get("server") or ob.get("server") or "").strip()
        port = safe_port(str(peer0.get("port") or peer0.get("server_port") or ob.get("server_port") or ""), 0)
        priv_key = str(ob.get("private_key") or "").strip()
        pub_key = str(peer0.get("public_key") or ob.get("peer_public_key") or "").strip()
        if not host or not priv_key or not pub_key or not (1 <= port <= 65535):
            stats["skipped_invalid"] += 1
            return None
        if is_ssrf_host(host):
            stats["skipped_ssrf"] += 1
            return None
        addrs_raw = ob.get("address") or ob.get("local_address") or ["10.7.0.2/32"]
        addrs = [str(a).strip() for a in (addrs_raw if isinstance(addrs_raw, list) else [addrs_raw]) if str(a).strip()]
        wg_node: Dict[str, Any] = {
            "type": "wireguard",
            "tag": sanitize_tag(str(ob.get("tag") or ""), f"wg-{host}-{port}"),
            "server": host,
            "server_port": port,
            "private_key": priv_key,
            "peer_public_key": pub_key,
            "local_address": addrs or ["10.7.0.2/32"],
            "mtu": max(1200, min(1500, safe_port(str(ob.get("mtu") or "1280"), 1280))),
            "domain_resolver": "dns-direct",
        }
        psk = str(peer0.get("pre_shared_key") or ob.get("pre_shared_key") or "").strip()
        if psk:
            wg_node["pre_shared_key"] = psk
        res_arr = peer0.get("reserved") or ob.get("reserved")
        if isinstance(res_arr, list) and len(res_arr) == 3 and all(isinstance(x, int) for x in res_arr):
            wg_node["reserved"] = [int(x) for x in res_arr]
        return wg_node

    if ptype not in {"vless", "hysteria2", "trojan", "shadowsocks", "vmess", "tuic"}:
        stats["skipped_unsupported"] += 1
        return None
    host = str(ob.get("server") or "").strip()
    port = safe_port(str(ob.get("server_port") or ""), 0)
    if not host or not (1 <= port <= 65535):
        stats["skipped_invalid"] += 1
        return None
    if is_ssrf_host(host):
        stats["skipped_ssrf"] += 1
        return None

    tls = ob.get("tls") if isinstance(ob.get("tls"), dict) else {}
    if bool(tls.get("insecure", False)) and not allow_insecure:
        stats["skipped_insecure"] += 1
        return None

    cleaned = json.loads(json.dumps(ob))
    cleaned["tag"] = sanitize_tag(str(ob.get("tag") or ""), f"{ptype}-{host}-{port}")
    cleaned["server"] = host
    cleaned["server_port"] = port
    cleaned["domain_resolver"] = "dns-direct"
    cleaned.pop("detour", None)
    cleaned.pop("domain_strategy", None)
    return cleaned


def outbound_to_share_uri(node: Dict[str, Any]) -> Optional[str]:
    """Synthesize a portable share URI from a sing-box outbound (for export-uris / NekoBox)."""
    ptype = str(node.get("type") or "").lower()
    host = str(node.get("server") or "")
    port = int(node.get("server_port") or 443)
    host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
    frag = urllib.parse.quote(str(node.get("tag") or f"{ptype}-{host}"), safe="")
    tls = node.get("tls") if isinstance(node.get("tls"), dict) else {}
    tr = node.get("transport") if isinstance(node.get("transport"), dict) else {}

    if ptype == "vless" and node.get("uuid"):
        params: Dict[str, str] = {"encryption": "none"}
        if node.get("flow"):
            params["flow"] = str(node["flow"])
        tr_type = str(tr.get("type") or "tcp")
        params["type"] = tr_type
        if tr_type == "grpc" and tr.get("service_name"):
            params["serviceName"] = str(tr["service_name"])
        elif tr_type in {"ws", "httpupgrade"}:
            if tr.get("path"):
                params["path"] = str(tr["path"])
            h = tr.get("host") or (tr.get("headers") or {}).get("Host")
            if h:
                params["host"] = str(h)
        if tls.get("enabled"):
            reality = tls.get("reality") if isinstance(tls.get("reality"), dict) else {}
            if reality.get("enabled"):
                params["security"] = "reality"
                if reality.get("public_key"):
                    params["pbk"] = str(reality["public_key"])
                if reality.get("short_id"):
                    params["sid"] = str(reality["short_id"])
            else:
                params["security"] = "tls"
            if tls.get("server_name"):
                params["sni"] = str(tls["server_name"])
            utls = tls.get("utls") if isinstance(tls.get("utls"), dict) else {}
            if utls.get("fingerprint"):
                params["fp"] = str(utls["fingerprint"])
            if tls.get("insecure"):
                params["allowInsecure"] = "1"
        return f"vless://{node['uuid']}@{host_fmt}:{port}?{urllib.parse.urlencode(params)}#{frag}"

    if ptype == "hysteria2" and node.get("password"):
        params = {}
        if tls.get("server_name"):
            params["sni"] = str(tls["server_name"])
        if tls.get("insecure"):
            params["insecure"] = "1"
        obfs = node.get("obfs") if isinstance(node.get("obfs"), dict) else {}
        if obfs.get("type"):
            params["obfs"] = str(obfs["type"])
            if obfs.get("password"):
                params["obfs-password"] = str(obfs["password"])
        qs = f"?{urllib.parse.urlencode(params)}" if params else ""
        pwd = urllib.parse.quote(str(node["password"]), safe="")
        return f"hysteria2://{pwd}@{host_fmt}:{port}/{qs}#{frag}"

    if ptype == "trojan" and node.get("password"):
        params = {}
        if tls.get("server_name"):
            params["sni"] = str(tls["server_name"])
        if tr.get("type"):
            params["type"] = str(tr["type"])
        if tls.get("insecure"):
            params["allowInsecure"] = "1"
        qs = f"?{urllib.parse.urlencode(params)}" if params else ""
        pwd = urllib.parse.quote(str(node["password"]), safe="")
        return f"trojan://{pwd}@{host_fmt}:{port}{qs}#{frag}"

    if ptype == "shadowsocks" and node.get("method") and node.get("password"):
        userinfo = base64.urlsafe_b64encode(f"{node['method']}:{node['password']}".encode("utf-8")).decode("ascii").rstrip("=")
        return f"ss://{userinfo}@{host_fmt}:{port}#{frag}"

    if ptype == "vmess" and node.get("uuid"):
        tr_type = str(tr.get("type") or "tcp")
        tr_host = ""
        if isinstance(tr.get("headers"), dict) and tr["headers"].get("Host"):
            tr_host = str(tr["headers"]["Host"])
        elif isinstance(tr.get("host"), list) and tr["host"]:
            tr_host = str(tr["host"][0])
        elif tr.get("host"):
            tr_host = str(tr["host"])
        tr_path = str(tr.get("service_name") if tr_type == "grpc" else (tr.get("path") or ""))
        vmess_obj = {
            "v": "2",
            "ps": str(node.get("tag") or f"vmess-{host}"),
            "add": host,
            "port": str(port),
            "id": str(node["uuid"]),
            "aid": str(int(node.get("alter_id") or 0)),
            "scy": str(node.get("security") or "auto"),
            "net": tr_type,
            "type": "none",
            "host": tr_host,
            "path": tr_path,
            "tls": "tls" if tls.get("enabled") else "",
            "sni": str(tls.get("server_name") or ""),
        }
        b64_payload = base64.b64encode(json.dumps(vmess_obj, separators=(",", ":")).encode("utf-8")).decode("ascii")
        return f"vmess://{b64_payload}"

    if ptype == "tuic" and node.get("uuid"):
        params = {"congestion_control": str(node.get("congestion_control") or "bbr")}
        if tls.get("server_name"):
            params["sni"] = str(tls["server_name"])
        if isinstance(tls.get("alpn"), list) and tls["alpn"]:
            params["alpn"] = ",".join(str(a) for a in tls["alpn"])
        if node.get("udp_relay_mode"):
            params["udp_relay_mode"] = str(node["udp_relay_mode"])
        if tls.get("insecure"):
            params["allow_insecure"] = "1"
        u_enc = urllib.parse.quote(str(node["uuid"]), safe="")
        p_enc = urllib.parse.quote(str(node.get("password") or ""), safe="")
        return f"tuic://{u_enc}:{p_enc}@{host_fmt}:{port}?{urllib.parse.urlencode(params)}#{frag}"

    if ptype == "wireguard" and node.get("private_key") and node.get("peer_public_key"):
        params = {
            "publickey": str(node["peer_public_key"]),
            "address": ",".join(str(a) for a in (node.get("local_address") or ["10.7.0.2/32"])),
            "mtu": str(int(node.get("mtu") or 1280)),
        }
        if node.get("pre_shared_key"):
            params["presharedkey"] = str(node["pre_shared_key"])
        if isinstance(node.get("reserved"), list) and len(node["reserved"]) == 3:
            params["reserved"] = ",".join(str(int(x)) for x in node["reserved"])
        priv_enc = urllib.parse.quote(str(node["private_key"]), safe="")
        return f"wireguard://{priv_enc}@{host_fmt}:{port}?{urllib.parse.urlencode(params)}#{frag}"

    return None


def parse_json_subscription_payload(
    raw_bytes: bytes,
    allow_insecure: bool = False,
    node_filter: str = "",
    node_exclude: str = "",
    protocol_order: Optional[List[str]] = None,
    max_nodes: int = 30,
    allow_pinned_tls_compat: bool = True,
) -> Optional[Tuple[List[Dict[str, Any]], Dict[str, int], str]]:
    """
    Parse Remnawave/Happ XRAY_JSON (single config or array of configs) or native sing-box JSON.
    Returns (nodes, stats, format_name) if raw_bytes is valid JSON (or base64-wrapped JSON), else None.
    """
    text = raw_bytes.decode("utf-8-sig", errors="ignore").strip()
    if not text:
        return None

    parsed_obj: Any = None
    if text.startswith(("{", "[")):
        try:
            parsed_obj = json.loads(text)
        except Exception:
            return None
    else:
        non_comment = "\n".join(
            ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")
        )
        if non_comment and not non_comment.startswith("<"):
            compact = re.sub(r"\s+", "", non_comment)
            padded = compact + ("=" * ((-len(compact)) % 4))
            for dec in (base64.b64decode, base64.urlsafe_b64decode):
                try:
                    cand = dec(padded).decode("utf-8-sig", errors="ignore").strip()
                    if cand.startswith(("{", "[")):
                        parsed_obj = json.loads(cand)
                        break
                except Exception:
                    continue
    if parsed_obj is None:
        return None

    stats: Dict[str, int] = {
        "total_uris": 0,
        "parsed": 0,
        "skipped_insecure": 0,
        "skipped_ssrf": 0,
        "skipped_invalid": 0,
        "skipped_unsupported": 0,
        "skipped_xhttp": 0,
        "skipped_filtered": 0,
        "skipped_duplicate": 0,
        "pinned_tls_compat": 0,
        "selected": 0,
    }
    inc_re = re.compile(node_filter, re.IGNORECASE) if node_filter.strip() else None
    exc_re = re.compile(node_exclude, re.IGNORECASE) if node_exclude.strip() else None

    docs: List[Dict[str, Any]] = []
    if isinstance(parsed_obj, dict):
        docs = [parsed_obj]
    elif isinstance(parsed_obj, list):
        docs = [d for d in parsed_obj if isinstance(d, dict)]
    else:
        return None

    fmt_name = "json"
    raw_outbounds: List[Tuple[Dict[str, Any], str]] = []
    for doc in docs:
        doc_remark = str(doc.get("remarks") or doc.get("name") or doc.get("tag") or "").strip()
        has_ob_or_ep = False
        if isinstance(doc.get("outbounds"), list):
            has_ob_or_ep = True
            for ob in doc["outbounds"]:
                if isinstance(ob, dict):
                    raw_outbounds.append((ob, doc_remark))
        if isinstance(doc.get("endpoints"), list):
            has_ob_or_ep = True
            for ep in doc["endpoints"]:
                if isinstance(ep, dict):
                    raw_outbounds.append((ep, doc_remark))
        if not has_ob_or_ep and ("protocol" in doc or "type" in doc):
            raw_outbounds.append((doc, doc_remark))

    seen_keys = set()
    parsed_nodes: List[Dict[str, Any]] = []
    for ob, remark in raw_outbounds:
        node: Optional[Dict[str, Any]] = None
        if "protocol" in ob:
            fmt_name = "xray-json"
            if str(ob.get("protocol") or "").lower() in {"freedom", "blackhole", "dns", "loopback", ""}:
                continue
            stats["total_uris"] += 1
            node = _convert_xray_outbound_to_singbox(
                ob,
                remark,
                allow_insecure,
                stats,
                allow_pinned_tls_compat=allow_pinned_tls_compat,
            )
        elif "type" in ob:
            fmt_name = "singbox-json"
            if str(ob.get("type") or "").lower() in {"selector", "urltest", "direct", "block", "dns", ""}:
                continue
            stats["total_uris"] += 1
            node = _normalize_singbox_outbound(ob, allow_insecure, stats)
        else:
            continue

        if node is None:
            continue
        stats["parsed"] += 1
        tag = node["tag"]
        if inc_re and not inc_re.search(tag):
            stats["skipped_filtered"] += 1
            continue
        if exc_re and exc_re.search(tag):
            stats["skipped_filtered"] += 1
            continue
        dedup_key = (
            node["type"],
            node["server"].lower(),
            node["server_port"],
            node.get("uuid") or node.get("password") or node.get("private_key") or "",
            (node.get("tls") or {}).get("server_name", ""),
            (node.get("transport") or {}).get("service_name", ""),
            (node.get("transport") or {}).get("path", ""),
        )
        if dedup_key in seen_keys:
            stats["skipped_duplicate"] += 1
            continue
        seen_keys.add(dedup_key)
        parsed_nodes.append(node)

    order = [p.strip().lower() for p in (protocol_order or ["vless", "hysteria2", "trojan", "shadowsocks", "vmess", "tuic", "wireguard"]) if p.strip()]
    capped = _select_balanced_nodes(parsed_nodes, order, max_nodes=max_nodes)
    _assign_unique_tags(capped)
    stats["selected"] = len(capped)
    return capped, stats, fmt_name


def is_lte_node(tag: str) -> bool:
    return bool(LTE_NODE_TAG_RE.search(tag or ""))


def _select_balanced_nodes(
    parsed_nodes: List[Dict[str, Any]],
    protocol_order: List[str],
    max_nodes: int,
) -> List[Dict[str, Any]]:
    order = [p.strip().lower() for p in protocol_order if p.strip()] or ["vless", "hysteria2"]

    buckets: Dict[str, List[Dict[str, Any]]] = {p: [] for p in order}
    other: List[Dict[str, Any]] = []
    for node in parsed_nodes:
        proto = node["type"]
        if proto in buckets:
            buckets[proto].append(node)
        else:
            other.append(node)

    for proto in buckets:
        buckets[proto].sort(key=lambda n: 1 if is_low_priority_tag(n["tag"]) else 0)
    other.sort(key=lambda n: 1 if is_low_priority_tag(n["tag"]) else 0)

    present_protos = [p for p in order if buckets[p]]
    if max_nodes <= 0:
        # Unlimited catalog mode: preserve all valid nodes in deterministic protocol order
        all_ordered: List[Dict[str, Any]] = []
        for p in present_protos:
            all_ordered.extend(buckets[p])
        all_ordered.extend(other)
        return all_ordered

    cap = max(1, max_nodes)
    if not present_protos:
        return other[:cap]

    if len(present_protos) == 1 or cap < 3:
        combined: List[Dict[str, Any]] = []
        for p in present_protos:
            combined.extend(buckets[p])
        combined.extend(other)
        return combined[:cap]

    primary = present_protos[0]
    secondaries = present_protos[1:]
    sec_budget_total = max(1, int(cap * 0.30))
    sec_selected: List[Dict[str, Any]] = []
    sec_cursors = {p: 0 for p in secondaries}

    while len(sec_selected) < sec_budget_total:
        progressed = False
        for p in secondaries:
            if len(sec_selected) >= sec_budget_total:
                break
            idx = sec_cursors[p]
            if idx < len(buckets[p]):
                sec_selected.append(buckets[p][idx])
                sec_cursors[p] = idx + 1
                progressed = True
        if not progressed:
            break

    primary_budget = cap - len(sec_selected)
    prim_selected = buckets[primary][:primary_budget]
    selected = prim_selected + sec_selected

    if len(selected) < cap:
        leftovers: List[Dict[str, Any]] = []
        leftovers.extend(buckets[primary][len(prim_selected) :])
        for p in secondaries:
            leftovers.extend(buckets[p][sec_cursors[p] :])
        leftovers.extend(other)
        selected.extend(leftovers[: cap - len(selected)])

    return selected[:cap]


def _assign_unique_tags(nodes: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    used_tags = {"proxy-select", "auto-proxy", "direct", "upstream-proxy"}
    for node in nodes:
        base_tag = node["tag"]
        candidate = base_tag
        suffix = 2
        while candidate in used_tags:
            candidate = f"{base_tag}-{suffix}"
            suffix += 1
        node["tag"] = candidate
        used_tags.add(candidate)
    return nodes


def parse_subscription_uris(
    uris: List[str],
    allow_insecure: bool = False,
    node_filter: str = "",
    node_exclude: str = "",
    protocol_order: Optional[List[str]] = None,
    max_nodes: int = 30,
) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    stats: Dict[str, int] = {
        "total_uris": len(uris),
        "parsed": 0,
        "skipped_insecure": 0,
        "skipped_ssrf": 0,
        "skipped_invalid": 0,
        "skipped_unsupported": 0,
        "skipped_xhttp": 0,
        "skipped_filtered": 0,
        "skipped_duplicate": 0,
        "pinned_tls_compat": 0,
        "selected": 0,
    }

    inc_re = re.compile(node_filter, re.IGNORECASE) if node_filter.strip() else None
    exc_re = re.compile(node_exclude, re.IGNORECASE) if node_exclude.strip() else None

    seen_keys = set()
    parsed_nodes: List[Dict[str, Any]] = []

    for uri in uris:
        scheme = uri.split("://", 1)[0].strip().lower()
        node: Optional[Dict[str, Any]] = None
        if scheme == "vless":
            node = parse_vless_uri(uri, allow_insecure, stats)
        elif scheme in {"hysteria2", "hy2"}:
            node = parse_hysteria2_uri(uri, allow_insecure, stats)
        elif scheme == "trojan":
            node = parse_trojan_uri(uri, allow_insecure, stats)
        elif scheme == "ss":
            node = parse_shadowsocks_uri(uri, allow_insecure, stats)
        elif scheme == "vmess":
            node = parse_vmess_uri(uri, allow_insecure, stats)
        elif scheme == "tuic":
            node = parse_tuic_uri(uri, allow_insecure, stats)
        elif scheme in {"wireguard", "wg"}:
            node = parse_wireguard_uri(uri, allow_insecure, stats)
        else:
            stats["skipped_unsupported"] += 1
            continue

        if node is None:
            continue

        stats["parsed"] += 1
        tag = node["tag"]
        if inc_re and not inc_re.search(tag):
            stats["skipped_filtered"] += 1
            continue
        if exc_re and exc_re.search(tag):
            stats["skipped_filtered"] += 1
            continue

        dedup_key = (
            node["type"],
            node["server"].lower(),
            node["server_port"],
            node.get("uuid") or node.get("password") or node.get("private_key") or "",
            (node.get("tls") or {}).get("server_name", ""),
            (node.get("transport") or {}).get("service_name", ""),
            (node.get("transport") or {}).get("path", ""),
        )
        if dedup_key in seen_keys:
            stats["skipped_duplicate"] += 1
            continue
        seen_keys.add(dedup_key)
        parsed_nodes.append(node)

    order = [p.strip().lower() for p in (protocol_order or ["vless", "hysteria2", "trojan", "shadowsocks", "vmess", "tuic", "wireguard"]) if p.strip()]
    capped = _select_balanced_nodes(parsed_nodes, order, max_nodes=max_nodes)
    _assign_unique_tags(capped)
    stats["selected"] = len(capped)
    return capped, stats


def parse_subscription_payload(
    raw_bytes: bytes,
    allow_insecure: bool = False,
    node_filter: str = "",
    node_exclude: str = "",
    protocol_order: Optional[List[str]] = None,
    max_nodes: int = 30,
    allow_pinned_tls_compat: bool = True,
) -> Tuple[List[Dict[str, Any]], Dict[str, int], List[str], str]:
    """
    Unified subscription parser supporting:
    - Plain & base64 proxy URI lists (vless, hysteria2, trojan, ss, vmess)
    - Remnawave / Happ XRAY_JSON (single config or array of configs)
    - Native sing-box JSON subscriptions
    Returns (nodes, stats, exportable_uris, detected_format).
    """
    uris = decode_subscription_payload(raw_bytes)
    if uris:
        nodes, stats = parse_subscription_uris(
            uris,
            allow_insecure=allow_insecure,
            node_filter=node_filter,
            node_exclude=node_exclude,
            protocol_order=protocol_order,
            max_nodes=max_nodes,
        )
        return nodes, stats, uris, "uris"

    json_res = parse_json_subscription_payload(
        raw_bytes,
        allow_insecure=allow_insecure,
        node_filter=node_filter,
        node_exclude=node_exclude,
        protocol_order=protocol_order,
        max_nodes=max_nodes,
        allow_pinned_tls_compat=allow_pinned_tls_compat,
    )
    if json_res is not None:
        nodes, stats, fmt_name = json_res
        synth_uris = [u for u in (outbound_to_share_uri(n) for n in nodes) if u]
        return nodes, stats, synth_uris, fmt_name

    # Detect non-proxy response shape for clear non-secret diagnostics
    head = raw_bytes[:512].decode("utf-8", errors="ignore").strip()
    fmt = "empty"
    if head:
        low = head.lower()
        if low.startswith("<!doctype html") or low.startswith("<html") or "<html" in low:
            fmt = "html-page"
        elif low.startswith("happ://crypt"):
            fmt = "happ-encrypted"
        elif "proxies:" in low:
            fmt = "clash-yaml"
        else:
            fmt = "unknown"
    empty_stats: Dict[str, int] = {
        "total_uris": 0,
        "parsed": 0,
        "skipped_insecure": 0,
        "skipped_ssrf": 0,
        "skipped_invalid": 0,
        "skipped_unsupported": 0,
        "skipped_xhttp": 0,
        "skipped_filtered": 0,
        "skipped_duplicate": 0,
        "pinned_tls_compat": 0,
        "selected": 0,
    }
    return [], empty_stats, [], fmt


def summarize_unusable_payload(raw_bytes: bytes, uris: List[str], fmt: str) -> str:
    """Build a strictly non-secret diagnostic summary explaining why 0 proxy nodes were parsed."""
    parts = [f"format={fmt}", f"bytes={len(raw_bytes)}"]
    if uris:
        previews: List[str] = []
        for u in uris[:3]:
            try:
                sp = urllib.parse.urlsplit(u)
                sch = (sp.scheme or "?").lower()
                frag = urllib.parse.unquote(sp.fragment or "").strip()
                q = urllib.parse.parse_qs(sp.query)
                tr = (q.get("type") or [""])[0]
                sec = (q.get("security") or [""])[0]
                desc = f"{sch}://"
                if tr or sec:
                    desc += f"({','.join(x for x in (tr, sec) if x)})"
                if frag:
                    desc += f"#{frag[:60]}"
                previews.append(desc)
            except Exception:
                previews.append("<malformed-uri>")
        parts.append("samples=[" + "; ".join(previews) + "]")
    elif fmt == "html-page":
        parts.append("hint=panel returned an HTML web page instead of a subscription payload")
    elif fmt == "happ-encrypted":
        parts.append("hint=panel returned happ://crypt* payload decryptable only inside Happ app")
    elif fmt == "clash-yaml":
        parts.append("hint=panel returned Clash YAML; trying v2rayNG/sing-box User-Agent")
    return " ".join(parts)


def _encode_dns_query(hostname: str, txid: int) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii")
        for part in hostname.strip(".").split(".")
        if part
    )
    return header + labels + b"\x00" + struct.pack("!HH", 1, 1)


def _skip_dns_name(packet: bytes, offset: int) -> int:
    n = len(packet)
    while offset < n:
        length = packet[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + length
    return n


def _parse_dns_a_response(packet: bytes, expected_txid: int) -> List[str]:
    if len(packet) < 12:
        return []
    txid, _flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    if txid != expected_txid:
        return []
    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(packet, offset)
        offset += 4
    ips: List[str] = []
    for _ in range(ancount):
        if offset >= len(packet):
            break
        offset = _skip_dns_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(packet):
            break
        if rtype == 1 and rclass == 1 and rdlength == 4:
            ips.append(str(ipaddress.IPv4Address(packet[offset : offset + 4])))
        offset += rdlength
    return ips


def _resolve_ipv4_marked(
    host: str,
    dns_servers: Tuple[str, ...] = ("1.1.1.1", "8.8.8.8"),
    timeout: float = 2.0,
    fwmark: int = DEFAULT_FWMARK,
) -> List[str]:
    cleaned = host.strip().strip("[]")
    try:
        ipaddress.IPv4Address(cleaned)
        return [cleaned]
    except ValueError:
        pass

    for server in dns_servers:
        txid = random.randint(1, 65534)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(timeout)
            try:
                sock.setsockopt(socket.SOL_SOCKET, SO_MARK, fwmark)
            except OSError:
                pass
            sock.sendto(_encode_dns_query(cleaned, txid), (server, 53))
            resp, _ = sock.recvfrom(1500)
            ips = _parse_dns_a_response(resp, txid)
            if ips:
                return ips
        except OSError:
            continue
        finally:
            try:
                sock.close()
            except OSError:
                pass
    return []


def inspect_host_interfaces(
    ip_addr_output: Optional[str] = None,
    tun_iface: str = DEFAULT_TUN_IFACE,
) -> Dict[str, Any]:
    """
    Inspect active Linux host IPv4 interfaces to detect:
    - all_networks    : IPv4 networks (used for TUN CIDR collision avoidance)
    - docker_bridges  : list of (iface, cidr_str) for docker0/br-*/podman*/cni*/virbr*
    - foreign_vpns    : list of foreign tunnel interface names (tailscale*, wg*, tun*, etc.)
    """
    info: Dict[str, Any] = {
        "all_networks": [],
        "docker_bridges": [],
        "foreign_vpns": [],
    }
    raw = ip_addr_output
    if raw is None:
        try:
            res = subprocess.run(
                ["ip", "-4", "-o", "addr", "show"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            raw = res.stdout if res.returncode == 0 else ""
        except Exception:
            raw = ""

    seen_foreign = set()
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        iface = parts[1].split("@")[0]
        if iface in {"lo", tun_iface}:
            continue
        cidr_str = ""
        for idx, tok in enumerate(parts):
            if tok == "inet" and idx + 1 < len(parts):
                cidr_str = parts[idx + 1]
                break
        if cidr_str:
            try:
                net = ipaddress.ip_network(cidr_str, strict=False)
                if isinstance(net, ipaddress.IPv4Network):
                    info["all_networks"].append(net)
                    if iface == "docker0" or iface.startswith(_DOCKER_BRIDGE_PREFIXES):
                        info["docker_bridges"].append((iface, str(net)))
            except ValueError:
                pass

        if (
            iface.startswith(("tailscale", "wg", "tun", "tap", "nordlynx", "ppp", "zt", "mullvad", "proton"))
            and iface not in seen_foreign
        ):
            seen_foreign.add(iface)
            info["foreign_vpns"].append(iface)

    return info


def tun_cidr_overlaps(cidr: str, existing_nets: List[ipaddress.IPv4Network]) -> bool:
    try:
        tun_net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return True
    if not isinstance(tun_net, ipaddress.IPv4Network):
        return False
    return any(tun_net.overlaps(net) for net in existing_nets)


def pick_safe_tun_address(
    preferred: str = DEFAULT_TUN_ADDRESS,
    existing_nets: Optional[List[ipaddress.IPv4Network]] = None,
) -> str:
    nets = inspect_host_interfaces()["all_networks"] if existing_nets is None else existing_nets
    for cand in (preferred, *FALLBACK_TUN_ADDRESSES):
        if cand and not tun_cidr_overlaps(cand, nets):
            return cand
    return DEFAULT_TUN_ADDRESS


def compute_route_exclude_addresses(
    allow_lan: bool = True,
    docker_mode: str = "auto",
    coexist_vpn: str = "safe",
    host_info: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """
    Build sing-box tun-in.route_exclude_address list for a Linux host (D2, D5):
    - Always excludes loopback (127.0.0.0/8, ::1/128).
    - Excludes RFC1918 + link-local + IPv6 ULA/LLA when VPN_ALLOW_LAN=1.
    - Excludes auto-detected Docker/Podman/Libvirt bridge CIDRs when VPN_DOCKER_MODE != off.
    - Excludes Tailscale CGNAT (100.64.0.0/10) when Tailscale is detected & VPN_COEXIST_VPN=safe.
    """
    info = inspect_host_interfaces() if host_info is None else host_info
    excludes: List[str] = list(LOOPBACK_EXCLUDE_CIDRS)

    if allow_lan:
        excludes.extend(LAN_EXCLUDE_CIDRS)

    if (docker_mode or "auto").strip().lower() != "off":
        existing_v4 = []
        for entry in excludes:
            try:
                net = ipaddress.ip_network(entry, strict=False)
                if isinstance(net, ipaddress.IPv4Network):
                    existing_v4.append(net)
            except ValueError:
                pass
        for _iface, cidr in info.get("docker_bridges") or []:
            try:
                bnet = ipaddress.ip_network(cidr, strict=False)
                if isinstance(bnet, ipaddress.IPv4Network) and not any(
                    bnet.subnet_of(parent) for parent in existing_v4
                ):
                    excludes.append(str(bnet))
                    existing_v4.append(bnet)
            except ValueError:
                continue

    if (coexist_vpn or "safe").strip().lower() == "safe":
        foreign = info.get("foreign_vpns") or []
        if any(str(f).startswith("tailscale") for f in foreign):
            if TAILSCALE_CGNAT_CIDR not in excludes:
                excludes.append(TAILSCALE_CGNAT_CIDR)

    # Deduplicate preserving deterministic order
    seen = set()
    ordered: List[str] = []
    for item in excludes:
        if item not in seen:
            seen.add(item)
            ordered.append(item)
    return ordered


def parse_upstream_proxy(raw_url: str) -> Optional[Dict[str, Any]]:
    """
    Parse optional VPN_UPSTREAM_PROXY (http:// or socks5://) into a sing-box outbound
    with routing_mark=255 so sing-box can chain cleanly over a pre-existing corporate/local proxy (D5).
    """
    raw = (raw_url or "").strip()
    if not raw:
        return None
    parsed = urllib.parse.urlsplit(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme in {"socks", "socks5", "socks5h"}:
        ob_type = "socks"
        default_port = 1080
    elif scheme == "http":
        ob_type = "http"
        default_port = 8080
    else:
        raise ValueError(f"Unsupported VPN_UPSTREAM_PROXY scheme: {scheme!r} (use http:// or socks5://)")

    host = (parsed.hostname or "").strip()
    port = parsed.port or default_port
    if not host or not (1 <= port <= 65535):
        raise ValueError(f"Invalid VPN_UPSTREAM_PROXY address: {raw!r}")

    ob: Dict[str, Any] = {
        "type": ob_type,
        "tag": "upstream-proxy",
        "server": host,
        "server_port": port,
        "routing_mark": DEFAULT_FWMARK,
    }
    # ST-4: attach domain_resolver when upstream proxy server is a hostname (e.g. proxy.corp.local)
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ob["domain_resolver"] = "dns-direct"
    if parsed.username:
        ob["username"] = urllib.parse.unquote(parsed.username)
    if parsed.password:
        ob["password"] = urllib.parse.unquote(parsed.password)
    return ob


def _probe_single_node(
    node: Dict[str, Any], timeout: float = 1.5, fwmark: int = DEFAULT_FWMARK
) -> Tuple[bool, float]:
    host = node["server"]
    port = int(node["server_port"])
    t0 = time.monotonic()

    if node["type"] == "hysteria2":
        if _resolve_ipv4_marked(host, timeout=min(timeout, 1.5), fwmark=fwmark):
            return True, (time.monotonic() - t0) * 1000.0
        try:
            socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
            return True, (time.monotonic() - t0) * 1000.0
        except OSError:
            return False, 9999.0

    target_ips = _resolve_ipv4_marked(host, timeout=min(timeout, 1.5), fwmark=fwmark)
    if not target_ips:
        try:
            infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
            target_ips = [info[4][0] for info in infos[:2]]
        except OSError:
            return False, 9999.0

    for ip_str in target_ips[:2]:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout)
            try:
                sock.setsockopt(socket.SOL_SOCKET, SO_MARK, fwmark)
            except OSError:
                pass
            sock.connect((ip_str, port))
            return True, (time.monotonic() - t0) * 1000.0
        except OSError:
            continue
        finally:
            try:
                sock.close()
            except OSError:
                pass
    return False, 9999.0


def probe_reachable_nodes(
    candidates: List[Dict[str, Any]],
    protocol_order: List[str],
    max_nodes: int = 30,
    timeout: float = 1.5,
    max_workers: int = 24,
) -> Tuple[List[Dict[str, Any]], int, int]:
    if not candidates:
        return [], 0, 0

    probe_pool = candidates[: min(len(candidates), max(max_nodes * 4, 120))]
    results: List[Tuple[Dict[str, Any], float]] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(max_workers, len(probe_pool))) as pool:
        future_map = {pool.submit(_probe_single_node, node, timeout): node for node in probe_pool}
        for fut in concurrent.futures.as_completed(future_map):
            node = future_map[fut]
            try:
                ok, rtt_ms = fut.result()
                if ok:
                    results.append((node, rtt_ms))
            except Exception:
                continue

    if not results:
        fallback = _select_balanced_nodes(candidates, protocol_order, max_nodes=max_nodes)
        return _assign_unique_tags(fallback), len(probe_pool), 0

    results.sort(key=lambda item: (1 if is_low_priority_tag(item[0]["tag"]) else 0, item[1]))
    reachable_nodes = [item[0] for item in results]
    selected = _select_balanced_nodes(reachable_nodes, protocol_order, max_nodes=max_nodes)
    _assign_unique_tags(selected)
    return selected, len(probe_pool), len(reachable_nodes)


def _normalize_domain_entry(raw: str) -> Tuple[Optional[str], bool]:
    token = (raw or "").strip().lower()
    if not token:
        return None, False
    is_exact = False
    if token.startswith("="):
        is_exact = True
        token = token[1:].strip()
    elif token.startswith("*."):
        token = token[2:].strip()
    elif token.startswith("."):
        token = token[1:].strip()
    token = token.rstrip(".")
    if not token or "*" in token or "/" in token or ":" in token:
        return None, False
    if is_ssrf_host(token):
        return None, False
    try:
        ipaddress.ip_address(token)
        return None, False
    except ValueError:
        pass
    if not _VALID_DOMAIN_RE.match(token):
        return None, False
    return token, is_exact


def resolve_agent_policy(
    policy: str = "open",
    presets_raw: str = "ai,git,pkg",
    custom_domains_raw: str = "",
    extra_exact_domains: Optional[List[str]] = None,
) -> Dict[str, Any]:
    mode = (policy or "open").strip().lower()
    if mode not in {"open", "allowlist"}:
        log(f"Warning: unknown VPN_AGENT_POLICY '{mode}'; defaulting to 'open'")
        mode = "open"

    if mode == "open":
        return {
            "policy": "open",
            "presets": [],
            "exact_domains": [],
            "suffix_domains": [],
            "invalid_entries": [],
            "summary": "open",
        }

    chosen_presets: List[str] = []
    invalid_entries: List[str] = []
    suffix_set = set()
    exact_set = set(INTERNAL_INFRA_EXACT_DOMAINS)

    for raw_preset in (presets_raw or "").split(","):
        p = raw_preset.strip().lower()
        if not p or p == "none":
            continue
        if p in AGENT_POLICY_PRESETS:
            if p not in chosen_presets:
                chosen_presets.append(p)
            suffix_set.update(AGENT_POLICY_PRESETS[p])
        else:
            invalid_entries.append(f"preset:{p}")

    for raw_dom in (custom_domains_raw or "").split(","):
        if not raw_dom.strip():
            continue
        dom, is_exact = _normalize_domain_entry(raw_dom)
        if dom is None:
            invalid_entries.append(raw_dom.strip())
            continue
        if is_exact:
            exact_set.add(dom)
        else:
            suffix_set.add(dom)

    for extra in extra_exact_domains or []:
        dom, _ = _normalize_domain_entry(f"={extra}")
        if dom:
            exact_set.add(dom)

    exact_domains = sorted(
        d for d in exact_set if not any(d == s or d.endswith("." + s) for s in suffix_set)
    )
    suffix_domains = sorted(suffix_set)
    presets_label = ",".join(chosen_presets) if chosen_presets else "none"
    total_rules = len(exact_domains) + len(suffix_domains)
    return {
        "policy": "allowlist",
        "presets": chosen_presets,
        "exact_domains": exact_domains,
        "suffix_domains": suffix_domains,
        "invalid_entries": invalid_entries,
        "summary": f"allowlist (presets={presets_label}, domains={total_rules})",
    }


def apply_agent_policy_rules(cfg: Dict[str, Any], policy_info: Dict[str, Any]) -> None:
    if policy_info.get("policy") != "allowlist":
        return

    exact_domains: List[str] = list(policy_info.get("exact_domains") or [])
    suffix_domains: List[str] = list(policy_info.get("suffix_domains") or [])

    route = cfg.setdefault("route", {})
    base_rules: List[Dict[str, Any]] = [
        {"inbound": "dns-in", "action": "hijack-dns"},
        {"protocol": "dns", "action": "hijack-dns"},
        {"ip_is_private": True, "outbound": "direct"},
    ]
    if exact_domains:
        base_rules.append({"domain": exact_domains, "outbound": "proxy-select"})
    if suffix_domains:
        base_rules.append({"domain_suffix": suffix_domains, "outbound": "proxy-select"})
    base_rules.append({"network": ["tcp", "udp"], "action": "reject"})
    route["rules"] = base_rules

    dns = cfg.setdefault("dns", {})
    dns_rules: List[Dict[str, Any]] = []
    if exact_domains:
        dns_rules.append({"domain": exact_domains, "server": "dns-remote"})
    if suffix_domains:
        dns_rules.append({"domain_suffix": suffix_domains, "server": "dns-remote"})
    dns_rules.append({"query_type": list(_DNS_REJECT_QTYPES), "action": "reject"})
    dns["rules"] = dns_rules


def write_policy_state(policy_info: Dict[str, Any]) -> None:
    try:
        os.makedirs(RUN_VPN_DIR, exist_ok=True)
        path = os.path.join(RUN_VPN_DIR, "policy")
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(policy_info.get("summary", "open") + "\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except OSError:
        pass


def build_singbox_config(
    nodes: List[Dict[str, Any]],
    clash_secret: str,
    cache_path: str = "/var/lib/devinfra-vpn/cache.db",
    mtu: int = 1280,
    proxy_only: bool = False,
    tun_iface: str = DEFAULT_TUN_IFACE,
    tun_address: str = DEFAULT_TUN_ADDRESS,
    tun_stack: str = DEFAULT_TUN_STACK,
    route_exclude_address: Optional[List[str]] = None,
    clash_port: int = 9090,
    mixed_port: int = 2080,
    dns_listen_port: int = 1053,
    upstream_proxy_url: str = "",
    agent_policy: str = "open",
    allow_presets: str = "ai,git,pkg",
    allow_domains: str = "",
    extra_exact_domains: Optional[List[str]] = None,
    default_node: str = "auto-proxy",
) -> Dict[str, Any]:
    """Build native Linux host sing-box 1.12 configuration preserving all D2-D5 invariants."""
    if not nodes:
        raise ValueError("Cannot build sing-box config with zero valid proxy nodes")

    safe_mtu = max(1200, min(1500, int(mtu)))
    safe_stack = (tun_stack or DEFAULT_TUN_STACK).strip().lower()
    if safe_stack not in VALID_TUN_STACKS:
        safe_stack = DEFAULT_TUN_STACK

    # Copy node dicts so optional upstream-proxy detour never mutates caller's list
    node_outbounds: List[Dict[str, Any]] = [json.loads(json.dumps(n)) for n in nodes]
    upstream_ob = parse_upstream_proxy(upstream_proxy_url) if upstream_proxy_url.strip() else None
    if upstream_ob is not None:
        for n in node_outbounds:
            n["detour"] = "upstream-proxy"

    node_tags = [n["tag"] for n in node_outbounds]
    wg_endpoints = [
        _node_to_singbox_wireguard_endpoint(n)
        for n in node_outbounds
        if str(n.get("type") or "").lower() == "wireguard"
    ]
    regular_outbounds = [
        n for n in node_outbounds if str(n.get("type") or "").lower() != "wireguard"
    ]
    # ST-2: preserve previously selected server across periodic subscription refreshes
    chosen_default = (
        default_node
        if (default_node and default_node != "direct" and default_node in node_tags)
        else "auto-proxy"
    )
    outbounds: List[Dict[str, Any]] = [
        {
            "type": "selector",
            "tag": "proxy-select",
            "outbounds": ["auto-proxy", *node_tags],
            "default": chosen_default,
            "interrupt_exist_connections": True,
        },
        {
            "type": "urltest",
            "tag": "auto-proxy",
            "outbounds": node_tags,
            "url": "https://www.gstatic.com/generate_204",
            "interval": "10m",
            "tolerance": 200,
            "idle_timeout": "30m",
            "interrupt_exist_connections": True,
        },
        *regular_outbounds,
    ]
    if upstream_ob is not None:
        outbounds.append(upstream_ob)
    outbounds.append(
        {
            "type": "direct",
            "tag": "direct",
            "routing_mark": DEFAULT_FWMARK,
        }
    )

    inbounds: List[Dict[str, Any]] = []
    if not proxy_only:
        tun_inbound: Dict[str, Any] = {
            "type": "tun",
            "tag": "tun-in",
            "interface_name": tun_iface or DEFAULT_TUN_IFACE,
            "address": [tun_address],
            "mtu": safe_mtu,
            "auto_route": True,
            "strict_route": True,
            "stack": safe_stack,
            "sniff": True,
        }
        excludes = (
            list(route_exclude_address)
            if route_exclude_address is not None
            else list(LOOPBACK_EXCLUDE_CIDRS) + list(LAN_EXCLUDE_CIDRS)
        )
        if excludes:
            tun_inbound["route_exclude_address"] = excludes
        inbounds.append(tun_inbound)

    inbounds.append(
        {
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": safe_port(str(mixed_port), 2080),
            "sniff": True,
        }
    )
    inbounds.append(
        {
            "type": "direct",
            "tag": "dns-in",
            "listen": "127.0.0.1",
            "listen_port": safe_port(str(dns_listen_port), 1053),
        }
    )

    cfg: Dict[str, Any] = {
        "log": {
            "level": "info",
            "timestamp": True,
        },
        "dns": {
            "servers": [
                {
                    "tag": "dns-remote",
                    "type": "https",
                    "server": "1.1.1.1",
                    "server_port": 443,
                    "path": "/dns-query",
                    "detour": "proxy-select",
                },
                {
                    "tag": "dns-direct",
                    "type": "https",
                    "server": "1.1.1.1",
                    "server_port": 443,
                    "path": "/dns-query",
                },
            ],
            "final": "dns-remote",
            "strategy": "ipv4_only",
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": True,
            "default_mark": DEFAULT_FWMARK,
            "default_domain_resolver": "dns-direct",
            "rules": [
                {
                    "inbound": "dns-in",
                    "action": "hijack-dns",
                },
                {
                    "protocol": "dns",
                    "action": "hijack-dns",
                },
                {
                    "ip_is_private": True,
                    "outbound": "direct",
                },
            ],
            "final": "proxy-select",
        },
        "experimental": {
            "cache_file": {
                "enabled": True,
                "path": cache_path,
            },
            "clash_api": {
                "external_controller": f"127.0.0.1:{safe_port(str(clash_port), 9090)}",
                "secret": clash_secret,
            },
        },
    }

    if wg_endpoints:
        cfg["endpoints"] = wg_endpoints

    policy_info = resolve_agent_policy(
        policy=agent_policy,
        presets_raw=allow_presets,
        custom_domains_raw=allow_domains,
        extra_exact_domains=extra_exact_domains,
    )
    apply_agent_policy_rules(cfg, policy_info)
    return cfg


def build_sfa_export_config(host_cfg: Dict[str, Any]) -> Dict[str, Any]:
    """
    Produce an Android sing-box (SFA) compatible copy from a generated host config:
    removes Linux-only fwmark/dns-in/clash_api fields while keeping the exact same
    parsed proxy pool, urltest/selector groups, and DoH DNS routing.
    """
    cfg = json.loads(json.dumps(host_cfg))
    cfg["inbounds"] = [
        {
            "type": "tun",
            "tag": "tun-in",
            "address": ["172.19.0.1/30"],
            "auto_route": True,
            "strict_route": True,
            "stack": "gvisor",
            "sniff": True,
        }
    ]
    for ob in cfg.get("outbounds") or []:
        if isinstance(ob, dict):
            ob.pop("routing_mark", None)
    route = cfg.get("route") or {}
    route.pop("default_mark", None)
    route["rules"] = [
        r for r in (route.get("rules") or []) if not (isinstance(r, dict) and r.get("inbound") == "dns-in")
    ]
    exp = cfg.get("experimental") or {}
    exp.pop("clash_api", None)
    if "cache_file" in exp and isinstance(exp["cache_file"], dict):
        exp["cache_file"] = {"enabled": True}
    return cfg


def harden_static_config(
    raw_cfg: Dict[str, Any],
    clash_secret: str,
    cache_path: str = "/var/lib/devinfra-vpn/cache.db",
    tun_address: str = DEFAULT_TUN_ADDRESS,
    clash_port: int = 9090,
    dns_listen_port: int = 1053,
    route_exclude_address: Optional[List[str]] = None,
    agent_policy: str = "open",
    allow_presets: str = "ai,git,pkg",
    allow_domains: str = "",
) -> Dict[str, Any]:
    cfg = json.loads(json.dumps(raw_cfg))

    inbounds = cfg.get("inbounds", [])
    has_dns_in = False
    if isinstance(inbounds, list):
        for ib in inbounds:
            if not isinstance(ib, dict):
                continue
            if ib.get("tag") == "dns-in":
                has_dns_in = True
                ib["listen"] = "127.0.0.1"
                ib["listen_port"] = safe_port(str(dns_listen_port), 1053)
            if ib.get("type") == "tun":
                addrs = ib.get("address") or ([ib["inet4_address"]] if ib.get("inet4_address") else [])
                if any(str(a).startswith("172.") for a in addrs):
                    ib["address"] = [tun_address]
                    ib.pop("inet4_address", None)
                if route_exclude_address and not ib.get("route_exclude_address"):
                    ib["route_exclude_address"] = list(route_exclude_address)
        if not has_dns_in:
            inbounds.append(
                {
                    "type": "direct",
                    "tag": "dns-in",
                    "listen": "127.0.0.1",
                    "listen_port": safe_port(str(dns_listen_port), 1053),
                }
            )

    outbounds = cfg.get("outbounds", [])
    if isinstance(outbounds, list):
        cleaned = [ob for ob in outbounds if isinstance(ob, dict) and ob.get("tag")]
        for ob in cleaned:
            if ob.get("type") == "direct":
                ob["routing_mark"] = DEFAULT_FWMARK
            elif ob.get("tag") == "proxy-select":
                ob["outbounds"] = [x for x in (ob.get("outbounds") or []) if x != "direct"]
                ob["interrupt_exist_connections"] = True
            elif ob.get("tag") == "auto-proxy":
                ob["interrupt_exist_connections"] = True
        cfg["outbounds"] = cleaned

    route = cfg.setdefault("route", {})
    route["auto_detect_interface"] = True
    route["default_mark"] = DEFAULT_FWMARK
    rules = route.setdefault("rules", [])
    if isinstance(rules, list) and not any(isinstance(r, dict) and r.get("inbound") == "dns-in" for r in rules):
        rules.insert(0, {"inbound": "dns-in", "action": "hijack-dns"})

    policy_info = resolve_agent_policy(
        policy=agent_policy,
        presets_raw=allow_presets,
        custom_domains_raw=allow_domains,
    )
    apply_agent_policy_rules(cfg, policy_info)

    exp = cfg.setdefault("experimental", {})
    exp["cache_file"] = {"enabled": True, "path": cache_path}
    exp["clash_api"] = {
        "external_controller": f"127.0.0.1:{safe_port(str(clash_port), 9090)}",
        "secret": clash_secret,
    }
    return cfg


def _create_marked_connection(
    address: Tuple[str, int],
    timeout: float = FETCH_TIMEOUT,
    source_address: Optional[Tuple[str, int]] = None,
    fwmark: int = DEFAULT_FWMARK,
) -> socket.socket:
    host, port = address
    last_err: Optional[OSError] = None
    ips = _resolve_ipv4_marked(host, timeout=min(float(timeout), 3.0), fwmark=fwmark)
    if not ips:
        ips = [res[4][0] for res in socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)]

    safe_ips = [ip_str for ip_str in ips if not is_ssrf_host(ip_str)]
    if ips and not safe_ips:
        raise ValueError(f"Resolved IP for {host} points to a blocked local/private network")

    for ip_str in safe_ips:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout)
            try:
                sock.setsockopt(socket.SOL_SOCKET, SO_MARK, fwmark)
            except OSError:
                pass
            if source_address:
                sock.bind(source_address)
            sock.connect((ip_str, port))
            return sock
        except OSError as exc:
            last_err = exc
            try:
                sock.close()
            except OSError:
                pass
    if last_err is not None:
        raise last_err
    raise OSError(f"Could not connect to {host}:{port}")


def _create_safe_connection(
    address: Tuple[str, int],
    timeout: float = FETCH_TIMEOUT,
    source_address: Optional[Tuple[str, int]] = None,
) -> socket.socket:
    host, port = address
    if is_ssrf_host(host):
        raise ValueError(f"Blocked local/private subscription host: {host}")
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    safe_infos = [info for info in infos if not is_ssrf_host(str(info[4][0]))]
    if infos and not safe_infos:
        raise ValueError(f"Resolved IP for {host} points to a blocked local/private network")

    last_err: Optional[OSError] = None
    for family, socktype, proto, _canon, sockaddr in safe_infos:
        sock = socket.socket(family, socktype, proto)
        try:
            sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_err = exc
            try:
                sock.close()
            except OSError:
                pass
    if last_err is not None:
        raise last_err
    raise OSError(f"Could not connect to {host}:{port}")


class _SafeHTTPConnection(http.client.HTTPConnection):
    def connect(self) -> None:
        self.sock = _create_safe_connection((self.host, self.port), self.timeout or FETCH_TIMEOUT, self.source_address)


class _SafeHTTPSConnection(http.client.HTTPSConnection):
    def connect(self) -> None:
        raw_sock = _create_safe_connection((self.host, self.port), self.timeout or FETCH_TIMEOUT, self.source_address)
        ctx = self._context if hasattr(self, "_context") else ssl.create_default_context()
        self.sock = ctx.wrap_socket(raw_sock, server_hostname=self.host)


class _SafeHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(_SafeHTTPConnection, req)


class _SafeHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(_SafeHTTPSConnection, req, context=ssl.create_default_context())


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    max_redirections = 5

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Optional[urllib.request.Request]:
        parsed = urllib.parse.urlsplit(newurl)
        if parsed.scheme not in {"http", "https"}:
            raise ValueError(f"Blocked redirect to unsupported scheme: {parsed.scheme}")
        if is_ssrf_host(parsed.hostname or ""):
            raise ValueError("Blocked redirect to local or private address")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _MarkedHTTPConnection(http.client.HTTPConnection):
    def connect(self) -> None:
        self.sock = _create_marked_connection((self.host, self.port), self.timeout or FETCH_TIMEOUT, self.source_address)


class _MarkedHTTPSConnection(http.client.HTTPSConnection):
    def connect(self) -> None:
        raw_sock = _create_marked_connection((self.host, self.port), self.timeout or FETCH_TIMEOUT, self.source_address)
        ctx = self._context if hasattr(self, "_context") else ssl.create_default_context()
        self.sock = ctx.wrap_socket(raw_sock, server_hostname=self.host)


class _MarkedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(_MarkedHTTPConnection, req)


class _MarkedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(_MarkedHTTPSConnection, req, context=ssl.create_default_context())


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("Unexpected EOF from upstream proxy")
        buf.extend(chunk)
    return bytes(buf)


def _connect_via_upstream_proxy(
    address: Tuple[str, int],
    proxy_cfg: Dict[str, Any],
    timeout: float = FETCH_TIMEOUT,
    use_fwmark: bool = False,
) -> socket.socket:
    """
    Open a tunneled TCP socket to (target_host, target_port) through an explicitly
    configured VPN_UPSTREAM_PROXY (http:// CONNECT or socks5:// RFC 1928) (ST-4).
    """
    target_host, target_port = address
    if is_ssrf_host(target_host):
        raise ValueError(f"Blocked local/private subscription host: {target_host}")

    proxy_host = str(proxy_cfg["server"])
    proxy_port = int(proxy_cfg["server_port"])
    proxy_type = str(proxy_cfg["type"])
    username = str(proxy_cfg.get("username") or "")
    password = str(proxy_cfg.get("password") or "")

    infos = socket.getaddrinfo(proxy_host, proxy_port, 0, socket.SOCK_STREAM)
    last_err: Optional[OSError] = None
    sock: Optional[socket.socket] = None
    for family, socktype, proto, _canon, sockaddr in infos:
        cand = socket.socket(family, socktype, proto)
        try:
            cand.settimeout(timeout)
            if use_fwmark:
                try:
                    cand.setsockopt(socket.SOL_SOCKET, SO_MARK, DEFAULT_FWMARK)
                except OSError:
                    pass
            cand.connect(sockaddr)
            sock = cand
            break
        except OSError as exc:
            last_err = exc
            try:
                cand.close()
            except OSError:
                pass
    if sock is None:
        if last_err is not None:
            raise last_err
        raise OSError(f"Could not connect to upstream proxy {proxy_host}:{proxy_port}")

    try:
        if proxy_type == "socks":
            if username:
                sock.sendall(b"\x05\x02\x00\x02")
            else:
                sock.sendall(b"\x05\x01\x00")
            ver, method = _recv_exact(sock, 2)
            if ver != 5 or method == 0xFF:
                raise OSError("Upstream SOCKS5 proxy rejected authentication methods")
            if method == 0x02:
                u_b = username.encode("utf-8")
                p_b = password.encode("utf-8")
                if len(u_b) > 255 or len(p_b) > 255:
                    raise ValueError("SOCKS5 credentials exceed 255 bytes")
                sock.sendall(b"\x01" + bytes([len(u_b)]) + u_b + bytes([len(p_b)]) + p_b)
                auth_ver, auth_status = _recv_exact(sock, 2)
                if auth_ver != 1 or auth_status != 0:
                    raise OSError("Upstream SOCKS5 proxy authentication failed")
            elif method != 0x00:
                raise OSError(f"Unsupported SOCKS5 auth method: {method}")

            host_b = target_host.encode("idna")
            if len(host_b) > 255:
                raise ValueError("Target hostname exceeds 255 bytes")
            sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + struct.pack("!H", int(target_port)))
            rep_hdr = _recv_exact(sock, 4)
            if rep_hdr[0] != 5 or rep_hdr[1] != 0:
                raise OSError(f"Upstream SOCKS5 CONNECT failed with reply code {rep_hdr[1]}")
            atyp = rep_hdr[3]
            if atyp == 1:
                _recv_exact(sock, 6)
            elif atyp == 3:
                dlen = _recv_exact(sock, 1)[0]
                _recv_exact(sock, dlen + 2)
            elif atyp == 4:
                _recv_exact(sock, 18)
            return sock

        # HTTP CONNECT tunnel
        hdr_lines = [
            f"CONNECT {target_host}:{int(target_port)} HTTP/1.1",
            f"Host: {target_host}:{int(target_port)}",
        ]
        if username or password:
            token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
            hdr_lines.append(f"Proxy-Authorization: Basic {token}")
        req_blob = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("ascii")
        sock.sendall(req_blob)

        resp_buf = bytearray()
        while b"\r\n\r\n" not in resp_buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise OSError("Upstream HTTP proxy closed connection during CONNECT")
            resp_buf.extend(chunk)
            if len(resp_buf) > 16384:
                raise OSError("Upstream HTTP proxy CONNECT response headers too large")
        status_line = resp_buf.split(b"\r\n", 1)[0].decode("latin-1", errors="ignore")
        parts = status_line.split()
        if len(parts) < 2 or parts[1] != "200":
            raise OSError(f"Upstream HTTP proxy CONNECT rejected: {status_line}")
        return sock
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise


def _build_upstream_opener(proxy_cfg: Dict[str, Any], use_fwmark: bool) -> urllib.request.OpenerDirector:
    class _UpstreamHTTPConnection(http.client.HTTPConnection):
        def connect(self) -> None:
            self.sock = _connect_via_upstream_proxy(
                (self.host, self.port),
                proxy_cfg,
                timeout=self.timeout or FETCH_TIMEOUT,
                use_fwmark=use_fwmark,
            )

    class _UpstreamHTTPSConnection(http.client.HTTPSConnection):
        def connect(self) -> None:
            raw_sock = _connect_via_upstream_proxy(
                (self.host, self.port),
                proxy_cfg,
                timeout=self.timeout or FETCH_TIMEOUT,
                use_fwmark=use_fwmark,
            )
            ctx = self._context if hasattr(self, "_context") else ssl.create_default_context()
            self.sock = ctx.wrap_socket(raw_sock, server_hostname=self.host)

    class _UpstreamHTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, req: urllib.request.Request) -> Any:
            return self.do_open(_UpstreamHTTPConnection, req)

    class _UpstreamHTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, req: urllib.request.Request) -> Any:
            return self.do_open(_UpstreamHTTPSConnection, req, context=ssl.create_default_context())

    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _UpstreamHTTPHandler(),
        _UpstreamHTTPSHandler(),
        _SafeRedirectHandler(),
    )


def normalize_subscription_url(raw_url: str) -> str:
    """
    Normalize subscription URLs including Happ deep links:
    - Unwraps `happ://add/<url>` (plain or percent-encoded) to the underlying http(s) URL.
    - Rejects `happ://crypt*` links with an actionable error (encrypted strictly for Happ app).
    """
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return ""
    lower = cleaned.lower()
    if lower.startswith("happ://crypt") or lower.startswith("happ://crypto"):
        raise ValueError(
            "Encrypted happ://crypt* link cannot be decrypted outside the Happ app. "
            "Use the plain https:// subscription URL from your VPN provider bot/panel."
        )
    if lower.startswith("happ://add/"):
        inner = cleaned[len("happ://add/") :].strip()
        if inner.lower().startswith(("http%3a", "https%3a")):
            inner = urllib.parse.unquote(inner).strip()
        return inner
    return cleaned


def _detect_os_version() -> str:
    try:
        with open("/etc/os-release", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if line.startswith("VERSION_ID="):
                    val = line.split("=", 1)[1].strip().strip('"').strip("'")
                    if val:
                        return val
    except OSError:
        pass
    try:
        return os.uname().release.split("-", 1)[0]
    except Exception:
        return "24.04"


def ensure_device_hwid(state_dir: Optional[str] = None) -> str:
    """
    Return a stable per-host HWID for Happ / Remnawave HWID-protected subscriptions:
    1) Explicit VPN_SUB_HWID env override (if user wants to reuse an existing device slot)
    2) Persisted /var/lib/devinfra-vpn/hwid (0600) so device slot never rotates
    3) Deterministic SHA-256 of /etc/machine-id (16 hex chars), persisted atomically
    """
    explicit = os.environ.get("VPN_SUB_HWID", "").strip()
    if explicit:
        return explicit

    base_state = state_dir or STATE_DIR
    hwid_path = os.path.join(base_state, HWID_FILENAME)
    existing = read_text_file(hwid_path)
    if existing:
        return existing

    seed = ""
    for mid_path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        seed = read_text_file(mid_path)
        if seed:
            break
    if seed:
        hwid = hashlib.sha256(f"ubuntu-vpn:{seed}".encode("utf-8")).hexdigest()[:16]
    else:
        hwid = secrets.token_hex(8)

    try:
        os.makedirs(base_state, exist_ok=True)
        tmp = f"{hwid_path}.tmp.{os.getpid()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(hwid + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, hwid_path)
    except OSError:
        pass
    return hwid


FALLBACK_SUB_USER_AGENTS: Tuple[str, ...] = (
    "sing-box/1.12.8",
    "v2rayNG/1.10.0",
    "Happ/3.7.0",
    "HiddifyNext/2.5.7",
)


def build_subscription_headers(
    state_dir: Optional[str] = None,
    user_agent_override: Optional[str] = None,
) -> Dict[str, str]:
    """
    Build HTTP request headers compatible with both standard subscriptions and
    Happ / Remnawave HWID-enforced subscription panels (`x-hwid`, `x-device-os`, etc.).
    """
    ua = (user_agent_override or "").strip() or os.environ.get("VPN_SUB_USER_AGENT", "").strip() or DEFAULT_SUB_USER_AGENT
    headers: Dict[str, str] = {
        "User-Agent": ua,
        "Accept": "*/*",
    }
    if is_truthy(os.environ.get("VPN_SUB_SEND_HWID", "1")):
        hwid = ensure_device_hwid(state_dir=state_dir)
        dev_os = os.environ.get("VPN_SUB_DEVICE_OS", "").strip() or "Linux"
        ver_os = os.environ.get("VPN_SUB_OS_VERSION", "").strip() or _detect_os_version()
        raw_model = os.environ.get("VPN_SUB_DEVICE_MODEL", "").strip()
        if not raw_model:
            try:
                raw_model = re.sub(r"[^A-Za-z0-9._ -]+", "", socket.gethostname() or "").strip() or "Ubuntu-Host"
            except Exception:
                raw_model = "Ubuntu-Host"
        headers["x-hwid"] = hwid
        headers["x-device-os"] = dev_os
        headers["x-ver-os"] = ver_os
        headers["x-device-model"] = raw_model[:64]
    return headers


def detect_hwid_panel_notice(uris: List[str]) -> Optional[str]:
    """Detect Remnawave/Happ placeholder server notices (e.g. 0.0.0.0:1 #Включите отправку HWID...)."""
    for uri in uris:
        try:
            parsed = urllib.parse.urlsplit(uri)
            host = (parsed.hostname or "").strip().lower()
            frag = urllib.parse.unquote(parsed.fragment or "").strip()
        except Exception:
            continue
        if host in {"0.0.0.0", "127.0.0.1", "localhost"} or (
            frag and re.search(r"(hwid|устройств|device\s*limit|лимит|подписк|expired|истек)", frag, re.IGNORECASE)
        ):
            return frag or f"placeholder server ({host})"
    return None


def fetch_subscription_bytes(
    url: str,
    max_bytes: int = MAX_SUB_BYTES,
    timeout: int = FETCH_TIMEOUT,
    use_fwmark: bool = False,
    upstream_proxy_url: str = "",
    user_agent_override: Optional[str] = None,
) -> bytes:
    url = normalize_subscription_url(url)
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported subscription scheme: {parsed.scheme}")
    if is_ssrf_host(parsed.hostname or ""):
        raise ValueError("Subscription URL points to a blocked local/private host")

    headers = build_subscription_headers(state_dir=STATE_DIR, user_agent_override=user_agent_override)
    req = urllib.request.Request(url, headers=headers)
    proxy_cfg = parse_upstream_proxy(upstream_proxy_url) if (upstream_proxy_url or "").strip() else None
    if proxy_cfg is not None:
        # ST-4: explicitly configured VPN_UPSTREAM_PROXY is honored for corporate bootstrap,
        # while ambient HTTP_PROXY/HTTPS_PROXY remain ignored via ProxyHandler({})
        opener = _build_upstream_opener(proxy_cfg, use_fwmark=use_fwmark)
    else:
        # Explicit empty ProxyHandler({}) prevents inherited host HTTP_PROXY from hijacking fetches (D5)
        no_proxy = urllib.request.ProxyHandler({})
        opener = (
            urllib.request.build_opener(no_proxy, _MarkedHTTPHandler(), _MarkedHTTPSHandler(), _SafeRedirectHandler())
            if use_fwmark
            else urllib.request.build_opener(no_proxy, _SafeHTTPHandler(), _SafeHTTPSHandler(), _SafeRedirectHandler())
        )
    chunks: List[bytes] = []
    total = 0
    with opener.open(req, timeout=timeout) as resp:
        resp_headers = getattr(resp, "headers", None)
        if resp_headers is not None:
            if is_truthy(resp_headers.get("x-hwid-max-devices-reached")):
                log(
                    "WARNING: Panel reported x-hwid-max-devices-reached=true! "
                    "Free a device slot in your VPN cabinet/bot or set VPN_SUB_HWID=<existing_hwid> in vpn.env."
                )
            elif is_truthy(resp_headers.get("x-hwid-not-supported")):
                log(
                    "WARNING: Panel reported x-hwid-not-supported=true; verify VPN_SUB_SEND_HWID=1 "
                    "and VPN_SUB_USER_AGENT in /etc/devinfra-vpn/vpn.env."
                )
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"Subscription payload exceeded {max_bytes} byte limit")
            chunks.append(chunk)
    return b"".join(chunks)


def validate_config_with_singbox(config_path: str, sing_box_bin: str = SING_BOX_BIN) -> Tuple[bool, str]:
    try:
        res = subprocess.run(
            [sing_box_bin, "check", "-c", config_path],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if res.returncode == 0:
            return True, ""
        return False, (res.stderr or res.stdout).strip()
    except Exception as exc:
        return False, str(exc)


def read_text_file(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def write_secure_json(path: str, data: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")


def file_sha256(path: str) -> str:
    if not os.path.isfile(path):
        return ""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(65536), b""):
            h.update(block)
    return h.hexdigest()


def atomic_apply_config(
    cfg: Dict[str, Any],
    state_dir: Optional[str] = None,
    sing_box_bin: Optional[str] = None,
    save_last_good: bool = True,
) -> Tuple[bool, bool, str]:
    base_state = state_dir or STATE_DIR
    sb_bin = sing_box_bin or SING_BOX_BIN
    new_path = os.path.join(base_state, "config.new.json")
    active_path = os.path.join(base_state, "config.active.json")
    last_good_path = os.path.join(base_state, "config.last-good.json")

    write_secure_json(new_path, cfg)
    ok, err = validate_config_with_singbox(new_path, sing_box_bin=sb_bin)
    if not ok:
        try:
            os.remove(new_path)
        except OSError:
            pass
        return False, False, err

    old_hash = file_sha256(active_path)
    new_hash = file_sha256(new_path)
    changed = old_hash != new_hash

    os.replace(new_path, active_path)
    os.chmod(active_path, 0o600)
    if save_last_good:
        write_secure_json(last_good_path, cfg)

    return True, changed, ""


def clear_singbox_cache(state_dir: Optional[str] = None) -> None:
    base = state_dir or STATE_DIR
    for suffix in ("cache.db", "cache.db-wal", "cache.db-shm"):
        p = os.path.join(base, suffix)
        try:
            if os.path.exists(p):
                os.remove(p)
        except OSError:
            pass


def detect_init_restart_cmd() -> Optional[List[str]]:
    backend = (os.environ.get("VPN_INIT_BACKEND", "auto") or "auto").strip().lower()
    if backend == "auto":
        if os.path.isdir("/run/systemd/system") and shutil.which("systemctl"):
            backend = "systemd"
        elif os.path.isdir("/run/openrc") and shutil.which("rc-service"):
            backend = "openrc"
        elif shutil.which("sv") and (os.path.isdir("/var/service") or os.path.isdir("/etc/service")):
            backend = "runit"
        elif shutil.which("supervisorctl"):
            backend = "supervisor"
        else:
            backend = "none"

    if backend == "systemd":
        return ["systemctl", "restart", SINGBOX_UNIT]
    if backend == "openrc":
        return ["rc-service", "devinfra-sing-box", "restart"]
    if backend == "runit":
        return ["sv", "restart", "devinfra-sing-box"]
    if backend == "supervisor":
        return ["supervisorctl", "restart", "sing-box"]
    return None


def restart_singbox() -> None:
    clear_singbox_cache()
    cmd = detect_init_restart_cmd()
    if not cmd:
        log("No supported init backend detected; skipping automatic sing-box restart")
        return
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=25)
        if res.returncode == 0:
            log(f"Reloaded sing-box cleanly via {' '.join(cmd)} (cleared cache.db)")
        else:
            log(f"{' '.join(cmd)} returned {res.returncode}: {res.stderr.strip()}")
    except Exception as exc:
        log(f"Could not restart sing-box automatically: {exc}")


def run_bootstrap_cmd(action: str, *hosts: str) -> None:
    if not os.path.exists(VPN_CTL_BIN):
        return
    cmd = [VPN_CTL_BIN, action, *[h for h in hosts if h]]
    try:
        subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    except Exception:
        pass


def ensure_clash_secret(run_vpn_dir: Optional[str] = None) -> str:
    base_dir = run_vpn_dir or RUN_VPN_DIR
    secret_path = os.path.join(base_dir, "clash_secret")
    existing = read_text_file(secret_path)
    if existing:
        return existing
    generated = secrets.token_hex(24)
    try:
        os.makedirs(base_dir, exist_ok=True)
        tmp_path = f"{secret_path}.tmp"
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(generated + "\n")
        os.replace(tmp_path, secret_path)
        mode = 0o600
        try:
            import grp

            gid = grp.getgrnam("vpnstatus").gr_gid
            os.chown(secret_path, 0, gid)
            mode = 0o640
        except (ImportError, KeyError, PermissionError, OSError):
            pass
        os.chmod(secret_path, mode)
    except OSError:
        pass
    return generated


def save_node_catalog(nodes: List[Dict[str, Any]], state_dir: Optional[str] = None) -> str:
    """Persist the complete parsed server catalog (all 500+ nodes) with 0600 permissions."""
    base_state = state_dir or STATE_DIR
    os.makedirs(base_state, exist_ok=True)
    updated_at = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    payload = {
        "updated_at": updated_at,
        "total": len(nodes),
        "nodes": nodes,
    }
    write_secure_json(os.path.join(base_state, CATALOG_FILENAME), payload)
    return updated_at


def load_node_catalog(state_dir: Optional[str] = None) -> Tuple[List[Dict[str, Any]], str]:
    base_state = state_dir or STATE_DIR
    path = os.path.join(base_state, CATALOG_FILENAME)
    if not os.path.isfile(path):
        return [], ""
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("nodes"), list):
            nodes = [n for n in data["nodes"] if isinstance(n, dict) and n.get("tag")]
            return nodes, str(data.get("updated_at") or "")
    except Exception:
        pass
    return [], ""


def extract_node_metadata(
    outbound: Optional[Dict[str, Any]],
    catalog_index: int = 0,
    catalog_total: int = 0,
    pin_mode: str = "MANUAL",
    auto_failover: bool = False,
    catalog_updated_at: str = "",
    tun_address: str = "",
    tun_stack: str = "",
    mtu: int = 0,
    dns_listen_port: int = 1053,
    single_node_mode: bool = True,
) -> Dict[str, Any]:
    """
    Build strictly NON-SECRET metadata about the active VPN node for `vpn-ctl status`
    and the unprivileged read-only status dashboard (/run/devinfra-vpn/active_node.json).
    NEVER includes uuid, password, public_key, short_id, or obfs secrets.
    """
    ob = outbound if isinstance(outbound, dict) else {}
    tag = str(ob.get("tag") or "")
    ob_type = str(ob.get("type") or "")
    tls_cfg = ob.get("tls") if isinstance(ob.get("tls"), dict) else {}
    reality_cfg = tls_cfg.get("reality") if isinstance(tls_cfg.get("reality"), dict) else {}
    utls_cfg = tls_cfg.get("utls") if isinstance(tls_cfg.get("utls"), dict) else {}
    transport_cfg = ob.get("transport") if isinstance(ob.get("transport"), dict) else {}

    if reality_cfg.get("enabled"):
        security = "reality"
    elif tls_cfg.get("enabled"):
        security = "tls"
    else:
        security = "none"

    if ob_type == "hysteria2":
        transport = "quic"
    else:
        transport = str(transport_cfg.get("type") or "tcp")

    return {
        "tag": tag,
        "catalog_index": int(catalog_index),
        "catalog_total": int(catalog_total),
        "type": ob_type,
        "server": str(ob.get("server") or ""),
        "server_port": int(ob.get("server_port") or 0),
        "flow": str(ob.get("flow") or ""),
        "security": security,
        "sni": str(tls_cfg.get("server_name") or ""),
        "utls": str(utls_cfg.get("fingerprint") or ""),
        "transport": transport,
        "is_lte": is_lte_node(tag),
        "pin_mode": pin_mode,
        "auto_failover": bool(auto_failover),
        "single_node_mode": bool(single_node_mode),
        "catalog_updated_at": catalog_updated_at,
        "tun_address": tun_address,
        "tun_stack": tun_stack,
        "mtu": int(mtu) if mtu else 0,
        "dns_listen_port": int(dns_listen_port) if dns_listen_port else 1053,
    }


def write_active_node_metadata(meta: Dict[str, Any], run_vpn_dir: Optional[str] = None) -> None:
    base_run = run_vpn_dir or RUN_VPN_DIR
    try:
        os.makedirs(base_run, exist_ok=True)
        path = os.path.join(base_run, ACTIVE_NODE_META_FILENAME)
        tmp = f"{path}.tmp.{os.getpid()}"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=2, ensure_ascii=False)
            f.write("\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except OSError:
        pass


def persist_selected_node(
    tag: str,
    state_dir: Optional[str] = None,
    run_vpn_dir: Optional[str] = None,
) -> None:
    """Persist selected node to BOTH /var/lib/devinfra-vpn/selected_node (reboot-safe) and /run/devinfra-vpn/selected_node."""
    cleaned = (tag or "").strip()
    if not cleaned or cleaned == "direct":
        return
    base_state = state_dir or STATE_DIR
    base_run = run_vpn_dir or RUN_VPN_DIR
    for directory, mode in ((base_state, 0o600), (base_run, 0o644)):
        try:
            os.makedirs(directory, exist_ok=True)
            path = os.path.join(directory, "selected_node")
            tmp = f"{path}.tmp.{os.getpid()}"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(cleaned + "\n")
            os.chmod(tmp, mode)
            os.replace(tmp, path)
        except OSError:
            pass


def _find_catalog_node(
    catalog: List[Dict[str, Any]],
    selector: str,
) -> Tuple[int, Optional[Dict[str, Any]]]:
    key = (selector or "").strip()
    if not key:
        return 0, None
    for idx, node in enumerate(catalog, 1):
        if str(node.get("tag") or "") == key:
            return idx, node
    key_lower = key.lower()
    for idx, node in enumerate(catalog, 1):
        if str(node.get("tag") or "").lower() == key_lower:
            return idx, node
    return 0, None


def sync_active_node_metadata_from_disk(
    active_path: Optional[str] = None,
    state_dir: Optional[str] = None,
    run_vpn_dir: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Reconstruct non-secret /run/devinfra-vpn/active_node.json from disk (e.g. after reboot)."""
    base_state = state_dir or STATE_DIR
    base_run = run_vpn_dir or RUN_VPN_DIR
    cfg_path = active_path or os.path.join(base_state, "config.active.json")
    catalog, updated_at = load_node_catalog(base_state)
    auto_failover = is_truthy(os.environ.get("VPN_AUTO_FAILOVER", "0"))
    single_node_mode = is_truthy(os.environ.get("VPN_SINGLE_NODE_MODE", "1"))

    if not os.path.isfile(cfg_path):
        return None
    try:
        with open(cfg_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception:
        return None
    if not isinstance(cfg, dict):
        return None

    tun_address = ""
    tun_stack = ""
    mtu = 0
    dns_listen_port = 1053
    for ib in cfg.get("inbounds") or []:
        if not isinstance(ib, dict):
            continue
        if ib.get("type") == "tun":
            addrs = ib.get("address") or []
            tun_address = str(addrs[0]) if addrs else ""
            tun_stack = str(ib.get("stack") or "")
            mtu = int(ib.get("mtu") or 0)
        elif ib.get("tag") == "dns-in":
            dns_listen_port = int(ib.get("listen_port") or 1053)

    default_tag = ""
    node_obs: Dict[str, Dict[str, Any]] = {}
    for ob in cfg.get("outbounds") or []:
        if not isinstance(ob, dict):
            continue
        tag = str(ob.get("tag") or "")
        if tag == "proxy-select":
            default_tag = str(ob.get("default") or "")
        elif ob.get("type") not in {"selector", "urltest", "direct", "block", "dns", "socks", "http"}:
            node_obs[tag] = ob

    selected_saved = (
        read_text_file(os.path.join(base_run, "selected_node"))
        or read_text_file(os.path.join(base_state, "selected_node"))
        or default_tag
    )
    if selected_saved and selected_saved != "direct":
        # Restore /run/devinfra-vpn/selected_node after reboot if only persistent file existed
        if not read_text_file(os.path.join(base_run, "selected_node")):
            try:
                os.makedirs(base_run, exist_ok=True)
                with open(os.path.join(base_run, "selected_node"), "w", encoding="utf-8") as f:
                    f.write(selected_saved + "\n")
                os.chmod(os.path.join(base_run, "selected_node"), 0o644)
            except OSError:
                pass

    pin_mode = "AUTO" if (selected_saved == "auto-proxy" or default_tag == "auto-proxy") else "MANUAL"
    target_tag = default_tag if default_tag and default_tag != "auto-proxy" else (
        next(iter(node_obs.keys()), "") if len(node_obs) == 1 else ""
    )
    active_ob = node_obs.get(target_tag)
    cat_idx, cat_ob = _find_catalog_node(catalog, target_tag)
    if active_ob is None and cat_ob is not None:
        active_ob = cat_ob

    meta = extract_node_metadata(
        active_ob,
        catalog_index=cat_idx,
        catalog_total=len(catalog) if catalog else len(node_obs),
        pin_mode=pin_mode,
        auto_failover=auto_failover,
        catalog_updated_at=updated_at,
        tun_address=tun_address,
        tun_stack=tun_stack,
        mtu=mtu,
        dns_listen_port=dns_listen_port,
        single_node_mode=single_node_mode,
    )
    write_active_node_metadata(meta, run_vpn_dir=base_run)
    return meta


def get_preferred_selected_node(
    active_path: str,
    run_vpn_dir: Optional[str] = None,
    state_dir: Optional[str] = None,
) -> str:
    """
    Read the user's preferred node so periodic refreshes & reboots NEVER reset manual selection (ST-2).
    Priority: 1) /run/devinfra-vpn/selected_node (written by vpn-ctl select)
              2) /var/lib/devinfra-vpn/selected_node (persisted across reboot)
              3) existing proxy-select.default in config.active.json
    """
    base_run = run_vpn_dir or RUN_VPN_DIR
    base_state = state_dir or STATE_DIR
    saved_run = read_text_file(os.path.join(base_run, "selected_node"))
    if saved_run and saved_run != "direct":
        return saved_run

    saved_state = read_text_file(os.path.join(base_state, "selected_node"))
    if saved_state and saved_state != "direct":
        return saved_state

    if os.path.isfile(active_path):
        try:
            with open(active_path, "r", encoding="utf-8") as f:
                cfg = json.load(f)
            if isinstance(cfg, dict):
                for ob in cfg.get("outbounds") or []:
                    if isinstance(ob, dict) and ob.get("tag") == "proxy-select":
                        cur_def = str(ob.get("default") or "").strip()
                        if cur_def and cur_def not in {"direct", "auto-proxy"}:
                            return cur_def
        except Exception:
            pass
    return "auto-proxy"


def heal_active_config(
    active_path: str,
    host_info: Dict[str, Any],
    safe_tun_addr: str,
    route_excludes: List[str],
    clash_secret: str,
    clash_port: int,
    dns_listen_port: int = 1053,
    state_dir: Optional[str] = None,
    sing_box_bin: Optional[str] = None,
) -> bool:
    """
    Auto-heal persisted config.active.json when host topology or ports change (ST-3, ST-G9):
    - Overlapping sing-tun CIDR after roaming to a new Wi-Fi/corporate subnet
    - Newly created Docker/Podman bridges or Tailscale interfaces missing from route_exclude_address
    - Out-of-sync dns-in listen_port (e.g. legacy 5353 colliding with Avahi -> 1053)
    - Out-of-sync Clash API secret / port
    Returns True if config.active.json was healed and atomically updated.
    """
    if not os.path.isfile(active_path):
        return False
    try:
        with open(active_path, "r", encoding="utf-8") as f:
            cur_cfg = json.load(f)
        if not isinstance(cur_cfg, dict):
            return False
    except Exception:
        return False

    modified = False
    reasons: List[str] = []
    existing_nets = host_info.get("all_networks") or []
    safe_dns_port = safe_port(str(dns_listen_port), 1053)

    for ib in cur_cfg.get("inbounds") or []:
        if not isinstance(ib, dict):
            continue
        if ib.get("tag") == "dns-in":
            if ib.get("listen_port") != safe_dns_port or ib.get("listen") != "127.0.0.1":
                ib["listen"] = "127.0.0.1"
                ib["listen_port"] = safe_dns_port
                modified = True
                reasons.append(f"dns_in_port->{safe_dns_port}")
            continue
        if ib.get("type") != "tun":
            continue
        addrs = ib.get("address") or ([ib["inet4_address"]] if ib.get("inet4_address") else [])
        if any(tun_cidr_overlaps(str(a), existing_nets) for a in addrs):
            ib["address"] = [safe_tun_addr]
            ib.pop("inet4_address", None)
            modified = True
            reasons.append(f"tun_cidr->{safe_tun_addr}")

        cur_excludes = list(ib.get("route_exclude_address") or [])
        missing_excludes = [c for c in route_excludes if c not in cur_excludes]
        if missing_excludes:
            ib["route_exclude_address"] = list(route_excludes)
            modified = True
            reasons.append(f"route_excludes+{len(missing_excludes)}")

    exp = cur_cfg.setdefault("experimental", {})
    if isinstance(exp, dict):
        clash = exp.setdefault("clash_api", {})
        if isinstance(clash, dict):
            expected_ctrl = f"127.0.0.1:{clash_port}"
            if clash.get("secret") != clash_secret or clash.get("external_controller") != expected_ctrl:
                clash["secret"] = clash_secret
                clash["external_controller"] = expected_ctrl
                modified = True
                reasons.append("clash_api_sync")

    if not modified:
        return False

    ok, changed, err = atomic_apply_config(
        cur_cfg,
        state_dir=state_dir,
        sing_box_bin=sing_box_bin,
        save_last_good=False,
    )
    if ok:
        log(f"Healed persisted config.active.json ({', '.join(reasons)}, changed={changed})")
        return changed
    log(f"Failed to heal persisted config.active.json ({', '.join(reasons)}): {err}")
    return False


def _load_runtime_build_settings() -> Dict[str, Any]:
    sub_url = (
        read_text_file(os.path.join(RUN_VPN_DIR, "subscription_url"))
        or os.environ.get("VPN_SUBSCRIPTION_URL", "").strip()
    )
    clash_secret = ensure_clash_secret(RUN_VPN_DIR)
    current_mode = read_text_file(os.path.join(RUN_VPN_DIR, "mode")) or os.environ.get("VPN_FAIL_MODE", "strict")
    proxy_only = current_mode == "proxy"

    allow_insecure = is_truthy(os.environ.get("VPN_ALLOW_INSECURE", "0"))
    allow_pinned_tls_compat = is_truthy(os.environ.get("VPN_ALLOW_PINNED_TLS_COMPAT", "1"))
    probe_enabled = is_truthy(os.environ.get("VPN_PROBE_NODES", "1"))
    single_node_mode = is_truthy(os.environ.get("VPN_SINGLE_NODE_MODE", "1"))
    exclude_lte = is_truthy(os.environ.get("VPN_EXCLUDE_LTE", "1"))
    auto_failover = is_truthy(os.environ.get("VPN_AUTO_FAILOVER", "0"))
    allow_lan = is_truthy(os.environ.get("VPN_ALLOW_LAN", "1"))
    docker_mode = os.environ.get("VPN_DOCKER_MODE", "auto").strip().lower() or "auto"
    coexist_vpn = os.environ.get("VPN_COEXIST_VPN", "safe").strip().lower() or "safe"
    upstream_proxy = os.environ.get("VPN_UPSTREAM_PROXY", "").strip()
    node_filter = os.environ.get("VPN_NODE_FILTER", "")
    node_exclude = os.environ.get("VPN_NODE_EXCLUDE", "")
    tun_iface = os.environ.get("VPN_TUN_IFACE", DEFAULT_TUN_IFACE).strip() or DEFAULT_TUN_IFACE
    tun_stack = os.environ.get("VPN_TUN_STACK", DEFAULT_TUN_STACK).strip().lower() or DEFAULT_TUN_STACK
    preferred_tun = os.environ.get("VPN_TUN_ADDRESS", DEFAULT_TUN_ADDRESS).strip() or DEFAULT_TUN_ADDRESS

    clash_port = safe_port(os.environ.get("VPN_CLASH_PORT"), 9090)
    mixed_port = safe_port(os.environ.get("VPN_MIXED_PORT"), 2080)
    dns_listen_port = safe_port(os.environ.get("VPN_DNS_LISTEN_PORT"), 1053)

    host_info = inspect_host_interfaces(tun_iface=tun_iface)
    safe_tun_addr = pick_safe_tun_address(preferred=preferred_tun, existing_nets=host_info["all_networks"])
    route_excludes = compute_route_exclude_addresses(
        allow_lan=allow_lan,
        docker_mode=docker_mode,
        coexist_vpn=coexist_vpn,
        host_info=host_info,
    )

    protocol_order = [
        p.strip() for p in os.environ.get("VPN_PROTOCOL_ORDER", "vless,hysteria2").split(",")
    ]
    try:
        max_nodes = int(os.environ.get("VPN_MAX_NODES", "30"))
    except ValueError:
        max_nodes = 30
    try:
        mtu = int(os.environ.get("VPN_MTU", "1280"))
    except ValueError:
        mtu = 1280

    agent_policy = os.environ.get("VPN_AGENT_POLICY", "open").strip().lower() or "open"
    allow_presets = os.environ.get("VPN_ALLOW_PRESETS", "ai,git,pkg")
    allow_domains = os.environ.get("VPN_ALLOW_DOMAINS", "")
    sub_host_for_policy = urllib.parse.urlsplit(sub_url).hostname or "" if sub_url else ""
    extra_policy_exact = [sub_host_for_policy] if sub_host_for_policy else []

    policy_info = resolve_agent_policy(
        policy=agent_policy,
        presets_raw=allow_presets,
        custom_domains_raw=allow_domains,
        extra_exact_domains=extra_policy_exact,
    )

    return {
        "sub_url": sub_url,
        "clash_secret": clash_secret,
        "current_mode": current_mode,
        "proxy_only": proxy_only,
        "allow_insecure": allow_insecure,
        "allow_pinned_tls_compat": allow_pinned_tls_compat,
        "probe_enabled": probe_enabled,
        "single_node_mode": single_node_mode,
        "exclude_lte": exclude_lte,
        "auto_failover": auto_failover,
        "allow_lan": allow_lan,
        "docker_mode": docker_mode,
        "coexist_vpn": coexist_vpn,
        "upstream_proxy": upstream_proxy,
        "node_filter": node_filter,
        "node_exclude": node_exclude,
        "tun_iface": tun_iface,
        "tun_stack": tun_stack,
        "host_info": host_info,
        "safe_tun_addr": safe_tun_addr,
        "route_excludes": route_excludes,
        "protocol_order": protocol_order,
        "max_nodes": max_nodes,
        "mtu": mtu,
        "clash_port": clash_port,
        "mixed_port": mixed_port,
        "dns_listen_port": dns_listen_port,
        "agent_policy": agent_policy,
        "allow_presets": allow_presets,
        "allow_domains": allow_domains,
        "extra_policy_exact": extra_policy_exact,
        "policy_info": policy_info,
    }


def _select_active_nodes_from_catalog(
    all_nodes: List[Dict[str, Any]],
    prev_selected_node: str,
    explicit_auto_requested: bool,
    single_node_mode: bool,
    exclude_lte: bool,
    probe_enabled: bool,
    protocol_order: List[str],
    max_nodes: int,
    upstream_proxy_url: str = "",
) -> Tuple[List[Dict[str, Any]], str, str, int]:
    """
    Choose active outbound node(s) from the full 500+ catalog without dropping pinned servers:
    Returns (active_nodes, chosen_default_tag, pin_mode, catalog_index_1based).
    """
    if not all_nodes:
        return [], "auto-proxy", "AUTO", 0

    # 1. If user has a pinned server anywhere in the full 500+ catalog, preserve it strictly
    if prev_selected_node and prev_selected_node not in {"auto-proxy", "direct"}:
        cat_idx, pinned_node = _find_catalog_node(all_nodes, prev_selected_node)
        if pinned_node is not None:
            if single_node_mode:
                return [pinned_node], pinned_node["tag"], "MANUAL", cat_idx
            # Legacy multi-node pool mode: ensure pinned_node is ALWAYS retained
            pool = [n for n in all_nodes if not (exclude_lte and is_lte_node(n["tag"]))] or list(all_nodes)
            if probe_enabled:
                selected, _, _ = probe_reachable_nodes(pool, protocol_order=protocol_order, max_nodes=max_nodes)
            else:
                selected = pool[:max_nodes]
            if not any(n["tag"] == pinned_node["tag"] for n in selected):
                selected = [pinned_node] + selected[: max(0, max_nodes - 1)]
            return selected, pinned_node["tag"], "MANUAL", cat_idx
        log(
            f"Previously pinned node '{prev_selected_node}' no longer exists in provider catalog; "
            "selecting a fresh non-LTE server."
        )

    # Filter out LTE/mobile nodes for automatic selection unless the entire subscription is LTE
    auto_pool = [n for n in all_nodes if not (exclude_lte and is_lte_node(n["tag"]))] or list(all_nodes)

    # 2. Single-node pinning mode (default): pick ONE best reachable non-LTE server and pin it
    if single_node_mode and not explicit_auto_requested:
        if probe_enabled and len(auto_pool) > 1:
            candidate_cap = min(20, len(auto_pool))
            probed, probed_n, reachable_n = probe_reachable_nodes(
                auto_pool,
                protocol_order=protocol_order,
                max_nodes=candidate_cap,
            )
            best = probed[0] if probed else auto_pool[0]
            l7_summary = ""
            if probed:
                l7_delays = _urltest_batch_via_singbox(
                    probed,
                    sing_box_bin=SING_BOX_BIN,
                    timeout_ms=4500,
                    upstream_proxy_url=upstream_proxy_url,
                )
                if l7_delays is not None:
                    working = [
                        (int(l7_delays[n["tag"]]), n)
                        for n in probed
                        if isinstance(l7_delays.get(n["tag"]), int) and int(l7_delays[n["tag"]]) > 0
                    ]
                    if working:
                        working.sort(key=lambda pair: pair[0])
                        best_ms, best = working[0]
                        l7_summary = f" l7={len(working)}/{len(probed)} ({best_ms} ms)"
                    else:
                        l7_summary = f" l7=0/{len(probed)} (TCP fallback)"
            log(
                f"Single-node cold-start probe: probed={probed_n} reachable={reachable_n}"
                f"{l7_summary} picked='{best['tag']}'"
            )
        else:
            best = auto_pool[0]
        cat_idx, _ = _find_catalog_node(all_nodes, best["tag"])
        return [best], best["tag"], "MANUAL", cat_idx

    # 3. Explicit auto-proxy urltest pool (or legacy multi-node mode)
    if probe_enabled and auto_pool:
        nodes, probed_n, reachable_n = probe_reachable_nodes(
            auto_pool,
            protocol_order=protocol_order,
            max_nodes=max_nodes,
        )
        log(f"Auto-proxy TCP pre-probe: probed={probed_n} reachable={reachable_n} pool={len(nodes)}")
    else:
        nodes = auto_pool[:max_nodes]
    return nodes, "auto-proxy", "AUTO", 0


def perform_update(cold_start: bool = False, export_sfa_path: str = "") -> bool:
    if export_sfa_path:
        return _perform_update_unlocked(cold_start=cold_start, export_sfa_path=export_sfa_path)
    with acquire_ctl_lock(run_dir=RUN_VPN_DIR, timeout=30.0):
        return _perform_update_unlocked(cold_start=cold_start, export_sfa_path=export_sfa_path)


def _perform_update_unlocked(cold_start: bool = False, export_sfa_path: str = "") -> bool:
    sanitize_proxy_env()
    s = _load_runtime_build_settings()
    write_policy_state(s["policy_info"])

    active_path = os.path.join(STATE_DIR, "config.active.json")
    last_good_path = os.path.join(STATE_DIR, "config.last-good.json")
    static_path = os.path.join(ETC_DIR, "config.json")

    # ST-3: proactively heal persisted config.active.json on host network roaming / new Docker bridges
    healed_existing = False
    if not export_sfa_path and os.path.isfile(active_path):
        healed_existing = heal_active_config(
            active_path=active_path,
            host_info=s["host_info"],
            safe_tun_addr=s["safe_tun_addr"],
            route_excludes=s["route_excludes"],
            clash_secret=s["clash_secret"],
            clash_port=s["clash_port"],
            dns_listen_port=s["dns_listen_port"],
        )

    # ST-2 + v2: preserve pinned server from reboot-safe STATE_DIR/selected_node or RUN_VPN_DIR/selected_node
    explicit_saved = (
        read_text_file(os.path.join(RUN_VPN_DIR, "selected_node"))
        or read_text_file(os.path.join(STATE_DIR, "selected_node"))
    )
    explicit_auto_requested = explicit_saved == "auto-proxy"
    prev_selected_node = get_preferred_selected_node(active_path, RUN_VPN_DIR, STATE_DIR)

    sub_url = s["sub_url"]
    if sub_url:
        try:
            sub_url = normalize_subscription_url(sub_url)
        except ValueError as exc:
            log(f"Invalid subscription URL: {exc}")
            sub_url = ""
    if sub_url:
        redacted = redact_url(sub_url)
        sub_host = urllib.parse.urlsplit(sub_url).hostname or ""
        had_existing_active = os.path.isfile(active_path)
        bootstrap_opened = False
        try:
            if cold_start and sub_host and not had_existing_active:
                log(f"Cold-start bootstrap: temporarily allowing HTTPS to {sub_host}")
                run_bootstrap_cmd("bootstrap-allow", sub_host)
                bootstrap_opened = True

            log(f"Fetching subscription from {redacted}")
            try:
                raw_bytes = fetch_subscription_bytes(
                    sub_url,
                    use_fwmark=bootstrap_opened,
                    upstream_proxy_url=s["upstream_proxy"],
                )
            except Exception as tunnel_exc:
                if sub_host and not bootstrap_opened:
                    log(
                        f"Tunnel fetch failed ({tunnel_exc}); retrying once via scoped "
                        f"bootstrap-allow + fwmark 0xff for {sub_host}"
                    )
                    run_bootstrap_cmd("bootstrap-allow", sub_host)
                    bootstrap_opened = True
                    raw_bytes = fetch_subscription_bytes(
                        sub_url,
                        use_fwmark=True,
                        upstream_proxy_url=s["upstream_proxy"],
                    )
                else:
                    raise

            all_nodes, stats, uris, payload_fmt = parse_subscription_payload(
                raw_bytes,
                allow_insecure=s["allow_insecure"],
                node_filter=s["node_filter"],
                node_exclude=s["node_exclude"],
                protocol_order=s["protocol_order"],
                max_nodes=0,
                allow_pinned_tls_compat=s["allow_pinned_tls_compat"],
            )

            # Smart HWID-preserving UA fallback: if panel served an incompatible format (e.g. encrypted/HTML/YAML)
            # to the default UA, retry with sing-box / v2rayNG / Happ/3.7 / HiddifyNext while STILL inside
            # the same bootstrap-allow window (zero extra DNS timeout penalty).
            explicit_ua = os.environ.get("VPN_SUB_USER_AGENT", "").strip()
            if not all_nodes and (not explicit_ua or explicit_ua == DEFAULT_SUB_USER_AGENT):
                for alt_ua in FALLBACK_SUB_USER_AGENTS:
                    try:
                        alt_bytes = fetch_subscription_bytes(
                            sub_url,
                            use_fwmark=bootstrap_opened,
                            upstream_proxy_url=s["upstream_proxy"],
                            user_agent_override=alt_ua,
                        )
                    except Exception:
                        continue
                    alt_nodes, alt_stats, alt_uris, alt_fmt = parse_subscription_payload(
                        alt_bytes,
                        allow_insecure=s["allow_insecure"],
                        node_filter=s["node_filter"],
                        node_exclude=s["node_exclude"],
                        protocol_order=s["protocol_order"],
                        max_nodes=0,
                        allow_pinned_tls_compat=s["allow_pinned_tls_compat"],
                    )
                    if alt_nodes:
                        log(
                            f"Subscription UA fallback succeeded with User-Agent='{alt_ua}' "
                            f"(format={alt_fmt}, catalog={len(alt_nodes)})."
                        )
                        raw_bytes, all_nodes, stats, uris, payload_fmt = (
                            alt_bytes,
                            alt_nodes,
                            alt_stats,
                            alt_uris,
                            alt_fmt,
                        )
                        break

            # Revoke temporary bootstrap rule strictly BEFORE probing or restarting sing-box
            if bootstrap_opened:
                run_bootstrap_cmd("bootstrap-revoke")
                bootstrap_opened = False

            if not all_nodes:
                hwid_notice = detect_hwid_panel_notice(uris)
                if hwid_notice:
                    log(
                        f"HWID PANEL NOTICE: '{hwid_notice}' — verify VPN_SUB_SEND_HWID=1, "
                        f"check device limit in your VPN bot/panel, or set VPN_SUB_HWID in /etc/devinfra-vpn/vpn.env "
                        f"(current host HWID: {ensure_device_hwid(STATE_DIR)})."
                    )
                log(
                    f"Subscription diagnostics: {summarize_unusable_payload(raw_bytes, uris, payload_fmt)} "
                    f"(host HWID={ensure_device_hwid(STATE_DIR)})"
                )

            catalog_updated_at = ""
            if all_nodes and not export_sfa_path:
                catalog_updated_at = save_node_catalog(all_nodes, state_dir=STATE_DIR)
                if uris:
                    save_raw_subscription_uris(uris, state_dir=STATE_DIR)

            if export_sfa_path:
                # Android SFA export benefits from a balanced non-LTE pool
                nodes, chosen_default, pin_mode, cat_idx = _select_active_nodes_from_catalog(
                    all_nodes=all_nodes,
                    prev_selected_node="auto-proxy",
                    explicit_auto_requested=True,
                    single_node_mode=False,
                    exclude_lte=s["exclude_lte"],
                    probe_enabled=s["probe_enabled"],
                    protocol_order=s["protocol_order"],
                    max_nodes=s["max_nodes"],
                    upstream_proxy_url=s["upstream_proxy"],
                )
            else:
                nodes, chosen_default, pin_mode, cat_idx = _select_active_nodes_from_catalog(
                    all_nodes=all_nodes,
                    prev_selected_node=prev_selected_node,
                    explicit_auto_requested=explicit_auto_requested,
                    single_node_mode=s["single_node_mode"],
                    exclude_lte=s["exclude_lte"],
                    probe_enabled=s["probe_enabled"],
                    protocol_order=s["protocol_order"],
                    max_nodes=s["max_nodes"],
                    upstream_proxy_url=s["upstream_proxy"],
                )

            lte_count = sum(1 for n in all_nodes if is_lte_node(n["tag"]))
            pinned_compat_note = (
                f" pinned_tls_compat={stats['pinned_tls_compat']}"
                if stats.get("pinned_tls_compat", 0) > 0
                else ""
            )
            log(
                f"Parsed subscription ({payload_fmt}): total={stats['total_uris']} catalog={len(all_nodes)} "
                f"(lte={lte_count}) active_outbounds={len(nodes)} default={chosen_default} "
                f"pin_mode={pin_mode}{pinned_compat_note} skipped_insecure={stats['skipped_insecure']} "
                f"skipped_ssrf={stats['skipped_ssrf']} skipped_invalid={stats['skipped_invalid']} "
                f"skipped_unsupported={stats['skipped_unsupported']} "
                f"skipped_filtered={stats['skipped_filtered']} skipped_dup={stats['skipped_duplicate']}"
            )

            if nodes:
                cfg = build_singbox_config(
                    nodes,
                    clash_secret=s["clash_secret"],
                    cache_path=os.path.join(STATE_DIR, "cache.db"),
                    mtu=s["mtu"],
                    proxy_only=s["proxy_only"],
                    tun_iface=s["tun_iface"],
                    tun_address=s["safe_tun_addr"],
                    tun_stack=s["tun_stack"],
                    route_exclude_address=s["route_excludes"],
                    clash_port=s["clash_port"],
                    mixed_port=s["mixed_port"],
                    dns_listen_port=s["dns_listen_port"],
                    upstream_proxy_url=s["upstream_proxy"],
                    agent_policy=s["agent_policy"],
                    allow_presets=s["allow_presets"],
                    allow_domains=s["allow_domains"],
                    extra_exact_domains=s["extra_policy_exact"],
                    default_node=chosen_default,
                )
                if export_sfa_path:
                    write_secure_json(export_sfa_path, build_sfa_export_config(cfg))
                    log(f"Exported Android SFA config to {export_sfa_path}")
                    return True

                ok, changed, err = atomic_apply_config(cfg)
                if ok:
                    applied_default = cfg["outbounds"][0].get("default", "auto-proxy")
                    if pin_mode == "MANUAL" and applied_default != "auto-proxy":
                        persist_selected_node(applied_default, state_dir=STATE_DIR, run_vpn_dir=RUN_VPN_DIR)
                    elif explicit_auto_requested:
                        persist_selected_node("auto-proxy", state_dir=STATE_DIR, run_vpn_dir=RUN_VPN_DIR)

                    active_ob = next((n for n in nodes if n["tag"] == applied_default), nodes[0] if len(nodes) == 1 else None)
                    meta = extract_node_metadata(
                        active_ob,
                        catalog_index=cat_idx,
                        catalog_total=len(all_nodes),
                        pin_mode=pin_mode,
                        auto_failover=s["auto_failover"],
                        catalog_updated_at=catalog_updated_at,
                        tun_address=s["safe_tun_addr"],
                        tun_stack=s["tun_stack"],
                        mtu=s["mtu"],
                        dns_listen_port=s["dns_listen_port"],
                        single_node_mode=s["single_node_mode"],
                    )
                    write_active_node_metadata(meta, run_vpn_dir=RUN_VPN_DIR)

                    log(
                        f"Applied dynamic host config (active={len(nodes)}/{len(all_nodes)}, "
                        f"default={applied_default}, pin_mode={pin_mode}, stack={s['tun_stack']}, "
                        f"excludes={len(s['route_excludes'])}, changed={changed})"
                    )
                    if cold_start:
                        clear_singbox_cache()
                    if s["current_mode"] == "direct":
                        # ST-G5: never silently restart sing-box while host is intentionally in DIRECT mode
                        log("Skipping sing-box restart because host-vpn is in DIRECT mode")
                    elif (changed or healed_existing) and (not cold_start or had_existing_active):
                        restart_singbox()
                    return True
                log(f"Validation failed for dynamic host config: {err}")
            else:
                log("No usable proxy nodes remained after parsing/filtering")
        except Exception as exc:
            log(f"Subscription update failed ({redacted}): {exc}")
        finally:
            if bootstrap_opened:
                run_bootstrap_cmd("bootstrap-revoke")

    # Step 2: Cold-start fallback to config.last-good.json
    if not os.path.isfile(active_path) and os.path.isfile(last_good_path):
        try:
            with open(last_good_path, "r", encoding="utf-8") as f:
                lg_cfg = json.load(f)
            if isinstance(lg_cfg, dict):
                exp = lg_cfg.setdefault("experimental", {})
                if isinstance(exp, dict):
                    clash = exp.setdefault("clash_api", {})
                    if isinstance(clash, dict):
                        clash["secret"] = s["clash_secret"]
                        clash["external_controller"] = f"127.0.0.1:{s['clash_port']}"
                for ib in lg_cfg.get("inbounds") or []:
                    if not isinstance(ib, dict):
                        continue
                    if ib.get("type") == "tun":
                        ib["address"] = [s["safe_tun_addr"]]
                        ib.pop("inet4_address", None)
                        ib["route_exclude_address"] = list(s["route_excludes"])
                    elif ib.get("tag") == "dns-in":
                        ib["listen"] = "127.0.0.1"
                        ib["listen_port"] = s["dns_listen_port"]
            ok, _, err = atomic_apply_config(lg_cfg, save_last_good=False)
            if ok:
                sync_active_node_metadata_from_disk(active_path, STATE_DIR, RUN_VPN_DIR)
                log("Cold-start fallback: restored config.last-good.json")
                return True
            log(f"config.last-good.json failed validation: {err}")
        except Exception as exc:
            log(f"Could not load config.last-good.json: {exc}")

    # Step 3: Fallback to static /etc/devinfra-vpn/config.json
    if not os.path.isfile(active_path) and os.path.isfile(static_path):
        try:
            with open(static_path, "r", encoding="utf-8") as f:
                static_cfg = json.load(f)
            hardened = harden_static_config(
                static_cfg,
                clash_secret=s["clash_secret"],
                cache_path=os.path.join(STATE_DIR, "cache.db"),
                tun_address=s["safe_tun_addr"],
                clash_port=s["clash_port"],
                dns_listen_port=s["dns_listen_port"],
                route_exclude_address=s["route_excludes"],
                agent_policy=s["agent_policy"],
                allow_presets=s["allow_presets"],
                allow_domains=s["allow_domains"],
            )
            ok, _, err = atomic_apply_config(hardened, save_last_good=True)
            if ok:
                sync_active_node_metadata_from_disk(active_path, STATE_DIR, RUN_VPN_DIR)
                log(f"Fallback: applied hardened static {static_path}")
                return True
            log(f"Static {static_path} failed validation: {err}")
        except Exception as exc:
            log(f"Could not load static {static_path}: {exc}")

    # Step 4: Keep existing config.active.json healed & restart if topology changed
    if os.path.isfile(active_path):
        sync_active_node_metadata_from_disk(active_path, STATE_DIR, RUN_VPN_DIR)
        if healed_existing and not cold_start:
            if s["current_mode"] == "direct":
                log("Skipping sing-box restart because host-vpn is in DIRECT mode")
            else:
                restart_singbox()
        return True

    log("FATAL: No valid subscription, last-good, or static host sing-box config available")
    return False


def save_raw_subscription_uris(uris: List[str], state_dir: Optional[str] = None) -> None:
    """Persist decoded raw URI list (0600) so `vpn-ctl export-uris` can feed legacy clients like NekoBox."""
    base_state = state_dir or STATE_DIR
    clean_uris = [u.strip() for u in uris if u and "://" in u]
    if not clean_uris:
        return
    try:
        os.makedirs(base_state, exist_ok=True)
        path = os.path.join(base_state, RAW_URIS_FILENAME)
        tmp = f"{path}.tmp.{os.getpid()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(clean_uris) + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except OSError:
        pass


def export_raw_subscription_uris(out_path: str, state_dir: Optional[str] = None) -> int:
    """Export decoded URI lines to stdout ('-') or a file (0600) for NekoBox / external client import."""
    base_state = state_dir or STATE_DIR
    src = os.path.join(base_state, RAW_URIS_FILENAME)
    if not os.path.isfile(src):
        sys.stderr.write(
            "[vpn-ctl] No cached URI list found yet. Run 'sudo vpn-ctl update' first.\n"
        )
        return 1
    try:
        with open(src, "r", encoding="utf-8") as f:
            content = f.read()
    except OSError as exc:
        sys.stderr.write(f"[vpn-ctl] ERROR: Could not read {src}: {exc}\n")
        return 1

    if out_path == "-":
        sys.stdout.write(content)
        return 0

    try:
        parent = os.path.dirname(os.path.abspath(out_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        line_cnt = sum(1 for ln in content.splitlines() if ln.strip())
        print(f"[vpn-ctl] Exported {line_cnt} decoded server URIs to {out_path} (chmod 0600).")
        return 0
    except OSError as exc:
        sys.stderr.write(f"[vpn-ctl] ERROR: Could not write {out_path}: {exc}\n")
        return 1


def load_node_metrics(state_dir: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    base_state = state_dir or STATE_DIR
    path = os.path.join(base_state, METRICS_FILENAME)
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("nodes"), dict):
            return data["nodes"]
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return {}


def save_node_metrics(metrics: Dict[str, Dict[str, Any]], state_dir: Optional[str] = None) -> None:
    """Persist strictly non-secret URLTest latency & VPN/Proxy IP reputation metrics (0644 atomic)."""
    base_state = state_dir or STATE_DIR
    try:
        with acquire_metrics_lock(run_dir=RUN_VPN_DIR, timeout=10.0):
            os.makedirs(base_state, exist_ok=True)
            path = os.path.join(base_state, METRICS_FILENAME)
            tmp = f"{path}.tmp.{os.getpid()}"
            payload = {
                "updated_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
                "nodes": metrics,
            }
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, ensure_ascii=False)
                f.write("\n")
            os.chmod(tmp, 0o644)
            os.replace(tmp, path)
    except (OSError, LockTimeoutError):
        pass


def classify_ip_reputation(
    hosting: bool = False,
    proxy: bool = False,
    mobile: bool = False,
    is_vpn: bool = False,
    is_tor: bool = False,
) -> Tuple[str, List[str]]:
    """Classify explicit VPN/Proxy/Hosting/Mobile flags into a concise badge + flag list."""
    flags: List[str] = []
    if is_vpn:
        flags.append("vpn")
    if proxy:
        flags.append("proxy")
    if hosting:
        flags.append("hosting")
    if is_tor:
        flags.append("tor")
    if mobile:
        flags.append("mobile")

    if is_tor:
        return "TOR/VPN", flags
    if is_vpn and proxy:
        return "VPN/PROXY", flags
    if is_vpn:
        return "VPN", flags
    if proxy and hosting:
        return "VPN/PROXY", flags
    if proxy:
        return "PROXY/VPN", flags
    if hosting:
        return "VPN/HOSTING", flags
    if mobile:
        return "MOBILE/LTE", flags
    return "CLEAN", flags


def is_clean_metric(metric: Optional[Dict[str, Any]]) -> bool:
    if not isinstance(metric, dict):
        return False
    return str(metric.get("ip_flag") or "").upper() == "CLEAN"


def format_latency_badge(metric: Optional[Dict[str, Any]]) -> str:
    if not isinstance(metric, dict) or ("reachable" not in metric and metric.get("latency_ms") is None):
        return "  n/a  "
    if metric.get("reachable") is False:
        return "TIMEOUT"
    ms = metric.get("latency_ms")
    if isinstance(ms, (int, float)) and ms > 0:
        return f"{int(round(ms)):4d} ms"
    return "  n/a  "


def format_ip_reputation_badge(metric: Optional[Dict[str, Any]]) -> str:
    if not isinstance(metric, dict) or not metric.get("ip_flag"):
        return "UNCHECKED"
    flag = str(metric["ip_flag"]).upper()
    suffix = "*" if metric.get("verified_exit") else ""
    return f"{flag}{suffix}"


def _check_single_ip_via_ipapi_is(
    ip_str: str,
    opener: urllib.request.OpenerDirector,
    timeout: float = 8.0,
) -> Tuple[str, Optional[Dict[str, Any]], int]:
    """Query https://api.ipapi.is/?q=<ip> for explicit VPN/Proxy/Datacenter flags. Returns (ip, data_or_None, http_status)."""
    url = f"https://api.ipapi.is/?q={urllib.parse.quote(ip_str, safe='')}"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "ubuntu-vpn-urltest/2.1", "Accept": "application/json"},
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
        if not isinstance(data, dict) or not data.get("ip"):
            return ip_str, None, 200
        is_vpn = bool(data.get("is_vpn", False))
        is_proxy = bool(data.get("is_proxy", False))
        is_dc = bool(data.get("is_datacenter", False))
        is_mob = bool(data.get("is_mobile", False))
        is_tor = bool(data.get("is_tor", False))
        ip_flag, ip_flags = classify_ip_reputation(
            hosting=is_dc,
            proxy=is_proxy,
            mobile=is_mob,
            is_vpn=is_vpn,
            is_tor=is_tor,
        )
        loc_obj = data.get("location") if isinstance(data.get("location"), dict) else {}
        asn_obj = data.get("asn") if isinstance(data.get("asn"), dict) else {}
        comp_obj = data.get("company") if isinstance(data.get("company"), dict) else {}
        return (
            ip_str,
            {
                "ip_flag": ip_flag,
                "ip_flags": ip_flags,
                "is_vpn": is_vpn,
                "hosting": is_dc,
                "proxy": is_proxy,
                "mobile": is_mob,
                "country": str(loc_obj.get("country_code") or "").strip(),
                "org": str(asn_obj.get("org") or asn_obj.get("descr") or comp_obj.get("name") or "").strip(),
            },
            200,
        )
    except urllib.error.HTTPError as exc:
        return ip_str, None, int(exc.code)
    except Exception:
        return ip_str, None, 0


def _batch_check_ip_reputation(ips: List[str], timeout: float = 12.0) -> Dict[str, Dict[str, Any]]:
    """
    Bulk-check VPN/Proxy/Hosting/Mobile flags for up to hundreds of IPs using ip-api.com/batch
    (100 IPs per HTTP POST with retry), automatically falling back to HTTPS api.ipapi.is/?q=<ip>
    for any IPs missed due to HTTP blocking, timeouts, or rate limits.
    """
    unique_ips: List[str] = []
    seen = set()
    for raw in ips:
        cleaned = (raw or "").strip()
        if not cleaned or cleaned in seen or is_ssrf_host(cleaned):
            continue
        try:
            ipaddress.IPv4Address(cleaned)
        except ValueError:
            continue
        seen.add(cleaned)
        unique_ips.append(cleaned)

    out: Dict[str, Dict[str, Any]] = {}
    if not unique_ips:
        return out

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    fields = "query,status,countryCode,isp,org,as,mobile,proxy,hosting"
    for offset in range(0, len(unique_ips), 100):
        chunk = unique_ips[offset : offset + 100]
        body = json.dumps(chunk).encode("utf-8")
        last_exc: Optional[Exception] = None
        rows: Any = None
        for attempt in range(2):
            req = urllib.request.Request(
                f"http://ip-api.com/batch?fields={fields}",
                data=body,
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": "ubuntu-vpn-urltest/2.1",
                },
                method="POST",
            )
            try:
                with opener.open(req, timeout=timeout) as resp:
                    rows = json.loads(resp.read().decode("utf-8", errors="ignore"))
                last_exc = None
                break
            except urllib.error.HTTPError as exc:
                last_exc = exc
                if exc.code == 429:
                    break
                if attempt == 0:
                    time.sleep(0.6)
            except Exception as exc:
                last_exc = exc
                if attempt == 0:
                    time.sleep(0.6)
        if last_exc is not None:
            log(f"Batch IP reputation lookup warning (ip-api.com offset={offset}): {last_exc}")
            continue
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, dict) or row.get("status") != "success":
                continue
            q_ip = str(row.get("query") or "").strip()
            if not q_ip:
                continue
            hosting = bool(row.get("hosting", False))
            proxy = bool(row.get("proxy", False))
            mobile = bool(row.get("mobile", False))
            ip_flag, ip_flags = classify_ip_reputation(
                hosting=hosting,
                proxy=proxy,
                mobile=mobile,
            )
            out[q_ip] = {
                "ip_flag": ip_flag,
                "ip_flags": ip_flags,
                "hosting": hosting,
                "proxy": proxy,
                "mobile": mobile,
                "country": str(row.get("countryCode") or "").strip(),
                "org": str(row.get("as") or row.get("org") or row.get("isp") or "").strip(),
            }

    # HTTPS fallback via api.ipapi.is/?q=<ip> if ip-api.com/batch failed or missed IPs
    missing = [ip for ip in unique_ips if ip not in out]
    if missing:
        log(
            f"IP reputation fallback: checking {min(len(missing), 60)}/{len(missing)} remaining IPs via https://api.ipapi.is/"
        )
        rate_limited = False
        batch_slice = missing[:60]
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(batch_slice))) as pool:
            for start in range(0, len(batch_slice), 6):
                if rate_limited:
                    break
                sub = batch_slice[start : start + 6]
                futs = [pool.submit(_check_single_ip_via_ipapi_is, ip_s, opener, 8.0) for ip_s in sub]
                for fut in concurrent.futures.as_completed(futs):
                    try:
                        ip_s, rep_data, code = fut.result()
                        if rep_data:
                            out[ip_s] = rep_data
                        elif code == 429:
                            rate_limited = True
                    except Exception:
                        pass
    return out


def _pick_free_loopback_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])
    finally:
        s.close()


def _urltest_batch_via_singbox(
    nodes: List[Dict[str, Any]],
    sing_box_bin: str = SING_BOX_BIN,
    timeout_ms: int = 4500,
    upstream_proxy_url: str = "",
    resolved_ips: Optional[Dict[str, str]] = None,
) -> Optional[Dict[str, Optional[int]]]:
    """
    Run real end-to-end L7 HTTPS URLTest (`generate_204`) on a batch of nodes using an
    ephemeral no-TUN sing-box instance on a free loopback Clash API port (zero disruption
    to the active VPN tunnel). Uses native sing-box 1.12 `GET /proxies/{alias}/delay`
    with safe ASCII alias tags so Cyrillic/slash node names never break URL routing.
    Returns {real_tag: delay_ms_or_None} or None if sing-box cannot run.
    """
    if not nodes or not (os.path.isfile(sing_box_bin) and os.access(sing_box_bin, os.X_OK)):
        return None

    clash_port = _pick_free_loopback_port()
    secret = secrets.token_hex(12)
    upstream_ob = parse_upstream_proxy(upstream_proxy_url) if upstream_proxy_url.strip() else None

    node_obs: List[Dict[str, Any]] = []
    alias_to_real: Dict[str, str] = {}
    for idx, n in enumerate(nodes):
        ob = json.loads(json.dumps(n))
        real_tag = str(ob.get("tag") or f"node-{idx}")
        alias = f"n{idx}"
        ob["tag"] = alias
        alias_to_real[alias] = real_tag
        if upstream_ob is not None:
            ob["detour"] = "upstream-proxy"
        # If host is a domain name and we already resolved its IPv4 (and TLS SNI/Host is explicit),
        # bypass direct-DNS blocking on restricted ISPs inside this ephemeral benchmark copy.
        if resolved_ips and real_tag in resolved_ips:
            res_ip = resolved_ips[real_tag]
            srv = str(ob.get("server") or "").strip()
            tr = ob.get("transport") if isinstance(ob.get("transport"), dict) else {}
            tr_type = str(tr.get("type") or "tcp").lower()
            has_explicit_host = bool(tr.get("host") or (tr.get("headers") or {}).get("Host"))
            tls_sni = str((ob.get("tls") or {}).get("server_name") or "").strip()
            if (
                res_ip
                and srv != res_ip
                and (not ob.get("tls") or bool(tls_sni))
                and (tr_type in {"tcp", "raw", "grpc", ""} or has_explicit_host)
            ):
                ob["server"] = res_ip
        node_obs.append(ob)

    aliases = list(alias_to_real.keys())
    wg_ep_obs = [
        _node_to_singbox_wireguard_endpoint(ob)
        for ob in node_obs
        if str(ob.get("type") or "").lower() == "wireguard"
    ]
    reg_node_obs = [
        ob for ob in node_obs if str(ob.get("type") or "").lower() != "wireguard"
    ]
    outbounds: List[Dict[str, Any]] = [
        {
            "type": "selector",
            "tag": "bench-all",
            "outbounds": aliases,
        },
        *reg_node_obs,
    ]
    if upstream_ob is not None:
        outbounds.append(upstream_ob)
    outbounds.append({"type": "direct", "tag": "direct", "routing_mark": DEFAULT_FWMARK})

    cfg: Dict[str, Any] = {
        "log": {"level": "error"},
        "dns": {
            "servers": [
                {
                    "tag": "dns-direct",
                    "type": "https",
                    "server": "1.1.1.1",
                    "server_port": 443,
                    "path": "/dns-query",
                }
            ],
            "final": "dns-direct",
            "strategy": "ipv4_only",
        },
        "inbounds": [],
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": True,
            "default_mark": DEFAULT_FWMARK,
            "default_domain_resolver": "dns-direct",
            "final": "direct",
        },
        "experimental": {
            "clash_api": {
                "external_controller": f"127.0.0.1:{clash_port}",
                "secret": secret,
            }
        },
    }
    if wg_ep_obs:
        cfg["endpoints"] = wg_ep_obs

    tmp_cfg = os.path.join(RUN_VPN_DIR if os.path.isdir(RUN_VPN_DIR) else "/tmp", f"urltest.{os.getpid()}.{clash_port}.json")
    proc: Optional[subprocess.Popen[bytes]] = None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        write_secure_json(tmp_cfg, cfg)
        proc = subprocess.Popen(
            [sing_box_bin, "run", "-c", tmp_cfg],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        # Wait up to 4.0s for Clash API
        ready = False
        for _ in range(40):
            if proc.poll() is not None:
                err_tail = ""
                try:
                    if proc.stderr is not None:
                        err_tail = proc.stderr.read().decode("utf-8", errors="ignore").strip()[-240:]
                except Exception:
                    pass
                if err_tail:
                    log(f"Ephemeral sing-box urltest exited early: {err_tail}")
                return None
            try:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{clash_port}/proxies",
                    headers={"Authorization": f"Bearer {secret}"},
                )
                with opener.open(req, timeout=0.5) as resp:
                    if resp.status == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(0.1)
        if not ready:
            return None

        test_url = urllib.parse.quote("https://www.gstatic.com/generate_204", safe="")
        http_timeout = max(5.0, (timeout_ms / 1000.0) + 2.5)

        def _probe_alias(alias: str) -> Tuple[str, Optional[int]]:
            local_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            delay_req = urllib.request.Request(
                f"http://127.0.0.1:{clash_port}/proxies/{alias}/delay?url={test_url}&timeout={int(timeout_ms)}",
                headers={"Authorization": f"Bearer {secret}"},
            )
            try:
                with local_opener.open(delay_req, timeout=http_timeout) as resp:
                    data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                val = data.get("delay") if isinstance(data, dict) else None
                return alias, (int(val) if isinstance(val, (int, float)) and val > 0 else None)
            except Exception:
                return alias, None

        delays: Dict[str, Optional[int]] = {real_tag: None for real_tag in alias_to_real.values()}
        workers = min(12, max(1, len(aliases)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [pool.submit(_probe_alias, a) for a in aliases]
            for fut in concurrent.futures.as_completed(futs):
                try:
                    alias, ms = fut.result()
                    delays[alias_to_real[alias]] = ms
                except Exception:
                    pass
        return delays
    except Exception:
        return None
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if proc is not None and proc.stderr is not None:
            try:
                proc.stderr.close()
            except Exception:
                pass
        try:
            if os.path.exists(tmp_cfg):
                os.remove(tmp_cfg)
        except OSError:
            pass


def _probe_exit_ip_via_temp_singbox(
    node: Dict[str, Any],
    sing_box_bin: str = SING_BOX_BIN,
    timeout: float = 6.0,
    upstream_proxy_url: str = "",
) -> Optional[Dict[str, Any]]:
    """
    Verify a node's TRUE exit IP & explicit VPN/Proxy flags (`is_vpn`, `is_proxy`, `is_datacenter`)
    through an isolated ephemeral no-TUN mixed-in proxy (does not interrupt active VPN).
    """
    if not (os.path.isfile(sing_box_bin) and os.access(sing_box_bin, os.X_OK)):
        return None
    mixed_port = _pick_free_loopback_port()
    node_copy = json.loads(json.dumps(node))
    upstream_ob = parse_upstream_proxy(upstream_proxy_url) if upstream_proxy_url.strip() else None
    if upstream_ob is not None:
        node_copy["detour"] = "upstream-proxy"
    outbounds: List[Dict[str, Any]] = [node_copy]
    if upstream_ob is not None:
        outbounds.append(upstream_ob)
    outbounds.append({"type": "direct", "tag": "direct", "routing_mark": DEFAULT_FWMARK})
    cfg: Dict[str, Any] = {
        "log": {"level": "error"},
        "dns": {
            "servers": [
                {
                    "tag": "dns-direct",
                    "type": "https",
                    "server": "1.1.1.1",
                    "server_port": 443,
                    "path": "/dns-query",
                }
            ],
            "final": "dns-direct",
            "strategy": "ipv4_only",
        },
        "inbounds": [
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": mixed_port,
            }
        ],
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": True,
            "default_mark": DEFAULT_FWMARK,
            "default_domain_resolver": "dns-direct",
            "final": node_copy["tag"],
        },
    }
    tmp_cfg = os.path.join(RUN_VPN_DIR if os.path.isdir(RUN_VPN_DIR) else "/tmp", f"deepip.{os.getpid()}.{mixed_port}.json")
    proc: Optional[subprocess.Popen[bytes]] = None
    curl_bin = shutil.which("curl")
    if not curl_bin:
        return None
    try:
        write_secure_json(tmp_cfg, cfg)
        proc = subprocess.Popen(
            [sing_box_bin, "run", "-c", tmp_cfg],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        # Wait up to 2s for mixed port to listen
        for _ in range(20):
            if proc.poll() is not None:
                return None
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.settimeout(0.2)
                s.connect(("127.0.0.1", mixed_port))
                break
            except OSError:
                time.sleep(0.1)
            finally:
                s.close()

        proxy_arg = f"http://127.0.0.1:{mixed_port}"
        # Prefer HTTPS api.ipapi.is (explicit is_vpn/is_proxy/is_datacenter), fallback to ip-api.com
        res = subprocess.run(
            [curl_bin, "-4", "-fsS", "--max-time", str(int(timeout)), "--proxy", proxy_arg, "https://api.ipapi.is/"],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0 and res.stdout.strip():
            data = json.loads(res.stdout)
            if isinstance(data, dict) and data.get("ip"):
                is_vpn = bool(data.get("is_vpn", False))
                is_proxy = bool(data.get("is_proxy", False))
                is_dc = bool(data.get("is_datacenter", False))
                is_mob = bool(data.get("is_mobile", False))
                is_tor = bool(data.get("is_tor", False))
                ip_flag, ip_flags = classify_ip_reputation(
                    hosting=is_dc, proxy=is_proxy, mobile=is_mob, is_vpn=is_vpn, is_tor=is_tor
                )
                asn_obj = data.get("asn") if isinstance(data.get("asn"), dict) else {}
                loc_obj = data.get("location") if isinstance(data.get("location"), dict) else {}
                return {
                    "exit_ip": str(data.get("ip") or ""),
                    "ip_flag": ip_flag,
                    "ip_flags": ip_flags,
                    "is_vpn": is_vpn,
                    "proxy": is_proxy,
                    "hosting": is_dc,
                    "mobile": is_mob,
                    "country": str(loc_obj.get("country_code") or ""),
                    "org": str(asn_obj.get("org") or asn_obj.get("descr") or ""),
                    "verified_exit": True,
                }

        res2 = subprocess.run(
            [
                curl_bin, "-4", "-fsS", "--max-time", str(int(timeout)), "--proxy", proxy_arg,
                "http://ip-api.com/json/?fields=query,status,countryCode,isp,org,as,mobile,proxy,hosting",
            ],
            capture_output=True,
            text=True,
        )
        if res2.returncode == 0 and res2.stdout.strip():
            d2 = json.loads(res2.stdout)
            if isinstance(d2, dict) and d2.get("status") == "success":
                hosting = bool(d2.get("hosting", False))
                proxy = bool(d2.get("proxy", False))
                mobile = bool(d2.get("mobile", False))
                ip_flag, ip_flags = classify_ip_reputation(hosting=hosting, proxy=proxy, mobile=mobile)
                return {
                    "exit_ip": str(d2.get("query") or ""),
                    "ip_flag": ip_flag,
                    "ip_flags": ip_flags,
                    "hosting": hosting,
                    "proxy": proxy,
                    "mobile": mobile,
                    "country": str(d2.get("countryCode") or ""),
                    "org": str(d2.get("as") or d2.get("org") or d2.get("isp") or ""),
                    "verified_exit": True,
                }
        return None
    except Exception:
        return None
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        try:
            if os.path.exists(tmp_cfg):
                os.remove(tmp_cfg)
        except OSError:
            pass


def record_live_node_metric(
    tag: str,
    latency_ms: Optional[int] = None,
    exit_ip: str = "",
    hosting: bool = False,
    proxy: bool = False,
    mobile: bool = False,
    is_vpn: bool = False,
    is_tor: bool = False,
    country: str = "",
    org: str = "",
    state_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """Update nodes.metrics.json with verified live exit-IP reputation & RTT after select/check-ip."""
    base_state = state_dir or STATE_DIR
    metrics = load_node_metrics(base_state)
    entry = dict(metrics.get(tag) or {})
    ip_flag, ip_flags = classify_ip_reputation(
        hosting=hosting,
        proxy=proxy,
        mobile=mobile,
        is_vpn=is_vpn,
        is_tor=is_tor,
    )
    if latency_ms is not None and latency_ms > 0:
        entry["latency_ms"] = int(latency_ms)
        entry["reachable"] = True
    if exit_ip:
        entry["exit_ip"] = exit_ip
    entry["ip_flag"] = ip_flag
    entry["ip_flags"] = ip_flags
    entry["hosting"] = bool(hosting)
    entry["proxy"] = bool(proxy)
    entry["mobile"] = bool(mobile)
    entry["is_vpn"] = bool(is_vpn)
    if country:
        entry["country"] = country
    if org:
        entry["org"] = org
    entry["verified_exit"] = True
    entry["checked_at"] = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    metrics[tag] = entry
    save_node_metrics(metrics, state_dir=base_state)
    return entry


def _resolve_node_host_ip(node: Dict[str, Any]) -> Tuple[str, str]:
    host = str(node.get("server") or "").strip()
    if not host:
        return str(node.get("tag") or ""), ""
    ips = _resolve_ipv4_marked(host, timeout=1.5)
    if not ips:
        try:
            infos = socket.getaddrinfo(host, int(node.get("server_port") or 443), socket.AF_INET, socket.SOCK_STREAM)
            ips = [info[4][0] for info in infos[:1]]
        except OSError:
            ips = []
    return str(node.get("tag") or ""), (ips[0] if ips else "")


def urltest_catalog_nodes(
    filter_text: str = "",
    no_lte: bool = False,
    clean_only: bool = False,
    sort_results: bool = True,
    deep_ip_limit: int = 0,
    tcp_only: bool = False,
    timeout_ms: int = 4500,
) -> int:
    """
    Run full-catalog URLTest (real L7 sing-box HTTPS generate_204 with TCP fallback)
    AND explicit VPN/Proxy/Hosting IP reputation check, saving results to nodes.metrics.json
    and printing both metrics right next to each server name.
    """
    sanitize_proxy_env()
    catalog, _ = load_node_catalog(STATE_DIR)
    if not catalog:
        sys.stderr.write(
            "[vpn-ctl] No server catalog found yet. Run 'sudo vpn-ctl update' first.\n"
        )
        return 1

    needle = (filter_text or "").strip().lower()
    targets: List[Tuple[int, Dict[str, Any]]] = []
    for idx, node in enumerate(catalog, 1):
        tag = str(node.get("tag") or "")
        proto = str(node.get("type") or "")
        if no_lte and is_lte_node(tag):
            continue
        if needle and needle not in tag.lower() and needle not in proto.lower():
            continue
        targets.append((idx, node))

    if not targets:
        print(f"[vpn-ctl] No servers matched filter='{filter_text}' (no_lte={no_lte}).")
        return 0

    upstream_proxy = os.environ.get("VPN_UPSTREAM_PROXY", "").strip()
    metrics = load_node_metrics(STATE_DIR)
    now_str = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    target_nodes = [n for _, n in targets]

    print(
        f"[vpn-ctl] Running URLTest + VPN/Proxy IP check on {len(target_nodes)} of {len(catalog)} servers..."
    )

    # 1) Resolve entry IPs in parallel FIRST (used for both DNS-blocking immunity in URLTest & batch IP check)
    tag_to_ip: Dict[str, str] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, max(1, len(target_nodes)))) as pool:
        futs = [pool.submit(_resolve_node_host_ip, n) for n in target_nodes]
        for fut in concurrent.futures.as_completed(futs):
            try:
                t, ip_str = fut.result()
                if ip_str:
                    tag_to_ip[t] = ip_str
            except Exception:
                pass

    # 2) Latency URLTest: real L7 via ephemeral no-TUN sing-box in batches of 40 (TCP fallback if unavailable)
    use_singbox = (not tcp_only) and os.path.isfile(SING_BOX_BIN) and os.access(SING_BOX_BIN, os.X_OK)
    latency_map: Dict[str, Optional[int]] = {}
    method = "l7-urltest"
    if use_singbox:
        batch_size = 40
        for start in range(0, len(target_nodes), batch_size):
            batch = target_nodes[start : start + batch_size]
            res = _urltest_batch_via_singbox(
                batch,
                sing_box_bin=SING_BOX_BIN,
                timeout_ms=timeout_ms,
                upstream_proxy_url=upstream_proxy,
                resolved_ips=tag_to_ip,
            )
            if res is None:
                use_singbox = False
                break
            latency_map.update(res)

    if not use_singbox:
        method = "tcp-probe"
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, max(1, len(target_nodes)))) as pool:
            futs = {pool.submit(_probe_single_node, n, min(timeout_ms / 1000.0, 2.5)): n["tag"] for n in target_nodes}
            for fut in concurrent.futures.as_completed(futs):
                tag = futs[fut]
                try:
                    ok, rtt = fut.result()
                    latency_map[tag] = int(round(rtt)) if ok and rtt > 0 else None
                except Exception:
                    latency_map[tag] = None

    # 3) Fast batch VPN/Proxy/Hosting check (ip-api.com/batch + automatic HTTPS api.ipapi.is fallback)
    ip_rep_map = _batch_check_ip_reputation(list(tag_to_ip.values()), timeout=12.0)

    # 4) Merge into persistent metrics (preserving verified_exit if already verified and same server)
    for node in target_nodes:
        tag = str(node["tag"])
        prev = dict(metrics.get(tag) or {})
        ms = latency_map.get(tag)
        prev["latency_ms"] = ms
        prev["reachable"] = ms is not None and ms > 0
        prev["method"] = method
        prev["checked_at"] = now_str
        srv_ip = tag_to_ip.get(tag, "")
        if srv_ip:
            prev["server_ip"] = srv_ip
        rep = ip_rep_map.get(srv_ip)
        if rep and not prev.get("verified_exit"):
            prev["ip_flag"] = rep["ip_flag"]
            prev["ip_flags"] = rep["ip_flags"]
            prev["hosting"] = rep["hosting"]
            prev["proxy"] = rep["proxy"]
            prev["mobile"] = rep["mobile"]
            if "is_vpn" in rep:
                prev["is_vpn"] = bool(rep["is_vpn"])
            prev["country"] = rep.get("country", "")
            prev["org"] = rep.get("org", "")
            prev["verified_exit"] = False
        metrics[tag] = prev

    # 5) Optional deep true-exit-IP verification through temp sing-box on top N fastest reachable nodes
    if deep_ip_limit > 0 and os.path.isfile(SING_BOX_BIN) and os.access(SING_BOX_BIN, os.X_OK):
        ranked_reachable = sorted(
            [n for n in target_nodes if (metrics.get(n["tag"]) or {}).get("reachable")],
            key=lambda n: int((metrics.get(n["tag"]) or {}).get("latency_ms") or 99999),
        )[:deep_ip_limit]
        if ranked_reachable:
            print(
                f"[vpn-ctl] Verifying true exit IP VPN/Proxy flags through tunnel for top {len(ranked_reachable)} nodes..."
            )
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(ranked_reachable))) as pool:
                futs = {
                    pool.submit(
                        _probe_exit_ip_via_temp_singbox,
                        n,
                        SING_BOX_BIN,
                        6.0,
                        upstream_proxy,
                    ): n["tag"]
                    for n in ranked_reachable
                }
                for fut in concurrent.futures.as_completed(futs):
                    tag = futs[fut]
                    try:
                        deep_res = fut.result()
                        if deep_res:
                            metrics[tag].update(deep_res)
                            metrics[tag]["checked_at"] = now_str
                    except Exception:
                        pass

    save_node_metrics(metrics, state_dir=STATE_DIR)

    reachable_cnt = sum(1 for n in target_nodes if (metrics.get(n["tag"]) or {}).get("reachable"))
    ip_checked_cnt = sum(1 for n in target_nodes if (metrics.get(n["tag"]) or {}).get("ip_flag"))
    clean_cnt = sum(
        1
        for n in target_nodes
        if (metrics.get(n["tag"]) or {}).get("reachable") and is_clean_metric(metrics.get(n["tag"]))
    )
    print(
        f"[vpn-ctl] Done ({method}): {reachable_cnt}/{len(target_nodes)} reachable | "
        f"IP checked: {ip_checked_cnt}/{len(target_nodes)} | "
        f"{clean_cnt} CLEAN (non-VPN/non-hosting) | metrics saved to nodes.metrics.json"
    )
    return list_catalog_nodes(
        filter_text=filter_text,
        no_lte=no_lte,
        clean_only=clean_only,
        sort_results=sort_results,
    )


def list_catalog_nodes(
    filter_text: str = "",
    no_lte: bool = False,
    clean_only: bool = False,
    sort_results: bool = False,
) -> int:
    """
    List ALL nodes from the persistent 500+ server catalog (preserving original 1-based indices)
    with URLTest latency and explicit VPN/Proxy IP flag displayed right next to each server name.
    """
    catalog, updated_at = load_node_catalog(STATE_DIR)
    metrics = load_node_metrics(STATE_DIR)
    active_path = os.path.join(STATE_DIR, "config.active.json")
    active_sel = get_preferred_selected_node(active_path, RUN_VPN_DIR, STATE_DIR)
    pin_mode = "AUTO" if active_sel == "auto-proxy" else "MANUAL"

    if not catalog:
        # Fallback if catalog hasn't been generated yet (pre-v2 upgrade before first `vpn-ctl update`)
        if os.path.isfile(active_path):
            try:
                with open(active_path, "r", encoding="utf-8") as f:
                    cfg = json.load(f)
                for ob in cfg.get("outbounds") or []:
                    if isinstance(ob, dict) and ob.get("type") not in {
                        "selector", "urltest", "direct", "block", "dns", "socks", "http"
                    } and ob.get("tag"):
                        catalog.append(ob)
            except Exception:
                pass
        if not catalog:
            sys.stderr.write(
                "[vpn-ctl] No server catalog found yet. Run 'sudo vpn-ctl update' to fetch your subscription.\n"
            )
            return 1

    active_idx, _ = _find_catalog_node(catalog, active_sel)
    lte_total = sum(1 for n in catalog if is_lte_node(str(n.get("tag") or "")))
    tested_total = sum(1 for n in catalog if str(n.get("tag") or "") in metrics)
    active_label = f"#{active_idx} {active_sel}" if active_idx else active_sel
    upd_part = f" | updated: {updated_at}" if updated_at else ""
    print(
        f"Catalog: {len(catalog)} servers ({lte_total} LTE, {tested_total} tested){upd_part} | "
        f"Active: {active_label} [{pin_mode}]"
    )

    needle = (filter_text or "").strip().lower()
    rows: List[Tuple[int, Dict[str, Any], Optional[Dict[str, Any]], bool]] = []
    for idx, node in enumerate(catalog, 1):
        tag = str(node.get("tag") or "")
        proto = str(node.get("type") or "?")
        lte = is_lte_node(tag)
        m = metrics.get(tag)
        if no_lte and lte:
            continue
        if clean_only and not is_clean_metric(m):
            continue
        if needle and needle not in tag.lower() and needle not in proto.lower():
            continue
        rows.append((idx, node, m, lte))

    if sort_results:
        def _sort_key(item: Tuple[int, Dict[str, Any], Optional[Dict[str, Any]], bool]) -> Tuple[int, int, int, int]:
            idx, _n, m, _lte = item
            if not isinstance(m, dict) or ("reachable" not in m and m.get("latency_ms") is None):
                return (2, 1, 999999, idx)
            if m.get("reachable") is False:
                return (3, 1, 999999, idx)
            clean_rank = 0 if is_clean_metric(m) else 1
            ms = int(m.get("latency_ms") or 99999)
            return (0, clean_rank, ms, idx)

        rows.sort(key=_sort_key)

    for idx, node, m, lte in rows:
        tag = str(node.get("tag") or "")
        proto = str(node.get("type") or "?")
        mark = "*" if tag == active_sel else " "
        lte_badge = " [LTE]" if lte else ""
        display_name = f"{tag}{lte_badge}"
        lat_s = format_latency_badge(m)
        rep_s = format_ip_reputation_badge(m)
        print(f" {mark} {idx:4d}. [{proto:<9}] {display_name:<42} | {lat_s} | {rep_s}")

    if needle or no_lte or clean_only or sort_results:
        print(
            f"Showing {len(rows)} of {len(catalog)} servers "
            "(legend: * = exit IP verified through tunnel; use #number with 'sudo vpn-ctl select <num>')."
        )
    else:
        print(
            "Tip: run 'sudo vpn-ctl urltest [filter] [--no-lte]' to populate latency + VPN/Proxy flags "
            "| filter: 'sudo vpn-ctl select --clean --sort' | pick: 'sudo vpn-ctl select <num>'"
        )
    return 0


def preflight_catalog_node(
    selector: str,
    timeout_ms: int = 3500,
) -> Tuple[bool, str, Optional[int], str]:
    """
    Zero-downtime preflight check for a catalog server BEFORE tearing down the active VPN tunnel:
      1) Fast TCP connect probe (1.5s)
      2) Real end-to-end L7 HTTPS `generate_204` check via an ephemeral no-TUN sing-box instance (3.5s)
    If the candidate is unreachable or fails TLS/VLESS handshake, marks it TIMEOUT in nodes.metrics.json
    and returns (False, tag, None, reason) while leaving the live VPN completely untouched.
    """
    sanitize_proxy_env()
    sel = (selector or "").strip()
    if not sel:
        return False, "", None, "Empty node selector"
    if sel.lower() == "direct":
        return False, "", None, "'direct' is blocked inside proxy-select"
    if sel.lower() == "auto-proxy":
        return True, "auto-proxy", None, ""

    catalog, _ = load_node_catalog(STATE_DIR)
    if not catalog:
        return True, sel, None, ""

    target_node: Optional[Dict[str, Any]] = None
    if sel.isdigit():
        idx = int(sel)
        if 1 <= idx <= len(catalog):
            target_node = catalog[idx - 1]
        else:
            return False, "", None, f"Node index {idx} out of range (1..{len(catalog)})"
    else:
        _, target_node = _find_catalog_node(catalog, sel)
        if target_node is None:
            return False, "", None, f"Node '{sel}' not found in {len(catalog)}-server catalog"

    tag = str(target_node["tag"])
    now_str = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())

    def _record_timeout(srv_ip: str = "") -> None:
        try:
            metrics = load_node_metrics(STATE_DIR)
            entry = dict(metrics.get(tag) or {})
            entry["latency_ms"] = None
            entry["reachable"] = False
            entry["checked_at"] = now_str
            if srv_ip:
                entry["server_ip"] = srv_ip
            metrics[tag] = entry
            save_node_metrics(metrics, state_dir=STATE_DIR)
        except Exception:
            pass

    upstream_proxy = os.environ.get("VPN_UPSTREAM_PROXY", "").strip()
    tcp_rtt = 0.0
    if not upstream_proxy:
        # Stage 1: Fast TCP reachability check (~0.1-1.5s)
        tcp_ok, tcp_rtt = _probe_single_node(target_node, timeout=1.5)
        if not tcp_ok:
            _record_timeout()
            return (
                False,
                tag,
                None,
                f"TCP unreachable ({target_node.get('server')}:{target_node.get('server_port')})",
            )

    # Stage 2: Real L7 HTTPS/TLS handshake check via ephemeral no-TUN sing-box (~0.3-3.5s)
    _, resolved_ip = _resolve_node_host_ip(target_node)
    resolved_map = {tag: resolved_ip} if resolved_ip else None
    l7_delays = _urltest_batch_via_singbox(
        [target_node],
        sing_box_bin=SING_BOX_BIN,
        timeout_ms=timeout_ms,
        upstream_proxy_url=upstream_proxy,
        resolved_ips=resolved_map,
    )
    if l7_delays is not None:
        ms = l7_delays.get(tag)
        if not (isinstance(ms, (int, float)) and ms > 0):
            _record_timeout(resolved_ip)
            return (
                False,
                tag,
                None,
                f"L7 HTTPS/TLS handshake timed out (>{timeout_ms / 1000.0:.1f}s)",
            )
        return True, tag, int(ms), ""

    # sing-box binary unavailable (e.g. unit-test dry-run): TCP passed, let live switch verify
    return True, tag, (int(round(tcp_rtt)) if tcp_rtt > 0 else None), ""


def activate_catalog_node(selector: str, skip_validate: bool = False) -> Tuple[bool, str, str]:
    with acquire_ctl_lock(run_dir=RUN_VPN_DIR, timeout=30.0):
        return _activate_catalog_node_unlocked(selector=selector, skip_validate=skip_validate)


def _activate_catalog_node_unlocked(selector: str, skip_validate: bool = False) -> Tuple[bool, str, str]:
    """
    Activate ANY server from the full 500+ catalog (or 'auto-proxy') into config.active.json.
    In default VPN_SINGLE_NODE_MODE=1, writes strictly 1 proxy outbound into config.active.json.
    Returns (ok, resolved_tag, error_message).
    """
    sanitize_proxy_env()
    sel = (selector or "").strip()
    if not sel:
        return False, "", "Empty node selector"
    if sel.lower() == "direct":
        return False, "", "'direct' is blocked inside proxy-select; use 'sudo vpn-ctl direct'"

    s = _load_runtime_build_settings()
    catalog, updated_at = load_node_catalog(STATE_DIR)
    active_path = os.path.join(STATE_DIR, "config.active.json")

    if not catalog and os.path.isfile(active_path):
        try:
            with open(active_path, "r", encoding="utf-8") as f:
                cfg = json.load(f)
            for ob in cfg.get("outbounds") or []:
                if isinstance(ob, dict) and ob.get("type") not in {
                    "selector", "urltest", "direct", "block", "dns", "socks", "http"
                } and ob.get("tag"):
                    catalog.append(ob)
        except Exception:
            pass

    if not catalog:
        return False, "", "Server catalog is empty; run 'sudo vpn-ctl update' first"

    if sel.lower() == "auto-proxy":
        pool = [n for n in catalog if not (s["exclude_lte"] and is_lte_node(n["tag"]))] or list(catalog)
        if s["probe_enabled"] and not skip_validate:
            nodes, _, _ = probe_reachable_nodes(pool, protocol_order=s["protocol_order"], max_nodes=s["max_nodes"])
        else:
            nodes = pool[: s["max_nodes"]]
        resolved_tag = "auto-proxy"
        pin_mode = "AUTO"
        cat_idx = 0
        active_ob = None
    else:
        target_node: Optional[Dict[str, Any]] = None
        cat_idx = 0
        if sel.isdigit():
            idx = int(sel)
            if 1 <= idx <= len(catalog):
                cat_idx = idx
                target_node = catalog[idx - 1]
            else:
                return False, "", f"Node index {idx} out of range (1..{len(catalog)})"
        else:
            cat_idx, target_node = _find_catalog_node(catalog, sel)
            if target_node is None:
                return False, "", f"Node '{sel}' not found in {len(catalog)}-server catalog"

        resolved_tag = str(target_node["tag"])
        pin_mode = "MANUAL"
        active_ob = target_node
        if s["single_node_mode"]:
            nodes = [target_node]
        else:
            others = [n for n in catalog if n["tag"] != resolved_tag and not (s["exclude_lte"] and is_lte_node(n["tag"]))]
            nodes = [target_node] + others[: max(0, s["max_nodes"] - 1)]

    cfg = build_singbox_config(
        nodes,
        clash_secret=s["clash_secret"],
        cache_path=os.path.join(STATE_DIR, "cache.db"),
        mtu=s["mtu"],
        proxy_only=s["proxy_only"],
        tun_iface=s["tun_iface"],
        tun_address=s["safe_tun_addr"],
        tun_stack=s["tun_stack"],
        route_exclude_address=s["route_excludes"],
        clash_port=s["clash_port"],
        mixed_port=s["mixed_port"],
        dns_listen_port=s["dns_listen_port"],
        upstream_proxy_url=s["upstream_proxy"],
        agent_policy=s["agent_policy"],
        allow_presets=s["allow_presets"],
        allow_domains=s["allow_domains"],
        extra_exact_domains=s["extra_policy_exact"],
        default_node=resolved_tag,
    )

    if skip_validate:
        write_secure_json(active_path, cfg)
        os.chmod(active_path, 0o600)
        ok, err = True, ""
    else:
        ok, _, err = atomic_apply_config(cfg, save_last_good=True)

    if not ok:
        return False, "", f"sing-box validation failed for '{resolved_tag}': {err}"

    persist_selected_node(resolved_tag, state_dir=STATE_DIR, run_vpn_dir=RUN_VPN_DIR)
    meta = extract_node_metadata(
        active_ob,
        catalog_index=cat_idx,
        catalog_total=len(catalog),
        pin_mode=pin_mode,
        auto_failover=s["auto_failover"],
        catalog_updated_at=updated_at,
        tun_address=s["safe_tun_addr"],
        tun_stack=s["tun_stack"],
        mtu=s["mtu"],
        dns_listen_port=s["dns_listen_port"],
        single_node_mode=s["single_node_mode"],
    )
    write_active_node_metadata(meta, run_vpn_dir=RUN_VPN_DIR)
    return True, resolved_tag, ""


def main() -> int:
    parser = argparse.ArgumentParser(description="host-vpn dynamic sing-box 1.12 subscription updater")
    parser.add_argument("--once", action="store_true", help="Run a single update and exit")
    parser.add_argument("--cold-start", action="store_true", help="Allow scoped cold-start bootstrap if needed")
    parser.add_argument("--daemon", action="store_true", help="Run periodic background refresh loop")
    parser.add_argument("--export-sfa", default="", help="Export Android SFA compatible JSON to the given path")
    parser.add_argument("--export-uris", default="", help="Export decoded raw URI list ('-' for stdout or file path)")
    parser.add_argument("--show-hwid", action="store_true", help="Print the stable HWID sent to Happ/Remnawave panels")
    parser.add_argument("--list", action="store_true", help="List all servers in the full catalog with latency & IP flags")
    parser.add_argument("--urltest", action="store_true", help="Run URLTest + VPN/Proxy IP reputation check across catalog")
    parser.add_argument("--filter", default="", help="Filter servers by substring when using --list / --urltest")
    parser.add_argument("--no-lte", action="store_true", help="Hide LTE/mobile servers when using --list / --urltest")
    parser.add_argument("--clean", action="store_true", help="Show only CLEAN (non-VPN/non-hosting) servers")
    parser.add_argument("--sort", action="store_true", help="Sort servers by CLEAN status and fastest ping")
    parser.add_argument("--tcp-only", action="store_true", help="Use fast TCP handshake probe instead of L7 sing-box URLTest")
    parser.add_argument("--deep-ip", type=int, default=0, help="Verify true exit IP via tunnel for top N fastest servers")
    parser.add_argument("--preflight", default="", help="Zero-downtime TCP+L7 preflight check for a catalog server")
    parser.add_argument("--activate", default="", help="Activate any server from the full catalog by #index or tag")
    parser.add_argument("--sync-meta", action="store_true", help="Rebuild non-secret active_node.json from disk")
    parser.add_argument("--record-metric", default="", help="Record live verified metric JSON for a node tag")
    parser.add_argument("--redact-stream", action="store_true", help="Stream-redact stdin line by line to stdout")
    parser.add_argument("--redact-env", default="", help="Structurally redact an env/subscriptions file to stdout")
    parser.add_argument("--redact-json", default="", help="Structurally redact a JSON file to stdout")
    parser.add_argument("--finalize-diag", action="store_true", help="Redact diagnostic report from stdin and optionally save bundle")
    parser.add_argument("--diag-out", default="", help="Explicit output path for --finalize-diag")
    parser.add_argument("--diag-no-save", action="store_true", help="Do not persist diagnostic bundle to disk")
    args = parser.parse_args()

    if args.redact_stream:
        try:
            for raw_ln in sys.stdin:
                sys.stdout.write(redact_text(raw_ln))
                sys.stdout.flush()
        except BrokenPipeError:
            return 0
        return 0

    if args.redact_env:
        content = read_text_file(args.redact_env) if os.path.isfile(args.redact_env) else ""
        if content:
            sys.stdout.write(redact_env_content(content + "\n"))
        return 0

    if args.redact_json:
        try:
            with open(args.redact_json, "r", encoding="utf-8", errors="ignore") as f:
                raw_j = f.read()
        except OSError:
            raw_j = ""
        if raw_j:
            sys.stdout.write(redact_json_content(raw_j))
        return 0

    if args.finalize_diag:
        raw_diag = sys.stdin.read()
        # Build [Appendix B] structurally redacted snapshots in the same Python process (zero extra Python cold starts)
        env_file_p = os.environ.get("HOST_VPN_ENV_FILE") or os.path.join(ETC_DIR, "vpn.env")
        subs_file_p = os.path.join(ETC_DIR, "subscriptions.conf")
        active_cfg_p = os.path.join(STATE_DIR, "config.active.json")
        active_meta_p = os.path.join(RUN_VPN_DIR, "active_node.json")

        app_b: List[str] = [
            "",
            "==================================================================",
            " [Appendix B] Redacted Config & State Snapshots",
            "==================================================================",
            f"\n--- vpn.env ({env_file_p}) ---",
        ]
        if os.path.isfile(env_file_p) and os.access(env_file_p, os.R_OK):
            try:
                with open(env_file_p, "r", encoding="utf-8", errors="ignore") as f:
                    app_b.append(redact_env_content(f.read()).rstrip("\n"))
            except OSError:
                app_b.append("  (failed to read vpn.env)")
        else:
            app_b.append("  (not readable without sudo or not present)")

        if os.path.exists(subs_file_p):
            app_b.append(f"\n--- subscriptions.conf ({subs_file_p}) ---")
            if os.access(subs_file_p, os.R_OK):
                try:
                    with open(subs_file_p, "r", encoding="utf-8", errors="ignore") as f:
                        app_b.append(redact_env_content(f.read()).rstrip("\n"))
                except OSError:
                    app_b.append("  (failed to read subscriptions.conf)")
            else:
                app_b.append("  (not readable without sudo)")

        app_b.append(f"\n--- config.active.json ({active_cfg_p}) ---")
        if os.path.isfile(active_cfg_p) and os.access(active_cfg_p, os.R_OK):
            try:
                with open(active_cfg_p, "r", encoding="utf-8", errors="ignore") as f:
                    app_b.append(redact_json_content(f.read()).rstrip("\n"))
            except OSError:
                app_b.append("  (failed to read config.active.json)")
        else:
            app_b.append("  (not readable without sudo or not present)")

        app_b.append(f"\n--- active_node.json ({active_meta_p}) ---")
        if os.path.isfile(active_meta_p) and os.access(active_meta_p, os.R_OK):
            try:
                with open(active_meta_p, "r", encoding="utf-8", errors="ignore") as f:
                    app_b.append(redact_json_content(f.read()).rstrip("\n"))
            except OSError:
                app_b.append("  (failed to read active_node.json)")
        else:
            app_b.append("  (not present)")

        if "[Appendix A]" in raw_diag and "[Appendix B]" not in raw_diag:
            raw_diag = raw_diag.rstrip("\n") + "\n" + "\n".join(app_b) + "\n"

        try:
            redacted_out, saved_path = save_diag_report_secure(
                raw_diag,
                out_path=args.diag_out,
                no_save=args.diag_no_save,
                keep_last=10,
            )
        except Exception as exc:
            sys.stderr.write(f"[vpn-diag] ERROR: Failed to save diagnostic report securely: {exc}\n")
            return 2
        sys.stdout.write(redacted_out)
        if saved_path:
            sys.stdout.write(f"\n[vpn-diag] Redacted report saved to: {saved_path}\n")
        return 0

    if args.preflight:
        ok, tag, ms, err = preflight_catalog_node(args.preflight)
        print(json.dumps({"ok": ok, "tag": tag, "latency_ms": ms, "error": err}, ensure_ascii=False))
        return 0 if ok else 1

    if args.show_hwid:
        print(ensure_device_hwid(STATE_DIR))
        return 0

    if args.export_uris:
        return export_raw_subscription_uris(args.export_uris, state_dir=STATE_DIR)

    if args.record_metric:
        try:
            payload = json.loads(args.record_metric)
            tag = str(payload.get("tag") or "").strip()
            if tag:
                record_live_node_metric(
                    tag=tag,
                    latency_ms=payload.get("latency_ms"),
                    exit_ip=str(payload.get("exit_ip") or ""),
                    hosting=bool(payload.get("hosting", False)),
                    proxy=bool(payload.get("proxy", False)),
                    mobile=bool(payload.get("mobile", False)),
                    is_vpn=bool(payload.get("is_vpn", False)),
                    is_tor=bool(payload.get("is_tor", False)),
                    country=str(payload.get("country") or ""),
                    org=str(payload.get("org") or ""),
                    state_dir=STATE_DIR,
                )
        except Exception as exc:
            sys.stderr.write(f"[vpn-ctl] WARNING: Failed to record node metric: {exc}\n")
        return 0

    if args.urltest:
        return urltest_catalog_nodes(
            filter_text=args.filter,
            no_lte=args.no_lte,
            clean_only=args.clean,
            sort_results=True if not args.list else args.sort,
            deep_ip_limit=max(0, int(args.deep_ip or 0)),
            tcp_only=args.tcp_only,
        )

    if args.list:
        return list_catalog_nodes(
            filter_text=args.filter,
            no_lte=args.no_lte,
            clean_only=args.clean,
            sort_results=args.sort,
        )

    if args.sync_meta:
        sync_active_node_metadata_from_disk(state_dir=STATE_DIR, run_vpn_dir=RUN_VPN_DIR)
        return 0

    if args.activate:
        skip_val = is_truthy(os.environ.get("VPN_CTL_SKIP_VALIDATE", "0"))
        ok, tag, err = activate_catalog_node(args.activate, skip_validate=skip_val)
        if not ok:
            sys.stderr.write(f"[vpn-ctl] ERROR: {err}\n")
            return 1
        print(tag)
        return 0

    if args.export_sfa:
        ok = perform_update(cold_start=False, export_sfa_path=args.export_sfa)
        return 0 if ok else 1

    if args.once or not args.daemon:
        ok = perform_update(cold_start=args.cold_start)
        return 0 if ok else 1

    running = True

    def _stop(_sig: int, _frame: Any) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    try:
        interval = max(300, int(os.environ.get("VPN_REFRESH_INTERVAL", "21600")))
    except ValueError:
        interval = 21600

    perform_update(cold_start=True)
    while running:
        for _ in range(interval):
            if not running:
                break
            time.sleep(1)
        if running:
            perform_update(cold_start=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
