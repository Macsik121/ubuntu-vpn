#!/usr/bin/env python3
"""
Native Linux Host sing-box 1.12 Subscription Updater (host-vpn, D1-D5).

Builds a distro-agnostic, leak-free sing-box 1.12 configuration for Linux hosts:
- Parses plain or base64 URI lists (vless:// TCP/raw Reality & gRPC/WS TLS, hysteria2://).
- Enforces 5 MB download cap, 15s timeout, strict SSRF filtering (incl. IDNA normalization,
  RFC 6598, cloud metadata & non-canonical IPv4), HTTPS-only subscriptions by default,
  deduplication, VPN_ALLOW_INSECURE=0 default (never downgrading pcs/pinSHA256 pins or
  allowing plaintext VLESS), RU/bridge deprioritization, balanced multi-protocol selection,
  and opt-in SO_MARK=255 pre-probing (VPN_PROBE_NODES=0 default; disabled when VPN_NO_BOOTSTRAP=1).
- Strips inherited HTTP_PROXY/HTTPS_PROXY for internal fetches, with optional explicit
  VPN_UPSTREAM_PROXY chaining support (D5).
- Uses stack="mixed", route_exclude_address (loopback + LAN/custom + auto-detected
  Docker/Podman/VM/Tailscale, subtracting all 6 cloud metadata CIDRs), route action "sniff",
  transparent local dns-in on 127.0.0.1:1053 (D4), VPN_IPV6_MODE=block default (D2),
  interrupt_exist_connections=True on proxy-select and auto-proxy (no "direct" bypass),
  atomic sing-box check validation with fsync, and fail-closed flock locking released
  before service restart.
- Restarts sing-box cleanly through InitAdapter (systemd | openrc | runit | supervisor).
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import contextlib
import copy
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
import re
import secrets
import select
import shutil
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple, Union

MAX_SUB_BYTES = 5 * 1024 * 1024  # 5 MB cap
MAX_DOH_BODY_BYTES = 64 * 1024
MAX_HTTP_HDR_BYTES = 16 * 1024
MAX_REDIRECT_BODY_BYTES = 4096
MAX_PROBE_POOL = 250
FETCH_TIMEOUT = 15  # seconds
SO_MARK = getattr(socket, "SO_MARK", 36)  # Linux SO_MARK socket option (fwmark 0xff = 255)
DEFAULT_FWMARK = 255
DEFAULT_TUN_IFACE = "sing-tun"
DEFAULT_TUN_STACK = "mixed"
DEFAULT_URLTEST_INTERVAL = "15m"
DEFAULT_IPV6_MODE = "block"
VALID_TUN_STACKS = ("mixed", "system", "gvisor")
VALID_IPV6_MODES = ("block", "tunnel")

# RFC 2544 / non-Docker, non-CGNAT benchmark TUN ranges
DEFAULT_TUN_ADDRESS = "198.18.0.1/30"
FALLBACK_TUN_ADDRESSES = (
    "198.18.0.1/30",
    "198.19.0.1/30",
    "198.18.10.1/30",
    "198.19.10.1/30",
)

# 169.254.0.0/16 is intentionally omitted so cloud metadata CIDRs always hit explicit reject.
LAN_EXCLUDE_CIDRS: Tuple[str, ...] = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
    "fe80::/10",
)
LAN_EXCLUDE_CIDRS_V4_BLOCK: Tuple[str, ...] = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fe80::/10",
)
LOOPBACK_EXCLUDE_CIDRS: Tuple[str, ...] = ("127.0.0.0/8", "::1/128")
TAILSCALE_CGNAT_CIDR = "100.64.0.0/10"
TAILSCALE_IPV6_CIDR = "fd7a:115c:a1e0::/48"
METADATA_CIDRS: Tuple[str, ...] = (
    "169.254.169.254/32",
    "169.254.170.2/32",
    "169.254.169.250/32",
    "169.254.169.253/32",
    "fd00:ec2::254/128",
    "100.100.100.200/32",
)
_METADATA_NETS = tuple(ipaddress.ip_network(c, strict=False) for c in METADATA_CIDRS)
_METADATA_CIDR = ipaddress.IPv4Network("169.254.169.254/32")
_CGNAT_NET = ipaddress.IPv4Network(TAILSCALE_CGNAT_CIDR)
_TAILSCALE_V6_NET = ipaddress.IPv6Network(TAILSCALE_IPV6_CIDR)
_NAT64_WELL_KNOWN_NET = ipaddress.IPv6Network("64:ff9b::/96")
_LOOPBACK_NETS = tuple(ipaddress.ip_network(c, strict=False) for c in LOOPBACK_EXCLUDE_CIDRS)
_LAN_NETS = tuple(ipaddress.ip_network(c, strict=False) for c in LAN_EXCLUDE_CIDRS)
_ALLOWED_LAN_V4_PARENTS = (
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    _CGNAT_NET,
)
_ALLOWED_LAN_V6_PARENTS = (
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
)
_MANAGED_EXCLUDE_NETS = (
    *_LAN_NETS,
    _CGNAT_NET,
    _TAILSCALE_V6_NET,
    ipaddress.IPv4Network("169.254.0.0/16"),
)
_DOH_SERVERS: Tuple[str, ...] = ("1.1.1.1", "9.9.9.9", "8.8.8.8")
_RESERVED_TAGS = frozenset({"proxy-select", "auto-proxy", "direct", "upstream-proxy"})
_VALID_UTLS_FPS = frozenset(
    {"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"}
)
_VALID_VLESS_FLOWS = frozenset({"", "xtls-rprx-vision"})
_GENERIC_UA = "curl/8.5.0"

LOW_PRIORITY_TAG_RE = re.compile(
    r"(lte\s*авто|мост|россия|беларусь|\bru\b|\bby\b|mobile|whitelist)",
    re.IGNORECASE,
)
_WS_RE = re.compile(r"\s+")
_TAG_CTRL_RE = re.compile(r"[\r\n\t]+")
_TAG_BAD_RE = re.compile(r"[^\w\-\.\s\(\)\[\]/:+@]+")
_URI_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_VALID_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$"
)
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)
_NON_CANONICAL_IPV4_RE = re.compile(
    r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)(?:\.(?:0[xX][0-9a-fA-F]+|[0-9]+)){0,3}$"
)
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_B64_STRICT_RE = re.compile(r"^[A-Za-z0-9\-_+/]+=*$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HTTP_HDR_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}$")
_HTTP_CONNECT_OK_RE = re.compile(r"^HTTP/1\.[01] 200(?:\s.*)?$")
_PORT_RANGE_RE = re.compile(r"^(\d{1,5})(?:[-:](\d{1,5}))?$")
_VALID_DURATION_RE = re.compile(r"^[1-9]\d{0,4}[smh]$")
_VALID_UNIT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$")
_CRLF_RE = re.compile(r"[\r\n]")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_ENCODED_CTRL_RE = re.compile(r"%(?:0[0-9a-f]|1[0-9a-f]|7f)", re.IGNORECASE)
_ENV_KEY_RE = re.compile(r"^VPN_[A-Z0-9_]+$")
_DISALLOWED_ENV_KEY_RE = re.compile(
    r"^(?:VPN_MOCK_.*|VPN_ADAPTER_DRY_RUN|.*(?:_BIN|_DIR|_PATH|_CMD|_EXEC|_HOOK|_SCRIPT|_TEST|_SKIP_VERIFY))$"
)
_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata.goog",
    }
)

# Host FHS default paths (overridable via environment)
RUN_VPN_DIR = os.environ.get("HOST_VPN_RUN_DIR", "/run/host-vpn")
STATE_DIR = os.environ.get("HOST_VPN_STATE_DIR", "/var/lib/host-vpn")
ETC_DIR = os.environ.get("HOST_VPN_ETC_DIR", "/etc/host-vpn")
SING_BOX_BIN = os.environ.get("SING_BOX_BIN", "/usr/local/lib/host-vpn/sing-box")
VPN_CTL_BIN = os.environ.get("VPN_CTL_BIN", "/usr/local/bin/vpn-ctl")
SINGBOX_UNIT = os.environ.get("HOST_VPN_SINGBOX_UNIT", "host-vpn-sing-box.service")

INTERNAL_INFRA_EXACT_DOMAINS: Tuple[str, ...] = (
    "api.ip.sb",
    "ipwho.is",
    "ipinfo.io",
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
_DOCKER_BRIDGE_PREFIXES: Tuple[str, ...] = (
    "docker0",
    "br-",
    "podman",
    "cni",
    "virbr",
    "lxdbr",
    "incusbr",
    "lxcbr",
    "vboxnet",
    "vmnet",
    "mpqemubr",
)
_FOREIGN_VPN_PREFIXES: Tuple[str, ...] = (
    "tailscale",
    "wg",
    "tun",
    "tap",
    "nordlynx",
    "ppp",
    "zt",
    "mullvad",
    "proton",
)
_IPNet = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


def log(msg: str) -> None:
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{ts}] [host-vpn-updater] {msg}", flush=True)


def load_host_vpn_env(env_file: Optional[str] = None) -> bool:
    """Safely load allowlisted VPN_* keys from vpn.env without shell execution (caller env wins)."""
    path = env_file or os.environ.get("HOST_VPN_ENV_FILE") or os.path.join(ETC_DIR, "vpn.env")
    if not path or not os.path.lexists(path):
        return True
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        log(f"Refusing to load {path}: {exc}")
        return False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            log(f"Refusing to load {path}: not a regular file")
            return False
        if os.geteuid() == 0:
            if st.st_uid != 0:
                log(f"Refusing to load {path}: owner UID={st.st_uid} (must be root/0)")
                return False
            if (st.st_mode & 0o077) != 0:
                log(f"Refusing to load {path}: insecure mode {oct(stat.S_IMODE(st.st_mode))} (must be 0600)")
                return False
        elif (st.st_mode & 0o022) != 0:
            log(f"Refusing to load {path}: group/world writable mode {oct(stat.S_IMODE(st.st_mode))}")
            return False

        with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as f:
            fd = -1
            for raw_line in f:
                line = raw_line.rstrip("\r\n").lstrip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                key = key.strip()
                if not _ENV_KEY_RE.match(key) or _DISALLOWED_ENV_KEY_RE.match(key):
                    log(f"Ignoring disallowed env key '{key}' in {path}")
                    continue
                if val.startswith('"'):
                    m = re.match(r'^((?:[^"\\]|\\.)*)"(?:\s*(?:#.*)?)?$', val[1:])
                    if m:
                        val = re.sub(r'\\(["\\])', r"\1", m.group(1))
                elif val.startswith("'"):
                    m = re.match(r"^([^']*)'(?:\s*(?:#.*)?)?$", val[1:])
                    if m:
                        val = m.group(1)
                else:
                    if val.startswith("#"):
                        val = ""
                    else:
                        val = re.split(r"\s+#", val, maxsplit=1)[0].rstrip()
                if key not in os.environ:
                    os.environ[key] = val
        return True
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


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


def is_truthy(val: Optional[str]) -> bool:
    return val is not None and val.strip().lower() in {"1", "true", "yes", "on"}


def safe_int(raw: Optional[str], default: int, lo: int, hi: int) -> int:
    try:
        num = int(str(raw or "").strip())
        if lo <= num <= hi:
            return num
    except ValueError:
        pass
    return default


def safe_port(raw: Optional[str], default: int) -> int:
    return safe_int(raw, default, 1, 65535)


def _is_blocked_ip(ip: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return _is_blocked_ip(ip.ipv4_mapped)
        if ip in _NAT64_WELL_KNOWN_NET:
            return _is_blocked_ip(ipaddress.IPv4Address(ip.packed[-4:]))
        if ip.sixtofour is not None and _is_blocked_ip(ip.sixtofour):
            return True
    if any(isinstance(ip, type(m.network_address)) and ip in m for m in _METADATA_NETS):
        return True
    return (
        ip.is_loopback
        or ip.is_unspecified
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_private
        or ip.is_reserved
        or (isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET)
    )


def _normalize_host_token(host: str) -> Optional[str]:
    """NFKC + IDNA normalize a hostname or IP literal; return None for invalid/unsafe tokens."""
    if not host:
        return None
    cleaned = host.strip().strip("[]")
    if not cleaned or "%" in cleaned or _CTRL_RE.search(cleaned) or any(ch.isspace() for ch in cleaned):
        return None
    nfkc = unicodedata.normalize("NFKC", cleaned).lower().rstrip(".")
    if not nfkc or nfkc.startswith("-") or _CTRL_RE.search(nfkc) or any(ch.isspace() for ch in nfkc):
        return None
    try:
        return str(ipaddress.ip_address(nfkc))
    except ValueError:
        pass
    try:
        ascii_host = nfkc.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        return None
    if not ascii_host or ascii_host.startswith("-") or _CTRL_RE.search(ascii_host):
        return None
    return ascii_host


def is_ssrf_host(host: str) -> bool:
    """Reject loopback, unspecified, link-local, metadata, private, CGNAT, reserved, multicast, and non-canonical IPv4 targets."""
    cleaned = _normalize_host_token(host)
    if not cleaned:
        return True
    if cleaned in _BLOCKED_HOSTNAMES or cleaned.endswith(".localhost"):
        return True
    try:
        return _is_blocked_ip(ipaddress.ip_address(cleaned))
    except ValueError:
        return bool(_NON_CANONICAL_IPV4_RE.match(cleaned))


def _normalize_query_host(host: str) -> Optional[str]:
    """Validate and IDNA-encode a DNS hostname (labels 1..63 chars, total <= 253)."""
    cleaned = (host or "").strip().strip("[]").rstrip(".")
    if not cleaned or "%" in cleaned or _CTRL_RE.search(cleaned) or any(ch.isspace() for ch in cleaned):
        return None
    nfkc = unicodedata.normalize("NFKC", cleaned)
    try:
        ascii_host = nfkc.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        return None
    if not ascii_host or len(ascii_host) > 253 or ascii_host.startswith("-"):
        return None
    labels = ascii_host.split(".")
    if not labels or not all(_DNS_LABEL_RE.match(lbl) for lbl in labels):
        return None
    return ascii_host


def _subtract_metadata_cidrs(net: _IPNet) -> List[_IPNet]:
    parts: List[_IPNet] = [net]
    for meta in _METADATA_NETS:
        next_parts: List[_IPNet] = []
        for part in parts:
            if isinstance(part, type(meta)) and part.overlaps(meta):
                if part == meta:
                    continue
                if meta.subnet_of(part):
                    next_parts.extend(part.address_exclude(meta))
                    continue
            next_parts.append(part)
        parts = next_parts
    return parts


def _is_allowed_lan_cidr(net: _IPNet) -> bool:
    """Allow only private/loopback/link-local/ULA/CGNAT subnets; forbid 0.0.0.0/0, ::/0, and public prefixes."""
    if net.prefixlen == 0:
        return False
    parents = _ALLOWED_LAN_V4_PARENTS if isinstance(net, ipaddress.IPv4Network) else _ALLOWED_LAN_V6_PARENTS
    return any(net.subnet_of(parent) for parent in parents)


def _parse_cidr_list(raw: Union[str, Iterable[str], None]) -> Tuple[List[_IPNet], List[str]]:
    tokens = raw.replace(",", " ").split() if isinstance(raw, str) else list(raw or [])
    nets: List[_IPNet] = []
    invalid: List[str] = []
    for tok in tokens:
        t = str(tok).strip()
        if not t:
            continue
        try:
            net = ipaddress.ip_network(t, strict=False)
        except ValueError:
            invalid.append(t)
            continue
        if not _is_allowed_lan_cidr(net):
            invalid.append(t)
            continue
        nets.extend(_subtract_metadata_cidrs(net))
    return nets, invalid


def decode_subscription_payload(raw_bytes: bytes) -> List[str]:
    """Decode plain URI list or base64-encoded URI list into raw URI lines."""
    text = raw_bytes.decode("utf-8", errors="ignore").strip()
    if not text:
        return []

    def extract_uris(content: str) -> List[str]:
        out: List[str] = []
        for raw in content.splitlines():
            line = raw.strip()
            if line and not line.startswith("#") and _URI_SCHEME_RE.match(line):
                out.append(line)
        return out

    direct_lines = extract_uris(text)
    if direct_lines:
        return direct_lines

    compact = _WS_RE.sub("", text)
    padded = compact + ("=" * ((-len(compact)) % 4))
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            lines = extract_uris(decoder(padded).decode("utf-8", errors="ignore"))
            if lines:
                return lines
        except Exception:
            continue
    return []


def sanitize_tag(raw_tag: str, fallback: str) -> str:
    tag = urllib.parse.unquote(raw_tag or "").strip()
    tag = _TAG_CTRL_RE.sub(" ", tag)
    tag = _TAG_BAD_RE.sub("", tag)
    tag = _WS_RE.sub(" ", tag).strip()
    return tag[:64] if tag else fallback


def is_low_priority_tag(tag: str) -> bool:
    return bool(LOW_PRIORITY_TAG_RE.search(tag or ""))


def _parse_port_ranges(raw_spec: str) -> Tuple[Optional[int], List[str]]:
    first_port: Optional[int] = None
    ranges: List[str] = []
    for part in raw_spec.split(","):
        tok = part.strip()
        if not tok:
            continue
        m = _PORT_RANGE_RE.match(tok)
        if not m:
            return None, []
        start = int(m.group(1))
        end = int(m.group(2)) if m.group(2) else start
        if not (1 <= start <= end <= 65535):
            return None, []
        if first_port is None:
            first_port = start
        ranges.append(f"{start}:{end}")
    return first_port, ranges


def _parse_uri_common(
    uri: str,
    stats: Dict[str, int],
    allow_port_range: bool = False,
) -> Optional[Tuple[urllib.parse.SplitResult, str, int, List[str], Dict[str, str]]]:
    try:
        parsed = urllib.parse.urlsplit(uri)
    except ValueError:
        stats["skipped_invalid"] += 1
        return None

    host = (parsed.hostname or "").strip()
    server_ports: List[str] = []
    port: Optional[int] = 443
    try:
        port = 443 if parsed.port is None else parsed.port
    except ValueError:
        port = None
        if allow_port_range and "@" in parsed.netloc:
            hostport = parsed.netloc.rsplit("@", 1)[1]
            cand_host, port_spec = "", ""
            if hostport.startswith("[") and "]:" in hostport:
                cand_host, port_spec = hostport[1:].rsplit("]:", 1)
            elif not hostport.startswith("[") and ":" in hostport:
                cand_host, port_spec = hostport.rsplit(":", 1)
            if cand_host and port_spec:
                first_port, server_ports = _parse_port_ranges(port_spec)
                if first_port is not None:
                    host, port = cand_host.strip(), first_port

    if not host or port is None or not (1 <= port <= 65535):
        stats["skipped_invalid"] += 1
        return None
    if is_ssrf_host(host):
        stats["skipped_ssrf"] += 1
        return None
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        if _normalize_query_host(host) is None:
            stats["skipped_invalid"] += 1
            return None

    q = {
        k.lower(): v[0]
        for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()
    }
    return parsed, host, port, server_ports, q


def _apply_alpn_and_insecure(
    tls_cfg: Dict[str, Any],
    alpn_raw: str,
    insecure_flag: bool,
    allow_insecure: bool,
) -> bool:
    if alpn_raw:
        if _CTRL_RE.search(alpn_raw):
            return False
        alpn_list = [item.strip() for item in alpn_raw.split(",") if item.strip()]
        if alpn_list:
            tls_cfg["alpn"] = alpn_list
    if insecure_flag and allow_insecure:
        tls_cfg["insecure"] = True
    return True


def _validate_reality_pbk(pbk: str) -> bool:
    if not pbk or not _B64_STRICT_RE.match(pbk):
        return False
    norm = pbk.replace("+", "-").replace("/", "_")
    padded = norm + ("=" * ((-len(norm)) % 4))
    try:
        return len(base64.urlsafe_b64decode(padded)) == 32
    except Exception:
        return False


def parse_vless_uri(
    uri: str, allow_insecure: bool, stats: Dict[str, int]
) -> Optional[Dict[str, Any]]:
    common = _parse_uri_common(uri, stats)
    if common is None:
        return None
    parsed, host, port, _server_ports, q = common

    uuid = urllib.parse.unquote(parsed.username or "").strip()
    if not uuid or _CTRL_RE.search(uuid) or not _UUID_RE.match(uuid):
        stats["skipped_invalid"] += 1
        return None

    security = q.get("security", "").strip().lower()
    net_type = (q.get("type") or "tcp").strip().lower()
    if net_type == "raw":
        net_type = "tcp"
    sni = (q.get("sni") or host).strip()
    fp = q.get("fp", "").strip().lower()
    flow = q.get("flow", "").strip()
    pbk = q.get("pbk", "").strip().replace(" ", "+")
    sid = q.get("sid", "").strip()
    alpn_raw = q.get("alpn", "").strip()
    pcs = q.get("pcs", "").strip()
    service_name = (q.get("servicename") or q.get("path") or "").strip()

    if (
        _CTRL_RE.search(sni)
        or _CTRL_RE.search(flow)
        or _CTRL_RE.search(service_name)
        or _CTRL_RE.search(pbk)
        or _CTRL_RE.search(sid)
    ):
        stats["skipped_invalid"] += 1
        return None

    # Never allow plaintext VLESS or downgrade pinned certs (pcs) to insecure:true.
    if security not in {"tls", "reality"}:
        stats["skipped_insecure"] += 1
        return None
    if security == "tls" and pcs:
        stats["skipped_insecure"] += 1
        return None

    insecure_flag = is_truthy(q.get("allowinsecure")) or is_truthy(q.get("insecure"))
    if insecure_flag and not allow_insecure:
        stats["skipped_insecure"] += 1
        return None

    if fp and fp not in _VALID_UTLS_FPS:
        stats["skipped_invalid"] += 1
        return None
    if flow not in _VALID_VLESS_FLOWS:
        stats["skipped_invalid"] += 1
        return None

    outbound: Dict[str, Any] = {
        "type": "vless",
        "tag": sanitize_tag(parsed.fragment, f"vless-{host}-{port}"),
        "server": host,
        "server_port": port,
        "uuid": uuid,
        "domain_resolver": "dns-direct",
    }

    if flow and net_type == "tcp":
        outbound["flow"] = flow

    tls_cfg: Dict[str, Any] = {
        "enabled": True,
        "server_name": sni,
        "utls": {"enabled": True, "fingerprint": fp or "chrome"},
    }
    if security == "reality":
        if not pbk or not _validate_reality_pbk(pbk):
            stats["skipped_invalid"] += 1
            return None
        if sid and (len(sid) > 16 or len(sid) % 2 != 0 or not _HEX_RE.match(sid)):
            stats["skipped_invalid"] += 1
            return None
        reality_cfg: Dict[str, Any] = {"enabled": True, "public_key": pbk}
        if sid:
            reality_cfg["short_id"] = sid
        tls_cfg["reality"] = reality_cfg
    else:
        if not _apply_alpn_and_insecure(tls_cfg, alpn_raw, insecure_flag, allow_insecure):
            stats["skipped_invalid"] += 1
            return None
    outbound["tls"] = tls_cfg

    if net_type == "grpc":
        transport: Dict[str, Any] = {"type": "grpc"}
        if service_name:
            transport["service_name"] = service_name
        outbound["transport"] = transport
    elif net_type == "ws":
        transport = {"type": "ws"}
        raw_path = q.get("path", "")
        if _CTRL_RE.search(raw_path) or _ENCODED_CTRL_RE.search(raw_path):
            stats["skipped_invalid"] += 1
            return None
        if raw_path:
            ws_parts = urllib.parse.urlsplit(raw_path)
            ws_pairs: List[Tuple[str, str]] = []
            ed_raw = q.get("ed", "").strip()
            eh_raw = ""
            if ws_parts.query:
                for item in ws_parts.query.split("&"):
                    if not item:
                        continue
                    if "=" in item:
                        k_raw, v_raw = item.split("=", 1)
                    else:
                        k_raw, v_raw = item, ""
                    if _CTRL_RE.search(k_raw) or _CTRL_RE.search(v_raw) or _ENCODED_CTRL_RE.search(v_raw):
                        stats["skipped_invalid"] += 1
                        return None
                    k_low = k_raw.lower()
                    if k_low == "ed":
                        ed_raw = v_raw.strip()
                    elif k_low == "eh":
                        eh_raw = v_raw.strip()
                    else:
                        ws_pairs.append((k_raw, v_raw))
            clean_query = "&".join(f"{k}={v}" if v != "" else k for k, v in ws_pairs)
            clean_path = ws_parts.path + (f"?{clean_query}" if clean_query else "")
            if clean_path:
                transport["path"] = clean_path
            if eh_raw and (
                _CTRL_RE.search(eh_raw)
                or "%" in eh_raw
                or not _HTTP_HDR_NAME_RE.match(eh_raw)
            ):
                stats["skipped_invalid"] += 1
                return None
            if ed_raw:
                ed_val = safe_int(ed_raw, 0, 1, 65536)
                if ed_val:
                    transport["max_early_data"] = ed_val
                    transport["early_data_header_name"] = eh_raw or "Sec-WebSocket-Protocol"
        ws_host = q.get("host", "").strip()
        if ws_host:
            if _CTRL_RE.search(ws_host):
                stats["skipped_invalid"] += 1
                return None
            transport["headers"] = {"Host": ws_host}
        outbound["transport"] = transport
    elif net_type not in {"tcp", ""}:
        stats["skipped_unsupported"] += 1
        return None

    return outbound


def parse_hysteria2_uri(
    uri: str, allow_insecure: bool, stats: Dict[str, int]
) -> Optional[Dict[str, Any]]:
    common = _parse_uri_common(uri, stats, allow_port_range=True)
    if common is None:
        return None
    parsed, host, port, server_ports, q = common

    password = urllib.parse.unquote(parsed.username or "").strip()
    if parsed.password:
        password = f"{password}:{urllib.parse.unquote(parsed.password)}"
    if not password or _CTRL_RE.search(password):
        stats["skipped_invalid"] += 1
        return None

    sni = (q.get("sni") or host).strip()
    obfs_type = q.get("obfs", "").strip().lower()
    obfs_pass = q.get("obfs-password", "").strip()
    if _CTRL_RE.search(sni) or _CTRL_RE.search(obfs_pass):
        stats["skipped_invalid"] += 1
        return None
    if obfs_type and (obfs_type != "salamander" or not obfs_pass):
        stats["skipped_invalid"] += 1
        return None

    # Never downgrade pinned pinSHA256 to insecure:true even when allow_insecure=True.
    pin_sha256 = q.get("pinsha256", "").strip()
    if pin_sha256:
        stats["skipped_insecure"] += 1
        return None

    insecure_flag = is_truthy(q.get("insecure")) or is_truthy(q.get("allowinsecure"))
    if insecure_flag and not allow_insecure:
        stats["skipped_insecure"] += 1
        return None

    if q.get("mport"):
        mp_first, mp_ranges = _parse_port_ranges(q["mport"])
        if mp_first is None:
            stats["skipped_invalid"] += 1
            return None
        port, server_ports = mp_first, mp_ranges

    tls_cfg: Dict[str, Any] = {"enabled": True, "server_name": sni}
    if not _apply_alpn_and_insecure(tls_cfg, q.get("alpn", "").strip(), insecure_flag, allow_insecure):
        stats["skipped_invalid"] += 1
        return None

    outbound: Dict[str, Any] = {
        "type": "hysteria2",
        "tag": sanitize_tag(parsed.fragment, f"hy2-{host}-{port}"),
        "server": host,
        "password": password,
        "domain_resolver": "dns-direct",
        "tls": tls_cfg,
    }
    if server_ports:
        outbound["server_ports"] = server_ports
    else:
        outbound["server_port"] = port
    if obfs_type:
        outbound["obfs"] = {"type": obfs_type, "password": obfs_pass}
    return outbound


def _normalize_protocol_order(protocol_order: Optional[List[str]]) -> List[str]:
    norm: List[str] = []
    for raw in protocol_order or ["vless", "hysteria2"]:
        p = raw.strip().lower()
        if p == "hy2":
            p = "hysteria2"
        if p and p not in norm:
            norm.append(p)
    return norm or ["vless", "hysteria2"]


def _select_balanced_nodes(
    parsed_nodes: List[Dict[str, Any]],
    protocol_order: List[str],
    max_nodes: int,
) -> List[Dict[str, Any]]:
    cap = max(1, max_nodes)
    order = _normalize_protocol_order(protocol_order)

    buckets: Dict[str, List[Dict[str, Any]]] = {p: [] for p in order}
    other: List[Dict[str, Any]] = []
    for node in parsed_nodes:
        buckets.get(node["type"], other).append(node)

    prio_key = lambda n: 1 if is_low_priority_tag(n["tag"]) else 0
    for lst in (*buckets.values(), other):
        lst.sort(key=prio_key)

    present = [p for p in order if buckets[p]]
    if not present:
        return other[:cap]
    if len(present) == 1 or cap < 3:
        return ([n for p in present for n in buckets[p]] + other)[:cap]

    primary, secondaries = present[0], present[1:]
    sec_budget = max(1, int(cap * 0.30))
    sec_cursors = {p: 0 for p in secondaries}
    sec_selected: List[Dict[str, Any]] = []
    while len(sec_selected) < sec_budget:
        progressed = False
        for p in secondaries:
            if len(sec_selected) >= sec_budget:
                break
            idx = sec_cursors[p]
            if idx < len(buckets[p]):
                sec_selected.append(buckets[p][idx])
                sec_cursors[p] = idx + 1
                progressed = True
        if not progressed:
            break

    prim_selected = buckets[primary][: cap - len(sec_selected)]
    selected = prim_selected + sec_selected
    if len(selected) < cap:
        leftovers = buckets[primary][len(prim_selected) :]
        for p in secondaries:
            leftovers.extend(buckets[p][sec_cursors[p] :])
        leftovers.extend(other)
        selected.extend(leftovers[: cap - len(selected)])
    return selected[:cap]


def _assign_unique_tags(nodes: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    used_tags = set(_RESERVED_TAGS)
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
    assign_tags: bool = True,
) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    stats: Dict[str, int] = {
        "total_uris": len(uris),
        "parsed": 0,
        "skipped_insecure": 0,
        "skipped_ssrf": 0,
        "skipped_invalid": 0,
        "skipped_unsupported": 0,
        "skipped_filtered": 0,
        "skipped_duplicate": 0,
        "selected": 0,
    }
    try:
        inc_re = re.compile(node_filter, re.IGNORECASE) if node_filter.strip() else None
    except re.error as exc:
        raise ValueError(f"Invalid VPN_NODE_FILTER regex: {exc}") from exc
    try:
        exc_re = re.compile(node_exclude, re.IGNORECASE) if node_exclude.strip() else None
    except re.error as exc:
        raise ValueError(f"Invalid VPN_NODE_EXCLUDE regex: {exc}") from exc

    seen_keys = set()
    parsed_nodes: List[Dict[str, Any]] = []
    for uri in uris:
        scheme = uri.split("://", 1)[0].strip().lower()
        if scheme == "vless":
            node = parse_vless_uri(uri, allow_insecure, stats)
        elif scheme in {"hysteria2", "hy2"}:
            node = parse_hysteria2_uri(uri, allow_insecure, stats)
        else:
            stats["skipped_unsupported"] += 1
            continue
        if node is None:
            continue

        stats["parsed"] += 1
        tag = node["tag"]
        if (inc_re and not inc_re.search(tag)) or (exc_re and exc_re.search(tag)):
            stats["skipped_filtered"] += 1
            continue

        tls_cfg = node.get("tls") or {}
        reality_cfg = tls_cfg.get("reality") or {}
        transport = node.get("transport") or {}
        ws_headers = transport.get("headers") or {}
        dedup_key = (
            node["type"],
            node["server"].lower(),
            node.get("server_port", 0),
            tuple(node.get("server_ports") or ()),
            node.get("uuid") or node.get("password") or "",
            tls_cfg.get("server_name", ""),
            "reality" if reality_cfg else ("tls" if tls_cfg else "none"),
            reality_cfg.get("public_key", ""),
            reality_cfg.get("short_id", ""),
            node.get("flow", ""),
            transport.get("service_name", ""),
            transport.get("path", ""),
            ws_headers.get("Host", ""),
            (node.get("obfs") or {}).get("password", ""),
        )
        if dedup_key in seen_keys:
            stats["skipped_duplicate"] += 1
            continue
        seen_keys.add(dedup_key)
        parsed_nodes.append(node)

    capped = _select_balanced_nodes(parsed_nodes, _normalize_protocol_order(protocol_order), max_nodes=max(1, max_nodes))
    if assign_tags:
        _assign_unique_tags(capped)
    stats["selected"] = len(capped)
    return capped, stats


def _dial_tcp(
    targets: List[Tuple[int, int, int, Any]],
    timeout: float,
    fwmark: Optional[int] = None,
    source_address: Optional[Tuple[str, int]] = None,
) -> socket.socket:
    """Connect sequentially across resolved targets within a shared timeout deadline."""
    deadline = time.monotonic() + max(0.2, float(timeout))
    last_err: Optional[OSError] = None
    for family, socktype, proto, sockaddr in targets:
        rem = deadline - time.monotonic()
        if rem <= 0:
            last_err = TimeoutError("Connection timed out")
            break
        sock = socket.socket(family, socktype, proto)
        try:
            sock.settimeout(rem)
            if fwmark is not None:
                sock.setsockopt(socket.SOL_SOCKET, SO_MARK, fwmark)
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
    raise OSError("No reachable targets")


def _read_http_headers(
    sock: socket.socket,
    max_bytes: int = MAX_HTTP_HDR_BYTES,
    deadline: Optional[float] = None,
) -> bytes:
    """Read HTTP response headers one byte at a time within a shared monotonic deadline."""
    buf = bytearray()
    while not buf.endswith(b"\r\n\r\n"):
        if deadline is not None:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("Timed out while reading HTTP headers")
            sock.settimeout(rem)
        ch = sock.recv(1)
        if not ch:
            raise OSError("Connection closed while reading HTTP headers")
        buf.extend(ch)
        if len(buf) > max_bytes:
            raise OSError("HTTP response headers exceeded size limit")
    return bytes(buf)


def _read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("Unexpected EOF")
        buf.extend(chunk)
    return bytes(buf)


def _encode_dns_query(hostname: str, txid: int = 0) -> bytes:
    ascii_host = _normalize_query_host(hostname)
    if ascii_host is None:
        raise ValueError(f"Invalid DNS hostname: {hostname!r}")
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in ascii_host.split("."))
    return header + labels + b"\x00" + struct.pack("!HH", 1, 1)


def _skip_dns_name(packet: bytes, offset: int) -> int:
    n = len(packet)
    while offset < n:
        length = packet[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            return offset + 2 if offset + 2 <= n else n
        if (length & 0xC0) != 0:
            return n
        offset += 1 + length
    return n


def _parse_dns_a_response(packet: bytes, expected_txid: int = 0) -> List[str]:
    if len(packet) < 12:
        return []
    txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    # Reject non-matching txid, non-response, TC=1 truncated, or non-NOERROR responses.
    if txid != expected_txid or not (flags & 0x8000) or (flags & 0x0200) or (flags & 0x0F) != 0:
        return []
    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(packet, offset) + 4
        if offset > len(packet):
            return []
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
            ip_str = str(ipaddress.IPv4Address(packet[offset : offset + 4]))
            if is_ssrf_host(ip_str):
                return []
            ips.append(ip_str)
        offset += rdlength
    return sorted(set(ips))


def _doh_query_ipv4(ascii_host: str, server: str, timeout: float, fwmark: Optional[int]) -> List[str]:
    query = _encode_dns_query(ascii_host, txid=0)
    b64q = base64.urlsafe_b64encode(query).rstrip(b"=").decode("ascii")
    raw_sock = _dial_tcp([(socket.AF_INET, socket.SOCK_STREAM, 0, (server, 443))], timeout=timeout, fwmark=fwmark)
    tls_sock: Optional[ssl.SSLSocket] = None
    resp: Optional[http.client.HTTPResponse] = None
    try:
        tls_sock = ssl.create_default_context().wrap_socket(raw_sock, server_hostname=server)
        tls_sock.settimeout(timeout)
        req = (
            f"GET /dns-query?dns={b64q} HTTP/1.1\r\n"
            f"Host: {server}\r\n"
            "Accept: application/dns-message\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        tls_sock.sendall(req)
        resp = http.client.HTTPResponse(tls_sock)
        resp.begin()
        if resp.status != 200:
            return []
        body = resp.read(MAX_DOH_BODY_BYTES + 1)
        if len(body) > MAX_DOH_BODY_BYTES:
            return []
        return _parse_dns_a_response(body, expected_txid=0)
    finally:
        if resp is not None:
            try:
                resp.close()
            except OSError:
                pass
        sock_to_close = tls_sock if tls_sock is not None else raw_sock
        try:
            sock_to_close.close()
        except OSError:
            pass


def _resolve_ipv4_marked(
    host: str,
    dns_servers: Tuple[str, ...] = _DOH_SERVERS,
    timeout: float = 2.5,
    fwmark: int = DEFAULT_FWMARK,
    cache: Optional[Dict[str, List[str]]] = None,
    cache_lock: Optional[threading.Lock] = None,
) -> List[str]:
    """Resolve public IPv4 addresses via SO_MARK DoH-over-TLS to literal IPs (zero plaintext UDP:53)."""
    cleaned = (host or "").strip().strip("[]").rstrip(".")
    if is_ssrf_host(cleaned):
        return []
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        return [str(ip_obj)] if isinstance(ip_obj, ipaddress.IPv4Address) else []
    except ValueError:
        pass

    ascii_host = _normalize_query_host(cleaned)
    if ascii_host is None:
        return []

    if cache is not None:
        with cache_lock if cache_lock else contextlib.nullcontext():
            if ascii_host in cache:
                return list(cache[ascii_host])

    resolved: List[str] = []
    for server in dns_servers:
        try:
            ips = _doh_query_ipv4(ascii_host, server, timeout=timeout, fwmark=fwmark)
            if ips:
                resolved = ips
                break
        except (OSError, ssl.SSLError, ValueError, http.client.HTTPException):
            continue

    if resolved and cache is not None:
        with cache_lock if cache_lock else contextlib.nullcontext():
            cache[ascii_host] = list(resolved)
    return resolved


def _is_docker_bridge_name(iface: str) -> bool:
    if iface == "br-lan":
        return False
    return iface == "docker0" or iface.startswith(_DOCKER_BRIDGE_PREFIXES)


def inspect_host_interfaces(
    ip_addr_output: Optional[str] = None,
    tun_iface: str = DEFAULT_TUN_IFACE,
) -> Dict[str, Any]:
    """Inspect active Linux host IPv4 interfaces for TUN collision avoidance, Docker/VM bridges, and UP foreign VPNs."""
    info: Dict[str, Any] = {"all_networks": [], "docker_bridges": [], "foreign_vpns": []}
    raw = ip_addr_output
    if raw is None:
        try:
            res = subprocess.run(["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True, timeout=3)
            raw = res.stdout if res.returncode == 0 else ""
        except Exception:
            raw = ""

    up_ifaces: Optional[set] = None
    if ip_addr_output is None:
        try:
            lres = subprocess.run(["ip", "-o", "link", "show", "up"], capture_output=True, text=True, timeout=3)
            if lres.returncode == 0:
                up_ifaces = set()
                for line in lres.stdout.splitlines():
                    parts = line.split(":", 2)
                    if len(parts) >= 2:
                        up_ifaces.add(parts[1].strip().split("@")[0])
        except Exception:
            up_ifaces = None

    seen_foreign = set()
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        iface = parts[1].split("@")[0]
        if iface in {"lo", tun_iface}:
            continue
        try:
            net = ipaddress.ip_network(parts[parts.index("inet") + 1], strict=False)
            if isinstance(net, ipaddress.IPv4Network):
                info["all_networks"].append(net)
                if _is_docker_bridge_name(iface):
                    info["docker_bridges"].append((iface, str(net)))
        except (ValueError, IndexError):
            pass
        is_up = (iface in up_ifaces) if up_ifaces is not None else (",UP," in line or "<UP," in line or ",UP>" in line or "state UP" in line)
        if is_up and iface.startswith(_FOREIGN_VPN_PREFIXES) and iface not in seen_foreign:
            seen_foreign.add(iface)
            info["foreign_vpns"].append(iface)
    return info


def tun_cidr_overlaps(cidr: str, existing_nets: List[ipaddress.IPv4Network]) -> bool:
    try:
        tun_net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return True
    return isinstance(tun_net, ipaddress.IPv4Network) and any(tun_net.overlaps(net) for net in existing_nets)


def pick_safe_tun_address(
    preferred: str = DEFAULT_TUN_ADDRESS,
    existing_nets: Optional[List[ipaddress.IPv4Network]] = None,
) -> str:
    nets = inspect_host_interfaces()["all_networks"] if existing_nets is None else existing_nets
    for cand in (preferred, *FALLBACK_TUN_ADDRESSES):
        if cand and not tun_cidr_overlaps(cand, nets):
            return cand
    return DEFAULT_TUN_ADDRESS


def _normalize_ipv6_mode(raw: Optional[str]) -> str:
    mode = (raw or DEFAULT_IPV6_MODE).strip().lower()
    if mode not in VALID_IPV6_MODES:
        log(f"Warning: unknown VPN_IPV6_MODE '{mode}'; defaulting to '{DEFAULT_IPV6_MODE}'")
        return DEFAULT_IPV6_MODE
    return mode


def _normalize_urltest_interval(raw: Optional[str]) -> str:
    val = (raw or DEFAULT_URLTEST_INTERVAL).strip().lower()
    return val if _VALID_DURATION_RE.match(val) else DEFAULT_URLTEST_INTERVAL


def compute_route_exclude_addresses(
    allow_lan: bool = True,
    docker_mode: str = "auto",
    coexist_vpn: str = "safe",
    host_info: Optional[Dict[str, Any]] = None,
    lan_allow_cidrs: Optional[str] = None,
    ipv6_mode: str = DEFAULT_IPV6_MODE,
) -> List[str]:
    """Build tun-in.route_exclude_address (loopback + LAN/custom + Docker/VM + Tailscale, never metadata CIDRs)."""
    info = inspect_host_interfaces() if host_info is None else host_info
    v6_mode = _normalize_ipv6_mode(ipv6_mode)
    excludes: List[str] = list(LOOPBACK_EXCLUDE_CIDRS)
    existing_v4: List[ipaddress.IPv4Network] = [n for n in _LOOPBACK_NETS if isinstance(n, ipaddress.IPv4Network)]

    if allow_lan:
        raw_custom = (lan_allow_cidrs or "").strip()
        if raw_custom:
            custom_nets, bad = _parse_cidr_list(raw_custom)
            if bad:
                log(f"Warning: ignoring invalid/disallowed VPN_LAN_ALLOW_CIDRS entries: {', '.join(bad)}")
            for net in custom_nets:
                excludes.append(str(net))
                if isinstance(net, ipaddress.IPv4Network):
                    existing_v4.append(net)
        else:
            lan_cidrs = LAN_EXCLUDE_CIDRS if v6_mode == "tunnel" else LAN_EXCLUDE_CIDRS_V4_BLOCK
            for raw_net in lan_cidrs:
                for safe_net in _subtract_metadata_cidrs(ipaddress.ip_network(raw_net, strict=False)):
                    excludes.append(str(safe_net))
                    if isinstance(safe_net, ipaddress.IPv4Network):
                        existing_v4.append(safe_net)

    if (docker_mode or "auto").strip().lower() != "off":
        for _iface, cidr in info.get("docker_bridges") or []:
            try:
                bnet = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            if not isinstance(bnet, ipaddress.IPv4Network):
                continue
            for safe_net in _subtract_metadata_cidrs(bnet):
                if isinstance(safe_net, ipaddress.IPv4Network) and not any(
                    safe_net.subnet_of(parent) for parent in existing_v4
                ):
                    excludes.append(str(safe_net))
                    existing_v4.append(safe_net)

    if (coexist_vpn or "safe").strip().lower() == "safe":
        if any(str(f).startswith("tailscale") for f in (info.get("foreign_vpns") or [])):
            for ts_cidr in (TAILSCALE_CGNAT_CIDR, TAILSCALE_IPV6_CIDR):
                for safe_ts in _subtract_metadata_cidrs(ipaddress.ip_network(ts_cidr, strict=False)):
                    excludes.append(str(safe_ts))

    return list(dict.fromkeys(excludes))


def _merge_excludes(
    computed: List[str],
    previous: Iterable[str],
    host_info: Dict[str, Any],
) -> List[str]:
    """Keep computed excludes plus validated private/non-metadata/non-Docker user excludes."""
    merged = list(computed)
    docker_nets = []
    for _iface, cidr in host_info.get("docker_bridges") or []:
        try:
            docker_nets.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            pass
    for entry in previous:
        try:
            net = ipaddress.ip_network(str(entry).strip(), strict=False)
        except ValueError:
            continue
        if not _is_allowed_lan_cidr(net):
            continue
        if any(isinstance(net, type(m)) and net.subnet_of(m) for m in (*_MANAGED_EXCLUDE_NETS, *docker_nets)):
            continue
        for safe_net in _subtract_metadata_cidrs(net):
            merged.append(str(safe_net))
    return list(dict.fromkeys(merged))


def parse_upstream_proxy(raw_url: str) -> Optional[Dict[str, Any]]:
    """Parse optional VPN_UPSTREAM_PROXY (http:// or socks5://) into a sing-box outbound."""
    raw = (raw_url or "").strip()
    if not raw:
        return None
    redacted = redact_url(raw)
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        raise ValueError(f"Invalid VPN_UPSTREAM_PROXY URL: {redacted}")
    scheme = (parsed.scheme or "").lower()
    if scheme in {"socks", "socks5", "socks5h"}:
        ob_type, default_port = "socks", 1080
    elif scheme == "http":
        ob_type, default_port = "http", 8080
    else:
        raise ValueError(f"Unsupported VPN_UPSTREAM_PROXY scheme: {scheme!r} (use http:// or socks5://)")

    host = (parsed.hostname or "").strip()
    try:
        port = default_port if parsed.port is None else parsed.port
    except ValueError:
        raise ValueError(f"Invalid VPN_UPSTREAM_PROXY port: {redacted}")
    if not host or _CTRL_RE.search(host) or not (1 <= port <= 65535):
        raise ValueError(f"Invalid VPN_UPSTREAM_PROXY address: {redacted}")

    ob: Dict[str, Any] = {
        "type": ob_type,
        "tag": "upstream-proxy",
        "server": host,
        "server_port": port,
        "routing_mark": DEFAULT_FWMARK,
    }
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ob["domain_resolver"] = "dns-direct"
    if parsed.username:
        username = urllib.parse.unquote(parsed.username)
        if _CTRL_RE.search(username):
            raise ValueError(f"Invalid control character in VPN_UPSTREAM_PROXY credentials: {redacted}")
        ob["username"] = username
    if parsed.password:
        password = urllib.parse.unquote(parsed.password)
        if _CTRL_RE.search(password):
            raise ValueError(f"Invalid control character in VPN_UPSTREAM_PROXY credentials: {redacted}")
        ob["password"] = password
    return ob


def _probe_single_node(
    node: Dict[str, Any],
    timeout: float = 1.5,
    fwmark: int = DEFAULT_FWMARK,
    dns_cache: Optional[Dict[str, List[str]]] = None,
    dns_lock: Optional[threading.Lock] = None,
) -> Tuple[bool, float]:
    host = node["server"]
    if is_ssrf_host(host):
        return False, 9999.0
    port = int(node.get("server_port") or 0)
    if not port and node.get("server_ports"):
        first_p, _ = _parse_port_ranges(node["server_ports"][0])
        port = first_p or 443

    target_ips = _resolve_ipv4_marked(
        host, timeout=min(timeout, 2.0), fwmark=fwmark, cache=dns_cache, cache_lock=dns_lock
    )
    if not target_ips or any(is_ssrf_host(ip_s) for ip_s in target_ips):
        return False, 9999.0

    # Hysteria2 uses QUIC/UDP: check DNS only and return neutral 0.0ms so DNS time never biases TCP RTT.
    if node["type"] == "hysteria2":
        return True, 0.0

    targets = [(socket.AF_INET, socket.SOCK_STREAM, 0, (ip_s, port)) for ip_s in target_ips[:2]]
    t0 = time.monotonic()
    try:
        sock = _dial_tcp(targets, timeout=timeout, fwmark=fwmark)
        sock.close()
        return True, (time.monotonic() - t0) * 1000.0
    except OSError:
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

    probe_pool = candidates[: min(len(candidates), max(max_nodes * 4, 120), MAX_PROBE_POOL)]
    dns_cache: Dict[str, List[str]] = {}
    dns_lock = threading.Lock()
    results: List[Tuple[int, Dict[str, Any], float]] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(max_workers, len(probe_pool))) as pool:
        future_map = {
            pool.submit(_probe_single_node, node, timeout, DEFAULT_FWMARK, dns_cache, dns_lock): idx
            for idx, node in enumerate(probe_pool)
        }
        for fut in concurrent.futures.as_completed(future_map):
            idx = future_map[fut]
            try:
                ok, rtt_ms = fut.result()
                if ok:
                    results.append((idx, probe_pool[idx], rtt_ms))
            except Exception:
                continue

    if not results:
        safe_fallback_pool = [n for n in candidates if not is_ssrf_host(str(n.get("server") or ""))]
        if not safe_fallback_pool:
            return [], len(probe_pool), 0
        fallback = _select_balanced_nodes(safe_fallback_pool, protocol_order, max_nodes=max_nodes)
        return _assign_unique_tags(fallback), len(probe_pool), 0

    results.sort(key=lambda item: (1 if is_low_priority_tag(item[1]["tag"]) else 0, item[2], item[0]))
    selected = _select_balanced_nodes([item[1] for item in results], protocol_order, max_nodes=max_nodes)
    _assign_unique_tags(selected)
    return selected, len(probe_pool), len(results)


def _normalize_domain_entry(raw: str) -> Tuple[Optional[str], bool]:
    token = (raw or "").strip().lower()
    if not token:
        return None, False
    is_exact = token.startswith("=")
    if is_exact:
        token = token[1:].strip()
    elif token.startswith("*."):
        token = token[2:].strip()
    elif token.startswith("."):
        token = token[1:].strip()
    token = token.rstrip(".")
    if not token or "*" in token or "/" in token or ":" in token or is_ssrf_host(token):
        return None, False
    try:
        ipaddress.ip_address(token)
        return None, False
    except ValueError:
        pass
    norm = _normalize_query_host(token)
    if norm is None:
        return None, False
    return (norm, is_exact) if _VALID_DOMAIN_RE.match(norm) else (None, False)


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
        elif is_exact:
            exact_set.add(dom)
        else:
            suffix_set.add(dom)

    for extra in extra_exact_domains or []:
        dom, _ = _normalize_domain_entry(f"={extra}")
        if dom:
            exact_set.add(dom)

    exact_domains = sorted(d for d in exact_set if not any(d == s or d.endswith("." + s) for s in suffix_set))
    suffix_domains = sorted(suffix_set)
    presets_label = ",".join(chosen_presets) if chosen_presets else "none"
    return {
        "policy": "allowlist",
        "presets": chosen_presets,
        "exact_domains": exact_domains,
        "suffix_domains": suffix_domains,
        "invalid_entries": invalid_entries,
        "summary": f"allowlist (presets={presets_label}, domains={len(exact_domains) + len(suffix_domains)})",
    }


def _build_route_rules(
    policy_info: Dict[str, Any],
    allow_lan: bool = True,
    lan_allow_cidrs: Optional[str] = None,
    has_dns_in: bool = True,
    ipv6_mode: str = DEFAULT_IPV6_MODE,
) -> List[Dict[str, Any]]:
    v6_mode = _normalize_ipv6_mode(ipv6_mode)
    rules: List[Dict[str, Any]] = []
    if has_dns_in:
        rules.append({"inbound": "dns-in", "action": "hijack-dns"})
    rules.extend(
        [
            {"action": "sniff"},
            {"protocol": "dns", "action": "hijack-dns"},
            {"ip_cidr": list(METADATA_CIDRS), "action": "reject"},
        ]
    )
    if v6_mode == "block":
        rules.append({"ip_version": 6, "action": "reject"})
    if allow_lan:
        raw_custom = (lan_allow_cidrs or "").strip()
        if raw_custom:
            custom_nets, bad = _parse_cidr_list(raw_custom)
            if bad:
                log(f"Warning: ignoring invalid/disallowed VPN_LAN_ALLOW_CIDRS entries in route rules: {', '.join(bad)}")
            if custom_nets:
                rules.append({"ip_cidr": [str(n) for n in custom_nets], "outbound": "direct"})
            rules.append({"ip_is_private": True, "action": "reject"})
        else:
            rules.append({"ip_is_private": True, "outbound": "direct"})
    else:
        rules.append({"ip_is_private": True, "action": "reject"})

    if policy_info.get("policy") == "allowlist":
        exact_domains = list(policy_info.get("exact_domains") or [])
        suffix_domains = list(policy_info.get("suffix_domains") or [])
        if exact_domains:
            rules.append({"domain": exact_domains, "outbound": "proxy-select"})
        if suffix_domains:
            rules.append({"domain_suffix": suffix_domains, "outbound": "proxy-select"})
        # Reject all non-allowlisted protocols including ICMP.
        rules.append({"action": "reject"})
    return rules


def apply_agent_policy_rules(
    cfg: Dict[str, Any],
    policy_info: Dict[str, Any],
    allow_lan: bool = True,
    lan_allow_cidrs: Optional[str] = None,
    ipv6_mode: str = DEFAULT_IPV6_MODE,
) -> None:
    invalid_entries = list(policy_info.get("invalid_entries") or [])
    if invalid_entries:
        log(f"Warning: ignoring invalid VPN_AGENT_POLICY entries: {', '.join(invalid_entries)}")

    has_dns_in = any(
        isinstance(ib, dict) and ib.get("tag") == "dns-in" for ib in (cfg.get("inbounds") or [])
    )
    cfg.setdefault("route", {})["rules"] = _build_route_rules(
        policy_info,
        allow_lan=allow_lan,
        lan_allow_cidrs=lan_allow_cidrs,
        has_dns_in=has_dns_in,
        ipv6_mode=ipv6_mode,
    )

    dns = cfg.setdefault("dns", {})
    servers = dns.get("servers")
    if not isinstance(servers, list) or not any(
        isinstance(s, dict) and s.get("tag") == "dns-remote" for s in servers
    ):
        existing_tags = {s.get("tag") for s in (servers or []) if isinstance(s, dict)}
        merged_servers = [s for s in _default_dns_servers() if s["tag"] not in existing_tags]
        if isinstance(servers, list):
            merged_servers.extend(servers)
        dns["servers"] = merged_servers

    if policy_info.get("policy") == "allowlist":
        dns_rules: List[Dict[str, Any]] = []
        exact_domains = list(policy_info.get("exact_domains") or [])
        suffix_domains = list(policy_info.get("suffix_domains") or [])
        if exact_domains:
            dns_rules.append({"domain": exact_domains, "server": "dns-remote"})
        if suffix_domains:
            dns_rules.append({"domain_suffix": suffix_domains, "server": "dns-remote"})
        dns_rules.append({"action": "reject"})
        dns["rules"] = dns_rules
    else:
        dns.pop("rules", None)


def _fsync_dir(dir_path: str) -> None:
    try:
        dfd = os.open(dir_path, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def _atomic_write_text(path: str, content: str, mode: int = 0o600) -> None:
    dir_path = os.path.dirname(path) or "."
    os.makedirs(dir_path, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp-", dir=dir_path)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
        _fsync_dir(dir_path)
    except Exception:
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        raise


def write_policy_state(policy_info: Dict[str, Any]) -> None:
    try:
        _atomic_write_text(
            os.path.join(RUN_VPN_DIR, "policy"),
            policy_info.get("summary", "open") + "\n",
            mode=0o644,
        )
    except OSError:
        pass


def _default_dns_servers() -> List[Dict[str, Any]]:
    return [
        {"tag": "dns-remote", "type": "https", "server": "1.1.1.1", "server_port": 443, "path": "/dns-query", "detour": "proxy-select"},
        {"tag": "dns-direct", "type": "https", "server": "1.1.1.1", "server_port": 443, "path": "/dns-query", "detour": "direct"},
    ]


def _make_tun_inbound(tun_iface: str, tun_address: str, mtu: int, tun_stack: str, route_excludes: List[str]) -> Dict[str, Any]:
    tun_ib: Dict[str, Any] = {
        "type": "tun",
        "tag": "tun-in",
        "interface_name": tun_iface or DEFAULT_TUN_IFACE,
        "address": [tun_address],
        "mtu": max(1200, min(1500, int(mtu))),
        "auto_route": True,
        "strict_route": True,
        "stack": tun_stack if tun_stack in VALID_TUN_STACKS else DEFAULT_TUN_STACK,
    }
    if route_excludes:
        tun_ib["route_exclude_address"] = list(route_excludes)
    return tun_ib


def _find_outbound(cfg: Dict[str, Any], tag: str) -> Optional[Dict[str, Any]]:
    for ob in cfg.get("outbounds") or []:
        if isinstance(ob, dict) and ob.get("tag") == tag:
            return ob
    return None


def _sync_runtime_fields(
    cfg: Dict[str, Any],
    *,
    clash_secret: str,
    cache_path: Optional[str],
    tun_iface: str,
    tun_address: str,
    tun_stack: str,
    mtu: int,
    proxy_only: bool,
    route_excludes: List[str],
    host_info: Dict[str, Any],
    clash_port: int,
    mixed_port: int,
    dns_listen_port: int,
    policy_info: Dict[str, Any],
    allow_lan: bool,
    lan_allow_cidrs: Optional[str],
    force_tun_replace: bool = False,
    ipv6_mode: str = DEFAULT_IPV6_MODE,
    urltest_interval: str = DEFAULT_URLTEST_INTERVAL,
) -> Tuple[bool, List[str]]:
    """Apply runtime topology, ports, security policy, and sing-box 1.12 hardening consistently."""
    before = json.dumps(cfg, sort_keys=True)
    reasons: List[str] = []
    existing_nets = host_info.get("all_networks") or []
    safe_mtu = max(1200, min(1500, int(mtu)))
    safe_stack = (tun_stack or DEFAULT_TUN_STACK).strip().lower()
    if safe_stack not in VALID_TUN_STACKS:
        safe_stack = DEFAULT_TUN_STACK
    v6_mode = _normalize_ipv6_mode(ipv6_mode)
    safe_urltest_interval = _normalize_urltest_interval(urltest_interval)
    safe_dns_port = safe_port(str(dns_listen_port), 1053)
    safe_mixed_port = safe_port(str(mixed_port), 2080)
    safe_clash_port = safe_port(str(clash_port), 9090)

    raw_inbounds = cfg.get("inbounds")
    inbounds = [ib for ib in raw_inbounds if isinstance(ib, dict)] if isinstance(raw_inbounds, list) else []
    kept: List[Dict[str, Any]] = []
    has_tun = has_mixed = has_dns_in = False

    for ib in inbounds:
        ib.pop("sniff", None)
        tag = ib.get("tag")
        if ib.get("type") == "tun":
            if proxy_only:
                reasons.append("tun_in_removed(proxy)")
                continue
            has_tun = True
            # Migrate legacy inet4_address / inet6_address into unified address array.
            legacy_addrs: List[str] = []
            for lk in ("inet4_address", "inet6_address"):
                lv = ib.pop(lk, None)
                if isinstance(lv, list):
                    legacy_addrs.extend(str(x) for x in lv if x)
                elif isinstance(lv, str) and lv.strip():
                    legacy_addrs.append(lv.strip())
                if lv is not None:
                    reasons.append(f"migrated_{lk}")
            cur_addrs = list(ib.get("address") or []) + legacy_addrs
            v4_addrs = [str(a) for a in cur_addrs if ":" not in str(a)]
            v6_addrs = [str(a) for a in cur_addrs if ":" in str(a)] if v6_mode == "tunnel" else []
            if force_tun_replace or not v4_addrs or any(tun_cidr_overlaps(a, existing_nets) for a in v4_addrs):
                new_addrs = [tun_address, *v6_addrs]
                if ib.get("address") != new_addrs:
                    reasons.append(f"tun_cidr->{tun_address}")
                ib["address"] = new_addrs
            else:
                new_addrs = [*v4_addrs, *v6_addrs]
                if ib.get("address") != new_addrs:
                    ib["address"] = new_addrs
                    reasons.append("tun_address_normalized")
            if ib.get("auto_route") is not True:
                ib["auto_route"] = True
                reasons.append("auto_route->true")
            if ib.get("strict_route") is not True:
                ib["strict_route"] = True
                reasons.append("strict_route->true")
            for key, val in (("interface_name", tun_iface), ("mtu", safe_mtu), ("stack", safe_stack)):
                if val and ib.get(key) != val:
                    ib[key] = val
                    reasons.append(f"{key}->{val}")
            merged_ex = _merge_excludes(route_excludes, ib.get("route_exclude_address") or [], host_info)
            if ib.get("route_exclude_address") != merged_ex:
                ib["route_exclude_address"] = merged_ex
                reasons.append(f"route_excludes={len(merged_ex)}")
            kept.append(ib)
        elif tag in {"mixed-in", "dns-in"}:
            target_port = safe_mixed_port if tag == "mixed-in" else safe_dns_port
            if tag == "mixed-in":
                has_mixed = True
            else:
                has_dns_in = True
            if ib.get("listen") != "127.0.0.1" or ib.get("listen_port") != target_port:
                reasons.append(f"{tag}_port->{target_port}")
            ib["listen"] = "127.0.0.1"
            ib["listen_port"] = target_port
            kept.append(ib)
        else:
            log(f"Warning: dropping unmanaged inbound '{tag or ib.get('type')}' during hardening")
            reasons.append(f"dropped_inbound:{tag or ib.get('type')}")

    if not proxy_only and not has_tun:
        kept.insert(0, _make_tun_inbound(tun_iface, tun_address, safe_mtu, safe_stack, route_excludes))
        reasons.append("tun_in_added")
    if not has_mixed:
        kept.append({"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": safe_mixed_port})
        reasons.append("mixed_in_added")
    if not has_dns_in:
        kept.append({"type": "direct", "tag": "dns-in", "listen": "127.0.0.1", "listen_port": safe_dns_port})
        reasons.append("dns_in_added")
    cfg["inbounds"] = kept

    raw_outbounds = [ob for ob in (cfg.get("outbounds") or []) if isinstance(ob, dict) and ob.get("tag")]
    outbounds: List[Dict[str, Any]] = []
    dropped_tags = set()
    direct_tags = {"direct"}
    non_proxy_types = {"selector", "urltest", "direct", "block", "dns"}

    for ob in raw_outbounds:
        ob_type = str(ob.get("type") or "").strip().lower()
        tag = str(ob.get("tag"))
        if ob_type == "direct":
            direct_tags.add(tag)
            if tag == "direct":
                ob["routing_mark"] = DEFAULT_FWMARK
            else:
                # Never stamp fwmark 0xff onto arbitrary user-defined direct outbounds.
                if "routing_mark" in ob:
                    ob.pop("routing_mark", None)
                    reasons.append(f"removed_routing_mark:{tag}")
        elif tag == "upstream-proxy":
            ob["routing_mark"] = DEFAULT_FWMARK
        elif ob_type not in non_proxy_types:
            server = str(ob.get("server") or "").strip()
            if server and is_ssrf_host(server):
                log(f"Warning: dropping SSRF proxy outbound '{tag}' ({server})")
                dropped_tags.add(tag)
                reasons.append(f"dropped_ssrf_outbound:{tag}")
                continue
        outbounds.append(ob)

    if not any(ob.get("tag") == "direct" and ob.get("type") == "direct" for ob in outbounds):
        outbounds.append({"type": "direct", "tag": "direct", "routing_mark": DEFAULT_FWMARK})
        reasons.append("direct_outbound_added")

    for ob in outbounds:
        tag = ob.get("tag")
        if tag == "proxy-select":
            members = [
                x
                for x in (ob.get("outbounds") or [])
                if x not in direct_tags and x not in dropped_tags
            ]
            if len(members) != len(ob.get("outbounds") or []):
                reasons.append("selector_direct_or_ssrf_removed")
            ob["outbounds"] = members
            if members:
                cur_def = ob.get("default")
                if cur_def in direct_tags or cur_def in dropped_tags or cur_def not in members:
                    ob["default"] = "auto-proxy" if "auto-proxy" in members else members[0]
                    reasons.append("selector_default_reset")
            else:
                ob.pop("default", None)
                reasons.append("selector_empty")
            ob["interrupt_exist_connections"] = True
        elif tag == "auto-proxy":
            members = [
                x
                for x in (ob.get("outbounds") or [])
                if x not in direct_tags and x not in dropped_tags
            ]
            if len(members) != len(ob.get("outbounds") or []):
                reasons.append("urltest_direct_or_ssrf_removed")
            ob["outbounds"] = members
            ob["interval"] = safe_urltest_interval
            ob["tolerance"] = 150
            ob["interrupt_exist_connections"] = True
    cfg["outbounds"] = outbounds

    dns = cfg.setdefault("dns", {})
    if not isinstance(dns.get("servers"), list) or not dns.get("servers"):
        dns["servers"] = _default_dns_servers()
    if dns.get("final") != "dns-remote":
        dns["final"] = "dns-remote"
        reasons.append("dns_final->dns-remote")
    dns["strategy"] = "ipv4_only" if v6_mode == "block" else "prefer_ipv4"
    dns["independent_cache"] = True

    route = cfg.setdefault("route", {})
    route["auto_detect_interface"] = True
    route["default_mark"] = DEFAULT_FWMARK
    route["default_domain_resolver"] = "dns-direct"
    if route.get("final") != "proxy-select":
        route["final"] = "proxy-select"
        reasons.append("route_final->proxy-select")
    apply_agent_policy_rules(
        cfg,
        policy_info,
        allow_lan=allow_lan,
        lan_allow_cidrs=lan_allow_cidrs,
        ipv6_mode=v6_mode,
    )

    exp = cfg.setdefault("experimental", {})
    if cache_path:
        exp["cache_file"] = {"enabled": True, "path": cache_path}
    expected_ctrl = f"127.0.0.1:{safe_clash_port}"
    clash = exp.setdefault("clash_api", {})
    if clash.get("secret") != clash_secret or clash.get("external_controller") != expected_ctrl:
        clash["secret"] = clash_secret
        clash["external_controller"] = expected_ctrl
        reasons.append("clash_api_sync")

    modified = json.dumps(cfg, sort_keys=True) != before
    if modified and not reasons:
        reasons.append("policy_or_schema_sync")
    return modified, reasons


def build_singbox_config(
    nodes: List[Dict[str, Any]],
    clash_secret: str,
    cache_path: str = "/var/lib/host-vpn/cache.db",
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
    policy_info: Optional[Dict[str, Any]] = None,
    allow_lan: bool = True,
    lan_allow_cidrs: Optional[str] = None,
    ipv6_mode: str = DEFAULT_IPV6_MODE,
    urltest_interval: str = DEFAULT_URLTEST_INTERVAL,
) -> Dict[str, Any]:
    """Build native Linux host sing-box 1.12 configuration preserving all D1-D6 invariants."""
    safe_nodes = [dict(n) for n in nodes if not is_ssrf_host(str(n.get("server") or ""))]
    if not safe_nodes:
        raise ValueError("Cannot build sing-box config with zero valid proxy nodes")

    v6_mode = _normalize_ipv6_mode(ipv6_mode)
    safe_interval = _normalize_urltest_interval(urltest_interval)
    node_outbounds: List[Dict[str, Any]] = safe_nodes
    upstream_ob = parse_upstream_proxy(upstream_proxy_url) if upstream_proxy_url.strip() else None
    if upstream_ob is not None:
        for n in node_outbounds:
            n["detour"] = "upstream-proxy"

    node_tags = [n["tag"] for n in node_outbounds]
    chosen_default = (
        default_node if (default_node and default_node != "direct" and default_node in node_tags) else "auto-proxy"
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
            "interval": safe_interval,
            "tolerance": 150,
            "idle_timeout": "30m",
            "interrupt_exist_connections": True,
        },
        *node_outbounds,
    ]
    if upstream_ob is not None:
        outbounds.append(upstream_ob)
    outbounds.append({"type": "direct", "tag": "direct", "routing_mark": DEFAULT_FWMARK})

    inbounds: List[Dict[str, Any]] = []
    if not proxy_only:
        excludes = (
            list(route_exclude_address)
            if route_exclude_address is not None
            else compute_route_exclude_addresses(allow_lan=allow_lan, ipv6_mode=v6_mode, host_info={"docker_bridges": [], "foreign_vpns": []})
        )
        inbounds.append(_make_tun_inbound(tun_iface, tun_address, mtu, tun_stack, excludes))
    inbounds.extend(
        [
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": safe_port(str(mixed_port), 2080)},
            {"type": "direct", "tag": "dns-in", "listen": "127.0.0.1", "listen_port": safe_port(str(dns_listen_port), 1053)},
        ]
    )

    cfg: Dict[str, Any] = {
        "log": {"level": "info", "timestamp": True},
        "dns": {
            "servers": _default_dns_servers(),
            "final": "dns-remote",
            "strategy": "ipv4_only" if v6_mode == "block" else "prefer_ipv4",
            "independent_cache": True,
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": True,
            "default_mark": DEFAULT_FWMARK,
            "default_domain_resolver": "dns-direct",
            "rules": [],
            "final": "proxy-select",
        },
        "experimental": {
            "cache_file": {"enabled": True, "path": cache_path},
            "clash_api": {"external_controller": f"127.0.0.1:{safe_port(str(clash_port), 9090)}", "secret": clash_secret},
        },
    }

    resolved_policy = policy_info or resolve_agent_policy(
        policy=agent_policy, presets_raw=allow_presets, custom_domains_raw=allow_domains, extra_exact_domains=extra_exact_domains
    )
    apply_agent_policy_rules(
        cfg,
        resolved_policy,
        allow_lan=allow_lan,
        lan_allow_cidrs=lan_allow_cidrs,
        ipv6_mode=v6_mode,
    )
    return cfg


def build_sfa_export_config(host_cfg: Dict[str, Any], ipv6_mode: str = DEFAULT_IPV6_MODE) -> Dict[str, Any]:
    """Produce an Android sing-box (SFA) copy without Linux fwmark, dns-in, clash_api, or host upstream-proxy."""
    v6_mode = _normalize_ipv6_mode(ipv6_mode)
    cfg = copy.deepcopy(host_cfg)
    cfg["inbounds"] = [
        {"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"], "auto_route": True, "strict_route": True, "stack": "gvisor"}
    ]
    cleaned_outbounds: List[Dict[str, Any]] = []
    for ob in cfg.get("outbounds") or []:
        if not isinstance(ob, dict) or ob.get("tag") == "upstream-proxy":
            continue
        ob.pop("routing_mark", None)
        if ob.get("detour") == "upstream-proxy":
            ob.pop("detour", None)
        cleaned_outbounds.append(ob)
    cfg["outbounds"] = cleaned_outbounds

    dns = cfg.setdefault("dns", {})
    if v6_mode == "block":
        dns["strategy"] = "ipv4_only"

    route = cfg.setdefault("route", {})
    route.pop("default_mark", None)
    route["final"] = "proxy-select"
    rules = [r for r in (route.get("rules") or []) if not (isinstance(r, dict) and r.get("inbound") == "dns-in")]
    if not any(isinstance(r, dict) and r.get("action") == "sniff" for r in rules):
        rules.insert(0, {"action": "sniff"})
    has_meta = any(
        isinstance(r, dict) and r.get("action") == "reject" and set(METADATA_CIDRS).issubset(set(r.get("ip_cidr") or []))
        for r in rules
    )
    if not has_meta:
        rules.insert(1, {"ip_cidr": list(METADATA_CIDRS), "action": "reject"})
    if v6_mode == "block" and not any(
        isinstance(r, dict) and r.get("ip_version") == 6 and r.get("action") == "reject" for r in rules
    ):
        rules.insert(2, {"ip_version": 6, "action": "reject"})
    route["rules"] = rules

    exp = cfg.get("experimental") or {}
    exp.pop("clash_api", None)
    if isinstance(exp.get("cache_file"), dict):
        exp["cache_file"] = {"enabled": True}
    return cfg


def harden_static_config(
    raw_cfg: Dict[str, Any],
    clash_secret: str,
    cache_path: str = "/var/lib/host-vpn/cache.db",
    tun_address: str = DEFAULT_TUN_ADDRESS,
    clash_port: int = 9090,
    dns_listen_port: int = 1053,
    route_exclude_address: Optional[List[str]] = None,
    agent_policy: str = "open",
    allow_presets: str = "ai,git,pkg",
    allow_domains: str = "",
    *,
    tun_iface: str = DEFAULT_TUN_IFACE,
    tun_stack: str = DEFAULT_TUN_STACK,
    mtu: int = 1280,
    proxy_only: bool = False,
    mixed_port: int = 2080,
    host_info: Optional[Dict[str, Any]] = None,
    policy_info: Optional[Dict[str, Any]] = None,
    allow_lan: bool = True,
    lan_allow_cidrs: Optional[str] = None,
    ipv6_mode: str = DEFAULT_IPV6_MODE,
    urltest_interval: str = DEFAULT_URLTEST_INTERVAL,
) -> Dict[str, Any]:
    cfg = copy.deepcopy(raw_cfg)
    v6_mode = _normalize_ipv6_mode(ipv6_mode)
    info = host_info or {"all_networks": [], "docker_bridges": [], "foreign_vpns": []}
    excludes = (
        list(route_exclude_address)
        if route_exclude_address is not None
        else compute_route_exclude_addresses(allow_lan=allow_lan, ipv6_mode=v6_mode, host_info=info)
    )
    resolved_policy = policy_info or resolve_agent_policy(
        policy=agent_policy, presets_raw=allow_presets, custom_domains_raw=allow_domains
    )
    _sync_runtime_fields(
        cfg,
        clash_secret=clash_secret,
        cache_path=cache_path,
        tun_iface=tun_iface,
        tun_address=tun_address,
        tun_stack=tun_stack,
        mtu=mtu,
        proxy_only=proxy_only,
        route_excludes=excludes,
        host_info=info,
        clash_port=clash_port,
        mixed_port=mixed_port,
        dns_listen_port=dns_listen_port,
        policy_info=resolved_policy,
        allow_lan=allow_lan,
        lan_allow_cidrs=lan_allow_cidrs,
        ipv6_mode=v6_mode,
        urltest_interval=urltest_interval,
    )
    return cfg


def _create_marked_connection(
    address: Tuple[str, int],
    timeout: float = FETCH_TIMEOUT,
    source_address: Optional[Tuple[str, int]] = None,
    fwmark: int = DEFAULT_FWMARK,
) -> socket.socket:
    host, port = address
    if is_ssrf_host(host):
        raise ValueError(f"Blocked local/private subscription host: {host}")
    ips = _resolve_ipv4_marked(host, timeout=min(float(timeout), 3.0), fwmark=fwmark)
    safe_ips = [ip_s for ip_s in ips if not is_ssrf_host(ip_s)]
    if not safe_ips:
        raise ValueError(f"Could not resolve public IPv4 for {host}")
    targets = [(socket.AF_INET, socket.SOCK_STREAM, 0, (ip_s, port)) for ip_s in safe_ips]
    return _dial_tcp(targets, timeout=timeout, fwmark=fwmark, source_address=source_address)


def _create_safe_connection(
    address: Tuple[str, int],
    timeout: float = FETCH_TIMEOUT,
    source_address: Optional[Tuple[str, int]] = None,
) -> socket.socket:
    host, port = address
    if is_ssrf_host(host):
        raise ValueError(f"Blocked local/private subscription host: {host}")
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    safe_targets = [(fam, st, pr, sa) for fam, st, pr, _c, sa in infos if not is_ssrf_host(str(sa[0]))]
    if infos and not safe_targets:
        raise ValueError(f"Resolved IP for {host} points to a blocked local/private network")
    return _dial_tcp(safe_targets, timeout=timeout, source_address=source_address)


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    max_redirections = 5

    def __init__(self, pin_origin: Optional[Tuple[str, int]] = None) -> None:
        super().__init__()
        self._pin_origin = pin_origin

    def http_error_302(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> Any:
        location = headers.get("location") or headers.get("uri")
        if not location:
            raise urllib.request.HTTPError(req.full_url, code, msg, headers, fp)
        newurl = urllib.parse.urljoin(req.full_url, location)
        new_req = self.redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return fp
        visited = dict(getattr(req, "redirect_dict", {}) or {})
        visited[req.full_url] = visited.get(req.full_url, 0) + 1
        if sum(visited.values()) > self.max_redirections or visited.get(newurl, 0) >= 4:
            raise urllib.request.HTTPError(req.full_url, code, "Too many redirects", headers, fp)
        new_req.redirect_dict = visited  # type: ignore[attr-defined]
        try:
            fp.read(MAX_REDIRECT_BODY_BYTES)
        except Exception:
            pass
        try:
            fp.close()
        except Exception:
            pass
        return self.parent.open(new_req, timeout=getattr(req, "timeout", FETCH_TIMEOUT))

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Optional[urllib.request.Request]:
        orig_parsed = urllib.parse.urlsplit(req.full_url)
        orig_scheme = orig_parsed.scheme.lower()
        parsed = urllib.parse.urlsplit(newurl)
        new_scheme = parsed.scheme.lower()
        if new_scheme not in {"http", "https"}:
            raise ValueError(f"Blocked redirect to unsupported scheme: {parsed.scheme}")
        if orig_scheme == "https" and new_scheme != "https":
            raise ValueError("Blocked HTTPS to HTTP redirect downgrade")
        if is_ssrf_host(parsed.hostname or ""):
            raise ValueError("Blocked redirect to local or private address")
        if self._pin_origin is not None:
            orig_host, orig_port = self._pin_origin
            new_host = _normalize_host_token(parsed.hostname or "")
            try:
                new_port = (443 if new_scheme == "https" else 80) if parsed.port is None else parsed.port
            except ValueError:
                raise ValueError("Blocked redirect with invalid port")
            if new_host != orig_host or new_port != orig_port:
                raise ValueError("Blocked cross-host or cross-port redirect during bootstrap")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _connect_via_upstream_proxy(
    address: Tuple[str, int],
    proxy_cfg: Dict[str, Any],
    timeout: float = FETCH_TIMEOUT,
    use_fwmark: bool = False,
) -> socket.socket:
    """Open a tunneled TCP socket through an explicit VPN_UPSTREAM_PROXY (http:// CONNECT or socks5://)."""
    target_host, target_port = address
    if is_ssrf_host(target_host):
        raise ValueError(f"Blocked local/private subscription host: {target_host}")

    deadline = time.monotonic() + max(0.2, float(timeout))
    proxy_host = str(proxy_cfg["server"])
    proxy_port = int(proxy_cfg["server_port"])
    proxy_type = str(proxy_cfg["type"])
    username = str(proxy_cfg.get("username") or "")
    password = str(proxy_cfg.get("password") or "")

    targets = [(fam, st, pr, sa) for fam, st, pr, _c, sa in socket.getaddrinfo(proxy_host, proxy_port, 0, socket.SOCK_STREAM)]
    rem = deadline - time.monotonic()
    if rem <= 0:
        raise TimeoutError("Upstream proxy connection timed out")
    sock = _dial_tcp(targets, timeout=rem, fwmark=DEFAULT_FWMARK if use_fwmark else None)

    try:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("Upstream proxy handshake timed out")
        sock.settimeout(rem)
        if proxy_type == "socks":
            sock.sendall(b"\x05\x02\x00\x02" if (username or password) else b"\x05\x01\x00")
            ver, method = _read_exact(sock, 2)
            if ver != 5 or method == 0xFF:
                raise OSError("Upstream SOCKS5 proxy rejected authentication methods")
            if method == 0x02:
                u_b, p_b = username.encode("utf-8"), password.encode("utf-8")
                if len(u_b) > 255 or len(p_b) > 255:
                    raise ValueError("SOCKS5 credentials exceed 255 bytes")
                sock.sendall(b"\x01" + bytes([len(u_b)]) + u_b + bytes([len(p_b)]) + p_b)
                auth_ver, auth_status = _read_exact(sock, 2)
                if auth_ver != 1 or auth_status != 0:
                    raise OSError("Upstream SOCKS5 proxy authentication failed")
            elif method != 0x00:
                raise OSError(f"Unsupported SOCKS5 auth method: {method}")

            cleaned_target = target_host.strip("[]")
            port_bytes = struct.pack("!H", int(target_port))
            try:
                ip_obj = ipaddress.ip_address(cleaned_target)
                if isinstance(ip_obj, ipaddress.IPv4Address):
                    addr_req = b"\x01" + ip_obj.packed
                else:
                    addr_req = b"\x04" + ip_obj.packed
            except ValueError:
                host_b = cleaned_target.encode("idna")
                if len(host_b) > 255:
                    raise ValueError("Target hostname exceeds 255 bytes")
                addr_req = b"\x03" + bytes([len(host_b)]) + host_b
            sock.sendall(b"\x05\x01\x00" + addr_req + port_bytes)
            rep_hdr = _read_exact(sock, 4)
            if rep_hdr[0] != 5 or rep_hdr[1] != 0:
                raise OSError(f"Upstream SOCKS5 CONNECT failed with reply code {rep_hdr[1]}")
            atyp = rep_hdr[3]
            if atyp == 1:
                _read_exact(sock, 6)
            elif atyp == 3:
                _read_exact(sock, _read_exact(sock, 1)[0] + 2)
            elif atyp == 4:
                _read_exact(sock, 18)
            else:
                raise OSError(f"Unsupported SOCKS5 ATYP: {atyp}")
            return sock

        cleaned_target = target_host.strip("[]")
        if _CTRL_RE.search(cleaned_target):
            raise ValueError("Invalid control character in CONNECT target")
        connect_target = f"[{cleaned_target}]:{int(target_port)}" if ":" in cleaned_target else f"{cleaned_target}:{int(target_port)}"
        hdr_lines = [f"CONNECT {connect_target} HTTP/1.1", f"Host: {connect_target}"]
        if username or password:
            token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
            hdr_lines.append(f"Proxy-Authorization: Basic {token}")
        sock.sendall(("\r\n".join(hdr_lines) + "\r\n\r\n").encode("latin-1"))

        status_line = _read_http_headers(sock, deadline=deadline).split(b"\r\n", 1)[0].decode("latin-1", errors="ignore")
        if not _HTTP_CONNECT_OK_RE.match(status_line):
            raise OSError(f"Upstream HTTP proxy CONNECT rejected: {status_line}")
        return sock
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise


def _build_custom_opener(
    connect_fn: Callable[[Tuple[str, int], float, Optional[Tuple[str, int]]], socket.socket],
    pin_origin: Optional[Tuple[str, int]] = None,
) -> urllib.request.OpenerDirector:
    class _HTTPConn(http.client.HTTPConnection):
        def connect(self) -> None:
            self.sock = connect_fn((self.host, self.port), self.timeout or FETCH_TIMEOUT, self.source_address)

    class _HTTPSConn(http.client.HTTPSConnection):
        def connect(self) -> None:
            raw_sock = connect_fn((self.host, self.port), self.timeout or FETCH_TIMEOUT, self.source_address)
            ctx = getattr(self, "_context", None) or ssl.create_default_context()
            self.sock = ctx.wrap_socket(raw_sock, server_hostname=self.host)

    class _HTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, req: urllib.request.Request) -> Any:
            return self.do_open(_HTTPConn, req)

    class _HTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, req: urllib.request.Request) -> Any:
            return self.do_open(_HTTPSConn, req, context=ssl.create_default_context())

    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _HTTPHandler(),
        _HTTPSHandler(),
        _SafeRedirectHandler(pin_origin=pin_origin),
    )


def fetch_subscription_bytes(
    url: str,
    max_bytes: int = MAX_SUB_BYTES,
    timeout: int = FETCH_TIMEOUT,
    use_fwmark: bool = False,
    upstream_proxy_url: str = "",
    allow_http: Optional[bool] = None,
    pin_origin: Optional[Tuple[str, int]] = None,
) -> bytes:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    http_allowed = is_truthy(os.environ.get("VPN_ALLOW_HTTP_SUB", "0")) if allow_http is None else allow_http
    if scheme == "http" and not http_allowed:
        raise ValueError("HTTP subscription URLs are disabled by default (use https:// or set VPN_ALLOW_HTTP_SUB=1)")
    if scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported subscription scheme: {parsed.scheme}")
    if is_ssrf_host(parsed.hostname or ""):
        raise ValueError("Subscription URL points to a blocked local/private host")

    deadline = time.monotonic() + max(1.0, float(timeout))
    req = urllib.request.Request(url, headers={"User-Agent": _GENERIC_UA, "Accept": "text/plain, */*"})
    proxy_cfg = parse_upstream_proxy(upstream_proxy_url) if (upstream_proxy_url or "").strip() else None
    if proxy_cfg is not None:
        connect_fn = lambda addr, to, _src: _connect_via_upstream_proxy(
            addr, proxy_cfg, timeout=max(0.2, min(to, deadline - time.monotonic())), use_fwmark=use_fwmark
        )
    elif use_fwmark:
        connect_fn = lambda addr, to, src: _create_marked_connection(
            addr, timeout=max(0.2, min(to, deadline - time.monotonic())), source_address=src
        )
    else:
        connect_fn = lambda addr, to, src: _create_safe_connection(
            addr, timeout=max(0.2, min(to, deadline - time.monotonic())), source_address=src
        )

    chunks: List[bytes] = []
    total = 0
    with _build_custom_opener(connect_fn, pin_origin=pin_origin).open(req, timeout=timeout) as resp:
        cl_hdr = resp.headers.get("Content-Length") if getattr(resp, "headers", None) else None
        if cl_hdr:
            try:
                if int(cl_hdr) > max_bytes:
                    raise ValueError(f"Subscription payload exceeded {max_bytes} byte limit")
            except ValueError as exc:
                if "exceeded" in str(exc):
                    raise
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError("Subscription download exceeded total timeout deadline")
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
        res = subprocess.run([sing_box_bin, "check", "-c", config_path], capture_output=True, text=True, timeout=15)
        return (True, "") if res.returncode == 0 else (False, (res.stderr or res.stdout).strip())
    except Exception as exc:
        return False, str(exc)


def read_text_file(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def write_secure_json(path: str, data: Dict[str, Any]) -> None:
    _atomic_write_text(path, json.dumps(data, indent=2, ensure_ascii=False) + "\n", mode=0o600)


def file_sha256(path: str) -> str:
    if not os.path.isfile(path):
        return ""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(65536), b""):
            h.update(block)
    return h.hexdigest()


def _has_valid_json_object(path: str) -> bool:
    try:
        if not os.path.isfile(path) or os.path.getsize(path) <= 0:
            return False
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return isinstance(data, dict)
    except Exception:
        return False


def promote_last_good(state_dir: Optional[str] = None) -> bool:
    base_state = state_dir or STATE_DIR
    active_path = os.path.join(base_state, "config.active.json")
    last_good_path = os.path.join(base_state, "config.last-good.json")
    if not _has_valid_json_object(active_path):
        return False
    try:
        with open(active_path, "r", encoding="utf-8") as f:
            content = f.read()
        _atomic_write_text(last_good_path, content, mode=0o600)
        return True
    except OSError as exc:
        log(f"Warning: could not promote config.last-good.json: {exc}")
        return False


def atomic_apply_config(
    cfg: Dict[str, Any],
    state_dir: Optional[str] = None,
    sing_box_bin: Optional[str] = None,
    save_last_good: bool = False,
) -> Tuple[bool, bool, str]:
    base_state = state_dir or STATE_DIR
    sb_bin = sing_box_bin or SING_BOX_BIN
    active_path = os.path.join(base_state, "config.active.json")
    last_good_path = os.path.join(base_state, "config.last-good.json")

    os.makedirs(base_state, exist_ok=True)
    serialized = json.dumps(cfg, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_path = tempfile.mkstemp(prefix=".config.new-", suffix=".json", dir=base_state)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(serialized)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, 0o600)
        ok, err = validate_config_with_singbox(tmp_path, sing_box_bin=sb_bin)
        if not ok:
            return False, False, err

        changed = file_sha256(active_path) != hashlib.sha256(serialized.encode("utf-8")).hexdigest()
        os.replace(tmp_path, active_path)
        _fsync_dir(base_state)
        tmp_path = ""
    finally:
        if tmp_path:
            try:
                os.remove(tmp_path)
            except OSError:
                pass

    if save_last_good and (changed or not os.path.isfile(last_good_path)):
        _atomic_write_text(last_good_path, serialized, mode=0o600)
    return True, changed, ""


def detect_init_restart_cmd() -> Optional[List[str]]:
    if not _VALID_UNIT_NAME_RE.match(SINGBOX_UNIT):
        log(f"Refusing to restart invalid unit name: {SINGBOX_UNIT!r}")
        return None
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
    svc_name = SINGBOX_UNIT[:-8] if SINGBOX_UNIT.endswith(".service") else SINGBOX_UNIT
    return {
        "systemd": ["systemctl", "restart", "--", SINGBOX_UNIT],
        "openrc": ["rc-service", svc_name, "restart"],
        "runit": ["sv", "restart", svc_name],
        "supervisor": ["supervisorctl", "restart", svc_name],
    }.get(backend)


def restart_singbox() -> bool:
    """Restart sing-box without unlinking cache.db beforehand (ExecStartPre cleans cache.db* before start)."""
    cmd = detect_init_restart_cmd()
    if not cmd:
        log("No supported init backend detected; skipping automatic sing-box restart")
        return False
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=25)
        if res.returncode == 0:
            log(f"Reloaded sing-box cleanly via {' '.join(cmd)}")
            return True
        log(f"{' '.join(cmd)} returned {res.returncode}: {res.stderr.strip()}")
        return False
    except Exception as exc:
        log(f"Could not restart sing-box automatically: {exc}")
        return False


def _maybe_restart(current_mode: str) -> bool:
    if current_mode == "direct":
        log("Skipping sing-box restart because host-vpn is in DIRECT mode")
        return True
    return restart_singbox()


def run_bootstrap_cmd(action: str, arg: Optional[str] = None) -> bool:
    if action not in {"bootstrap-allow", "bootstrap-revoke"}:
        log(f"Refusing unsupported bootstrap action: {action!r}")
        return False
    if arg is not None and (not arg or arg.startswith("-") or _CTRL_RE.search(arg)):
        log(f"Refusing invalid bootstrap argument: {arg!r}")
        return False
    if not os.path.exists(VPN_CTL_BIN):
        log(f"Bootstrap helper not found: {VPN_CTL_BIN}")
        return False
    try:
        cmd = [VPN_CTL_BIN, action] + ([arg] if arg else [])
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        if res.returncode != 0:
            log(f"{action} failed (exit {res.returncode}): {(res.stderr or res.stdout).strip()}")
            return False
        return True
    except Exception as exc:
        log(f"{action} execution failed: {exc}")
        return False


def _write_clash_secret(secret_path: str, secret: str) -> None:
    """Persist clash_secret strictly as 0600 root:root (D4: never grant vpnstatus read access)."""
    _atomic_write_text(secret_path, secret + "\n", mode=0o600)


def ensure_clash_secret(run_vpn_dir: Optional[str] = None) -> str:
    secret_path = os.path.join(run_vpn_dir or RUN_VPN_DIR, "clash_secret")
    existing = read_text_file(secret_path)
    if existing and existing != "REPLACE_AT_RUNTIME":
        try:
            st = os.lstat(secret_path)
            if stat.S_ISREG(st.st_mode) and (stat.S_IMODE(st.st_mode) & 0o077) != 0:
                os.chmod(secret_path, 0o600)
        except OSError:
            pass
        return existing
    generated = secrets.token_hex(24)
    _write_clash_secret(secret_path, generated)
    return generated


def get_preferred_selected_node(active_path: str, run_vpn_dir: Optional[str] = None) -> str:
    """Preserve user's manual selection across refreshes (ST-2)."""
    saved = read_text_file(os.path.join(run_vpn_dir or RUN_VPN_DIR, "selected_node"))
    if saved and saved not in {"direct", "auto-proxy"}:
        return saved
    if _has_valid_json_object(active_path):
        try:
            with open(active_path, "r", encoding="utf-8") as f:
                cfg = json.load(f)
            if isinstance(cfg, dict):
                cur_def = str((_find_outbound(cfg, "proxy-select") or {}).get("default") or "").strip()
                if cur_def and cur_def not in {"direct", "auto-proxy"}:
                    return cur_def
        except Exception:
            pass
    return "auto-proxy"


def heal_active_config(
    active_path: str,
    host_info: Dict[str, Any],
    safe_tun_addr: Optional[str] = None,
    route_excludes: Optional[List[str]] = None,
    clash_secret: str = "",
    clash_port: int = 9090,
    dns_listen_port: int = 1053,
    state_dir: Optional[str] = None,
    sing_box_bin: Optional[str] = None,
    *,
    tun_address: Optional[str] = None,
    tun_iface: str = DEFAULT_TUN_IFACE,
    tun_stack: str = DEFAULT_TUN_STACK,
    mtu: int = 1280,
    proxy_only: bool = False,
    mixed_port: int = 2080,
    policy_info: Optional[Dict[str, Any]] = None,
    allow_lan: bool = True,
    lan_allow_cidrs: Optional[str] = None,
    ipv6_mode: str = DEFAULT_IPV6_MODE,
    urltest_interval: str = DEFAULT_URLTEST_INTERVAL,
) -> bool:
    """Auto-heal persisted config.active.json when host topology, ports, or policy change (ST-3, ST-G9)."""
    if not _has_valid_json_object(active_path):
        return False
    try:
        with open(active_path, "r", encoding="utf-8") as f:
            cur_cfg = json.load(f)
        if not isinstance(cur_cfg, dict):
            return False
    except Exception:
        return False

    effective_tun_addr = tun_address or safe_tun_addr or DEFAULT_TUN_ADDRESS
    effective_excludes = list(route_excludes) if route_excludes is not None else []
    modified, reasons = _sync_runtime_fields(
        cur_cfg,
        clash_secret=clash_secret,
        cache_path=None,
        tun_iface=tun_iface,
        tun_address=effective_tun_addr,
        tun_stack=tun_stack,
        mtu=mtu,
        proxy_only=proxy_only,
        route_excludes=effective_excludes,
        host_info=host_info,
        clash_port=clash_port,
        mixed_port=mixed_port,
        dns_listen_port=dns_listen_port,
        policy_info=policy_info or resolve_agent_policy(),
        allow_lan=allow_lan,
        lan_allow_cidrs=lan_allow_cidrs,
        ipv6_mode=ipv6_mode,
        urltest_interval=urltest_interval,
    )
    if not modified:
        return False
    ok, changed, err = atomic_apply_config(cur_cfg, state_dir=state_dir, sing_box_bin=sing_box_bin, save_last_good=False)
    if ok:
        log(f"Healed persisted config.active.json ({', '.join(reasons)}, changed={changed})")
        return changed
    log(f"Failed to heal persisted config.active.json ({', '.join(reasons)}): {err}")
    return False


def _sync_runtime_cli() -> int:
    """Internal --sync-runtime: atomically align dns-in port in config.active.json and sync clash_secret."""
    dns_port = safe_port(os.environ.get("VPN_DNS_LISTEN_PORT"), 1053)
    active_path = os.path.join(STATE_DIR, "config.active.json")
    secret_path = os.path.join(RUN_VPN_DIR, "clash_secret")
    lock_fd = _acquire_update_lock()
    try:
        if not _has_valid_json_object(active_path):
            ensure_clash_secret(RUN_VPN_DIR)
            return 0
        with open(active_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        if not isinstance(cfg, dict):
            print("config.active.json is not a JSON object", file=sys.stderr)
            return 1

        changed = False
        for ib in cfg.get("inbounds") or []:
            if isinstance(ib, dict) and ib.get("tag") == "dns-in":
                if ib.get("listen") != "127.0.0.1" or ib.get("listen_port") != dns_port:
                    ib["listen"] = "127.0.0.1"
                    ib["listen_port"] = dns_port
                    changed = True

        exp = cfg.setdefault("experimental", {})
        clash = exp.setdefault("clash_api", {}) if isinstance(exp, dict) else {}
        existing_secret = read_text_file(secret_path)
        if existing_secret and existing_secret != "REPLACE_AT_RUNTIME":
            _write_clash_secret(secret_path, existing_secret)
            if isinstance(clash, dict) and clash.get("secret") != existing_secret:
                clash["secret"] = existing_secret
                changed = True
        else:
            cfg_secret = str(clash.get("secret") or "").strip() if isinstance(clash, dict) else ""
            if cfg_secret and cfg_secret != "REPLACE_AT_RUNTIME":
                _write_clash_secret(secret_path, cfg_secret)
            else:
                secret = ensure_clash_secret(RUN_VPN_DIR)
                if isinstance(clash, dict):
                    clash["secret"] = secret
                    changed = True

        if changed:
            ok, _c, err = atomic_apply_config(cfg, state_dir=STATE_DIR, sing_box_bin=SING_BOX_BIN, save_last_good=False)
            if not ok:
                print(f"sync-runtime validation failed: {err}", file=sys.stderr)
                return 1
        return 0
    except Exception as exc:
        print(f"sync-runtime failed: {exc}", file=sys.stderr)
        return 1
    finally:
        _release_lock(lock_fd)


def _acquire_update_lock(timeout: float = 30.0) -> int:
    """Acquire canonical /run/host-vpn/updater.lock fail-closed with bounded wait."""
    os.makedirs(RUN_VPN_DIR, exist_ok=True)
    lock_path = os.path.join(RUN_VPN_DIR, "updater.lock")
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    deadline = time.monotonic() + max(1.0, float(timeout))
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if time.monotonic() >= deadline:
                os.close(fd)
                raise RuntimeError(f"Timed out acquiring {lock_path}")
            time.sleep(0.1)
        except OSError as exc:
            os.close(fd)
            raise RuntimeError(f"Failed acquiring {lock_path}: {exc}") from exc


def _release_lock(fd: Optional[int]) -> None:
    if fd is not None:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)
        except OSError:
            pass


def perform_update(cold_start: bool = False, export_sfa_path: str = "") -> bool:
    """Hold updater.lock ONLY during fetch/parse/validate/replace; release BEFORE restarting sing-box."""
    sanitize_proxy_env()
    try:
        lock_fd = _acquire_update_lock()
    except RuntimeError as exc:
        log(f"ERROR: {exc}")
        return False
    try:
        ok, need_restart, current_mode, promote_after = _perform_update_locked(
            cold_start=cold_start, export_sfa_path=export_sfa_path
        )
    finally:
        _release_lock(lock_fd)

    if ok and need_restart:
        restarted = _maybe_restart(current_mode)
        if restarted and promote_after:
            promote_last_good(STATE_DIR)
        elif not restarted:
            log("Warning: sing-box restart failed; keeping previous config.last-good.json unchanged")
    elif ok and promote_after and not export_sfa_path:
        promote_last_good(STATE_DIR)
    return ok


def _perform_update_locked(
    cold_start: bool = False, export_sfa_path: str = ""
) -> Tuple[bool, bool, str, bool]:
    sub_url = (
        read_text_file(os.path.join(RUN_VPN_DIR, "subscription_url"))
        or os.environ.get("VPN_SUBSCRIPTION_URL", "").strip()
    )
    sub_parsed = urllib.parse.urlsplit(sub_url) if sub_url else None
    sub_scheme = (sub_parsed.scheme or "").lower() if sub_parsed else ""
    sub_host_norm = _normalize_host_token(sub_parsed.hostname or "") if sub_parsed else None
    try:
        sub_port = (
            ((443 if sub_scheme == "https" else 80) if sub_parsed.port is None else sub_parsed.port)
            if sub_parsed
            else 443
        )
    except ValueError:
        sub_port = 0
    sub_host = sub_host_norm or ""

    clash_secret = ensure_clash_secret(RUN_VPN_DIR)
    current_mode = (
        read_text_file(os.path.join(RUN_VPN_DIR, "mode")) or os.environ.get("VPN_FAIL_MODE", "strict")
    ).strip().lower()
    proxy_only = current_mode == "proxy"

    active_path = os.path.join(STATE_DIR, "config.active.json")
    last_good_path = os.path.join(STATE_DIR, "config.last-good.json")
    static_path = os.path.join(ETC_DIR, "config.json")
    had_existing_active = _has_valid_json_object(active_path)

    allow_insecure = is_truthy(os.environ.get("VPN_ALLOW_INSECURE", "0"))
    probe_enabled = is_truthy(os.environ.get("VPN_PROBE_NODES", "0"))
    no_bootstrap = is_truthy(os.environ.get("VPN_NO_BOOTSTRAP", "0"))
    allow_lan = is_truthy(os.environ.get("VPN_ALLOW_LAN", "1"))
    lan_allow_cidrs = os.environ.get("VPN_LAN_ALLOW_CIDRS", "")
    docker_mode = os.environ.get("VPN_DOCKER_MODE", "auto").strip().lower() or "auto"
    coexist_vpn = os.environ.get("VPN_COEXIST_VPN", "safe").strip().lower() or "safe"
    upstream_proxy = os.environ.get("VPN_UPSTREAM_PROXY", "").strip()
    node_filter = os.environ.get("VPN_NODE_FILTER", "")
    node_exclude = os.environ.get("VPN_NODE_EXCLUDE", "")
    tun_iface = os.environ.get("VPN_TUN_IFACE", DEFAULT_TUN_IFACE).strip() or DEFAULT_TUN_IFACE
    tun_stack = os.environ.get("VPN_TUN_STACK", DEFAULT_TUN_STACK).strip().lower() or DEFAULT_TUN_STACK
    preferred_tun = os.environ.get("VPN_TUN_ADDRESS", DEFAULT_TUN_ADDRESS).strip() or DEFAULT_TUN_ADDRESS
    ipv6_mode = _normalize_ipv6_mode(os.environ.get("VPN_IPV6_MODE", DEFAULT_IPV6_MODE))
    urltest_interval = _normalize_urltest_interval(os.environ.get("VPN_URLTEST_INTERVAL", DEFAULT_URLTEST_INTERVAL))

    clash_port = safe_port(os.environ.get("VPN_CLASH_PORT"), 9090)
    mixed_port = safe_port(os.environ.get("VPN_MIXED_PORT"), 2080)
    dns_listen_port = safe_port(os.environ.get("VPN_DNS_LISTEN_PORT"), 1053)
    protocol_order = _normalize_protocol_order(os.environ.get("VPN_PROTOCOL_ORDER", "vless,hysteria2").split(","))
    max_nodes = safe_int(os.environ.get("VPN_MAX_NODES"), 30, 1, 200)
    mtu = safe_int(os.environ.get("VPN_MTU"), 1280, 1200, 1500)

    if export_sfa_path:
        host_info: Dict[str, Any] = {"all_networks": [], "docker_bridges": [], "foreign_vpns": []}
        safe_tun_addr = DEFAULT_TUN_ADDRESS
        route_excludes: List[str] = []
    else:
        host_info = inspect_host_interfaces(tun_iface=tun_iface)
        safe_tun_addr = pick_safe_tun_address(preferred=preferred_tun, existing_nets=host_info["all_networks"])
        route_excludes = compute_route_exclude_addresses(
            allow_lan=allow_lan,
            docker_mode=docker_mode,
            coexist_vpn=coexist_vpn,
            host_info=host_info,
            lan_allow_cidrs=lan_allow_cidrs,
            ipv6_mode=ipv6_mode,
        )

    agent_policy = os.environ.get("VPN_AGENT_POLICY", "open").strip().lower() or "open"
    policy_info = resolve_agent_policy(
        policy=agent_policy,
        presets_raw=os.environ.get("VPN_ALLOW_PRESETS", "ai,git,pkg"),
        custom_domains_raw=os.environ.get("VPN_ALLOW_DOMAINS", ""),
        extra_exact_domains=[sub_host] if sub_host else [],
    )
    if not export_sfa_path:
        write_policy_state(policy_info)

    prev_selected_node = get_preferred_selected_node(active_path, RUN_VPN_DIR)
    allow_bootstrap_fallback = is_truthy(os.environ.get("VPN_ALLOW_BOOTSTRAP_FALLBACK", "0"))
    can_bootstrap = (
        bool(sub_host)
        and (1 <= sub_port <= 65535)
        and not no_bootstrap
        and not upstream_proxy
        and ((cold_start and not had_existing_active) or allow_bootstrap_fallback)
    )
    # D1/SB-08: direct SO_MARK=255 probing is opt-in (default 0) and unconditionally off
    # when VPN_NO_BOOTSTRAP=1 or exporting SFA config or using an upstream proxy.
    do_probe = (
        probe_enabled
        and not no_bootstrap
        and not upstream_proxy
        and not export_sfa_path
        and not (had_existing_active and not cold_start)
    )

    if sub_url:
        redacted = redact_url(sub_url)
        bootstrap_opened = False
        try:
            if cold_start and can_bootstrap and not had_existing_active:
                log(f"Cold-start bootstrap: temporarily allowing HTTPS to {sub_host}")
                if not run_bootstrap_cmd("bootstrap-allow", sub_host):
                    raise RuntimeError(f"bootstrap-allow failed for {sub_host}")
                bootstrap_opened = True

            log(f"Fetching subscription from {redacted}")
            try:
                raw_bytes = fetch_subscription_bytes(
                    sub_url,
                    use_fwmark=False,
                    upstream_proxy_url=upstream_proxy,
                    pin_origin=(sub_host, sub_port) if (bootstrap_opened and sub_host and sub_port) else None,
                )
            except Exception as tunnel_exc:
                if can_bootstrap and not bootstrap_opened:
                    log(
                        f"Tunnel fetch failed ({tunnel_exc}); retrying once via scoped "
                        f"bootstrap-allow for {sub_host}"
                    )
                    if not run_bootstrap_cmd("bootstrap-allow", sub_host):
                        raise RuntimeError(f"bootstrap-allow retry failed for {sub_host}")
                    bootstrap_opened = True
                    raw_bytes = fetch_subscription_bytes(
                        sub_url,
                        use_fwmark=False,
                        upstream_proxy_url=upstream_proxy,
                        pin_origin=(sub_host, sub_port) if (sub_host and sub_port) else None,
                    )
                else:
                    raise

            # Revoke temporary bootstrap rule strictly BEFORE probing or restarting sing-box
            if bootstrap_opened:
                run_bootstrap_cmd("bootstrap-revoke")
                bootstrap_opened = False

            uris = decode_subscription_payload(raw_bytes)
            pool_cap = min(max(max_nodes * 4, 120), MAX_PROBE_POOL) if do_probe else max_nodes
            candidates, stats = parse_subscription_uris(
                uris,
                allow_insecure=allow_insecure,
                node_filter=node_filter,
                node_exclude=node_exclude,
                protocol_order=protocol_order,
                max_nodes=pool_cap,
                assign_tags=not do_probe,
            )

            if do_probe and candidates:
                nodes, probed_n, reachable_n = probe_reachable_nodes(
                    candidates, protocol_order=protocol_order, max_nodes=max_nodes
                )
                log(
                    f"Pre-probe (DoH+TCP): probed={probed_n} reachable={reachable_n} "
                    f"selected={len(nodes)} (stack={tun_stack}, mtu={mtu}, tun={safe_tun_addr})"
                )
            else:
                if probe_enabled and not do_probe:
                    log("Skipping direct node pre-probe (VPN_NO_BOOTSTRAP=1, export, steady-state, or upstream proxy)")
                nodes = candidates

            log(
                f"Parsed subscription: total={stats['total_uris']} parsed={stats['parsed']} "
                f"selected={len(nodes)} skipped_insecure={stats['skipped_insecure']} "
                f"skipped_ssrf={stats['skipped_ssrf']} skipped_filtered={stats['skipped_filtered']} "
                f"skipped_dup={stats['skipped_duplicate']}"
            )

            if nodes:
                node_tags = [n["tag"] for n in nodes]
                if prev_selected_node != "auto-proxy" and prev_selected_node not in node_tags:
                    log(
                        f"Previously selected node '{prev_selected_node}' not present in refreshed pool; "
                        "falling back to 'auto-proxy'"
                    )
                cfg = build_singbox_config(
                    nodes,
                    clash_secret=clash_secret,
                    cache_path=os.path.join(STATE_DIR, "cache.db"),
                    mtu=mtu,
                    proxy_only=proxy_only,
                    tun_iface=tun_iface,
                    tun_address=safe_tun_addr,
                    tun_stack=tun_stack,
                    route_exclude_address=route_excludes,
                    clash_port=clash_port,
                    mixed_port=mixed_port,
                    dns_listen_port=dns_listen_port,
                    upstream_proxy_url=upstream_proxy,
                    default_node=prev_selected_node,
                    policy_info=policy_info,
                    allow_lan=allow_lan,
                    lan_allow_cidrs=lan_allow_cidrs,
                    ipv6_mode=ipv6_mode,
                    urltest_interval=urltest_interval,
                )
                if export_sfa_path:
                    write_secure_json(export_sfa_path, build_sfa_export_config(cfg, ipv6_mode=ipv6_mode))
                    log(f"Exported Android SFA config to {export_sfa_path}")
                    return True, False, current_mode, False

                ok, changed, err = atomic_apply_config(cfg, save_last_good=False)
                if ok:
                    applied_default = (_find_outbound(cfg, "proxy-select") or {}).get("default", "auto-proxy")
                    log(
                        f"Applied dynamic host config ({len(nodes)} nodes, default={applied_default}, "
                        f"stack={tun_stack}, ipv6={ipv6_mode}, excludes={len(route_excludes)}, changed={changed})"
                    )
                    need_restart = bool(changed and (not cold_start or had_existing_active))
                    return True, need_restart, current_mode, True
                log(f"Validation failed for dynamic host config: {err}")
            else:
                log("No usable proxy nodes remained after parsing/filtering")
        except Exception as exc:
            log(f"Subscription update failed ({redacted}): {exc}")
        finally:
            if bootstrap_opened:
                run_bootstrap_cmd("bootstrap-revoke")

    if export_sfa_path:
        log("FATAL: Cannot export SFA config without a valid subscription")
        return False, False, current_mode, False

    sync_kwargs: Dict[str, Any] = dict(
        clash_secret=clash_secret,
        tun_iface=tun_iface,
        tun_address=safe_tun_addr,
        tun_stack=tun_stack,
        mtu=mtu,
        proxy_only=proxy_only,
        host_info=host_info,
        clash_port=clash_port,
        mixed_port=mixed_port,
        dns_listen_port=dns_listen_port,
        policy_info=policy_info,
        allow_lan=allow_lan,
        lan_allow_cidrs=lan_allow_cidrs,
        ipv6_mode=ipv6_mode,
        urltest_interval=urltest_interval,
    )

    # Step 2: Cold-start fallback to config.last-good.json (with full runtime/policy re-sync)
    if not had_existing_active and _has_valid_json_object(last_good_path):
        try:
            with open(last_good_path, "r", encoding="utf-8") as f:
                lg_cfg = json.load(f)
            if isinstance(lg_cfg, dict):
                _sync_runtime_fields(
                    lg_cfg,
                    cache_path=os.path.join(STATE_DIR, "cache.db"),
                    route_excludes=route_excludes,
                    force_tun_replace=True,
                    **sync_kwargs,
                )
                ok, _, err = atomic_apply_config(lg_cfg, save_last_good=False)
                if ok:
                    log("Cold-start fallback: restored config.last-good.json")
                    return True, False, current_mode, False
                log(f"config.last-good.json failed validation: {err}")
        except Exception as exc:
            log(f"Could not load config.last-good.json: {exc}")

    # Step 3: Fallback to static /etc/host-vpn/config.json
    if not had_existing_active and _has_valid_json_object(static_path):
        try:
            with open(static_path, "r", encoding="utf-8") as f:
                static_cfg = json.load(f)
            hardened = harden_static_config(
                static_cfg,
                cache_path=os.path.join(STATE_DIR, "cache.db"),
                route_exclude_address=route_excludes,
                **sync_kwargs,
            )
            ok, _, err = atomic_apply_config(hardened, save_last_good=False)
            if ok:
                log(f"Fallback: applied hardened static {static_path}")
                return True, False, current_mode, True
            log(f"Static {static_path} failed validation: {err}")
        except Exception as exc:
            log(f"Could not load static {static_path}: {exc}")

    # Step 4: Keep & heal existing config.active.json (deferred here to avoid double sing-box check)
    if had_existing_active:
        healed = heal_active_config(active_path=active_path, route_excludes=route_excludes, **sync_kwargs)
        need_restart = bool(healed and not cold_start)
        return True, need_restart, current_mode, False

    log("FATAL: No valid subscription, last-good, or static host sing-box config available")
    return False, False, current_mode, False


def main() -> int:
    load_host_vpn_env()
    parser = argparse.ArgumentParser(description="host-vpn dynamic sing-box 1.12 subscription updater")
    parser.add_argument("--once", action="store_true", help="Run a single update and exit")
    parser.add_argument("--cold-start", action="store_true", help="Allow scoped cold-start bootstrap if needed")
    parser.add_argument("--daemon", action="store_true", help="Run periodic background refresh loop")
    parser.add_argument("--export-sfa", default="", help="Export Android SFA compatible JSON to the given path")
    parser.add_argument("--resolve-marked", default="", help="Resolve public IPv4 via SO_MARK DoH-over-TLS")
    parser.add_argument("--sync-runtime", action="store_true", help="Sync dns-in port and clash_secret atomically")
    args = parser.parse_args()

    if args.resolve_marked:
        ips = _resolve_ipv4_marked(args.resolve_marked)
        for ip_s in sorted(set(ips)):
            print(ip_s)
        return 0 if ips else 1

    if args.sync_runtime:
        return _sync_runtime_cli()

    if args.export_sfa:
        return 0 if perform_update(cold_start=False, export_sfa_path=args.export_sfa) else 1

    if args.once or not args.daemon:
        return 0 if perform_update(cold_start=args.cold_start) else 1

    rfd, wfd = os.pipe()
    os.set_blocking(rfd, False)
    os.set_blocking(wfd, False)
    running = True

    def _stop(_sig: int, _frame: Any) -> None:
        nonlocal running
        running = False
        try:
            os.write(wfd, b"\x01")
        except OSError:
            pass

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    interval = safe_int(os.environ.get("VPN_REFRESH_INTERVAL"), 21600, 300, 604800)

    try:
        active_path = os.path.join(STATE_DIR, "config.active.json")
        perform_update(cold_start=not _has_valid_json_object(active_path))
        while running:
            ready, _, _ = select.select([rfd], [], [], interval)
            if ready:
                try:
                    os.read(rfd, 16)
                except OSError:
                    pass
            if running:
                perform_update(cold_start=False)
    finally:
        for fd in (rfd, wfd):
            try:
                os.close(fd)
            except OSError:
                pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
