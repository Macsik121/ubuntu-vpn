"""ubuntu-vpn module: ubuntu_vpn.config (Python 3.10+ stdlib only)."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import secrets
import socket
import stat
import subprocess
import tempfile
import time
import unicodedata
import urllib.parse
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from ubuntu_vpn import SCHEMA_VERSION


MAX_SUB_BYTES = 5 * 1024 * 1024  # 5 MB cap
FETCH_TIMEOUT = 15  # seconds
SO_MARK = 36  # Linux SO_MARK socket option (fwmark 0xff = 255)
DEFAULT_FWMARK = 255
DEFAULT_TUN_IFACE = "sing-tun"
DEFAULT_TUN_STACK = "mixed"
VALID_TUN_STACKS = ("mixed", "system", "gvisor")
VALID_IPV6_MODES = ("block", "tunnel")

# RFC 2544 / non-Docker benchmark TUN ranges (no CGNAT 100.64.0.0/10 collision with Tailscale)
DEFAULT_TUN_ADDRESS = "198.18.0.1/30"
DEFAULT_TUN_IPV6_ADDRESS = "fdfe:dcba:9876::1/126"
FALLBACK_TUN_ADDRESSES = (
    "198.18.0.1/30",
    "198.19.0.1/30",
    "198.18.10.1/30",
    "198.19.10.1/30",
)

# Cloud / host metadata endpoints blocked strictly ABOVE fwmark 0xff, BS, LAN, and Tailscale
METADATA_BLOCK_CIDRS: Tuple[str, ...] = (
    "169.254.169.254/32",
    "169.254.170.2/32",
    "169.254.169.250/32",
    "169.254.169.253/32",
    "fd00:ec2::254/128",
    "100.100.100.200/32",
)
_METADATA_NETWORKS = tuple(ipaddress.ip_network(c, strict=True) for c in METADATA_BLOCK_CIDRS)
_ALLOWED_LAN_SUPERNETS_V4 = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("169.254.0.0/16"),
)
_ALLOWED_LAN_SUPERNETS_V6 = (
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
)

# Default safe LAN excludes (NEVER includes 169.254.0.0/16 or fc00::/7 wholesale)
LAN_EXCLUDE_CIDRS: Tuple[str, ...] = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fe80::/10",
)
LOOPBACK_EXCLUDE_CIDRS: Tuple[str, ...] = ("127.0.0.0/8", "::1/128")
TAILSCALE_CGNAT_CIDR = "100.64.0.0/10"
TAILSCALE_IPV6_CIDR = "fd7a:115c:a1e0::/48"
DEFAULT_BOOTSTRAP_DNS: Tuple[str, ...] = ("1.1.1.1", "8.8.8.8")
DEFAULT_DOH_SERVERS: Tuple[str, ...] = ("1.1.1.1", "1.0.0.1")
DEFAULT_PROBE_URLS: Tuple[str, ...] = (
    "https://www.gstatic.com/generate_204",
    "https://cp.cloudflare.com/generate_204",
)
DEFAULT_GEOIP_API_URL = "https://ipinfo.io/json"
FALLBACK_GEOIP_API_URL = "https://api.ipapi.is/"
DEFAULT_SYNC_TIMEZONE = "1"
DEFAULT_SYNC_LOCALE = "0"
DEFAULT_TUN_AUTO_REDIRECT = "0"
DEFAULT_DEVICE_MODEL = "Linux-Desktop"

# Strict env allowlist matching adapters.sh `_is_allowed_vpn_env_key` (OPS-04, CTL-12, ADP-11)
ALLOWED_VPN_ENV_KEYS = frozenset(
    {
        "VPN_SUBSCRIPTION_URL",
        "VPN_SUBSCRIPTION_URLS",
        "VPN_SUB_SEND_HWID",
        "VPN_SUB_USER_AGENT",
        "VPN_SUB_HWID",
        "VPN_SUB_DEVICE_OS",
        "VPN_SUB_OS_VERSION",
        "VPN_SUB_DEVICE_MODEL",
        "VPN_FAIL_MODE",
        "VPN_IPV6_MODE",
        "VPN_TUN_STACK",
        "VPN_TUN_IFACE",
        "VPN_TUN_ADDRESS",
        "VPN_TUN_AUTO_REDIRECT",
        "VPN_MTU",
        "VPN_ALLOW_LAN",
        "VPN_LAN_ALLOW_CIDRS",
        "VPN_DOCKER_MODE",
        "VPN_COEXIST_VPN",
        "VPN_UPSTREAM_PROXY",
        "VPN_INIT_BACKEND",
        "VPN_FW_BACKEND",
        "VPN_DNS_BACKEND",
        "VPN_NOTIFY_BACKEND",
        "VPN_CLASH_PORT",
        "VPN_STATUS_PORT",
        "VPN_STATUS_BIND",
        "VPN_MIXED_PORT",
        "VPN_DNS_LISTEN_PORT",
        "CLASH_API_URL",
        "VPN_ALLOW_INSECURE",
        "VPN_ALLOW_PINNED_TLS_COMPAT",
        "VPN_ALLOW_HTTP_SUB",
        "VPN_NO_BOOTSTRAP",
        "VPN_PROBE_NODES",
        "VPN_PROBE_URLS",
        "VPN_BOOTSTRAP_DNS",
        "VPN_DOH_SERVERS",
        "VPN_URLTEST_CONCURRENCY",
        "VPN_SELECT_SOFT_PREFLIGHT",
        "VPN_SINGLE_NODE_MODE",
        "VPN_EXCLUDE_LTE",
        "VPN_MAX_NODES",
        "VPN_PROTOCOL_ORDER",
        "VPN_NODE_FILTER",
        "VPN_NODE_EXCLUDE",
        "VPN_REFRESH_INTERVAL",
        "VPN_AGENT_POLICY",
        "VPN_ALLOW_PRESETS",
        "VPN_ALLOW_DOMAINS",
        "VPN_GUI_NOTIFICATIONS",
        "VPN_NOTIFY_COOLDOWN",
        "VPN_PKEXEC_BYPASS",
        "VPN_AUTO_FAILOVER",
        "VPN_WATCHDOG_INTERVAL",
        "VPN_WATCHDOG_NOTIFY_INTERVAL",
        "VPN_MAX_CACHE_DB_BYTES",
        "VPN_CTL_LOCK_TIMEOUT",
        "VPN_SYNC_TIMEZONE",
        "VPN_SYNC_LOCALE",
        "VPN_GEOIP_API_URL",
    }
)
_DISALLOWED_ENV_SUFFIXES = ("_TEST", "_SKIP_VERIFY", "_DRY_RUN")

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
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$"
)
_DNS_REJECT_QTYPES: List[str] = ["A", "AAAA", "CNAME", "HTTPS", "SVCB", "TXT", "SRV", "MX"]
_DOCKER_BRIDGE_PREFIXES: Tuple[str, ...] = ("docker0", "br-", "podman", "cni", "virbr")


def get_ipv6_mode(env: Optional[Mapping[str, str]] = None) -> str:
    """Return validated VPN_IPV6_MODE ('block' default or 'tunnel')."""
    env_map = os.environ if env is None else env
    raw = str(env_map.get("VPN_IPV6_MODE") or "block").strip().lower()
    if raw == "tun":
        return "tunnel"
    if raw in VALID_IPV6_MODES:
        return raw
    log(f"Warning: unknown VPN_IPV6_MODE '{raw}'; defaulting to 'block'")
    return "block"


def get_bootstrap_dns_servers(env: Optional[Mapping[str, str]] = None) -> Tuple[str, ...]:
    """Return validated IPv4 bootstrap DNS servers from VPN_BOOTSTRAP_DNS (default 1.1.1.1, 8.8.8.8)."""
    env_map = os.environ if env is None else env
    raw = str(env_map.get("VPN_BOOTSTRAP_DNS") or "").strip()
    if not raw:
        return DEFAULT_BOOTSTRAP_DNS
    valid: List[str] = []
    for tok in raw.split(","):
        cand = tok.strip()
        if not cand:
            continue
        try:
            ip = ipaddress.IPv4Address(cand)
            if not (ip.is_loopback or ip.is_unspecified or ip.is_multicast):
                valid.append(str(ip))
        except ValueError:
            continue
    return tuple(dict.fromkeys(valid)) or DEFAULT_BOOTSTRAP_DNS


def get_doh_servers(env: Optional[Mapping[str, str]] = None) -> Tuple[str, ...]:
    """Return validated DoH server IPv4/host entries from VPN_DOH_SERVERS (default 1.1.1.1, 1.0.0.1)."""
    env_map = os.environ if env is None else env
    raw = str(env_map.get("VPN_DOH_SERVERS") or "").strip()
    if not raw:
        return DEFAULT_DOH_SERVERS
    valid: List[str] = []
    for tok in raw.split(","):
        cand = tok.strip()
        if not cand or is_ssrf_host(cand):
            continue
        valid.append(cand)
    return tuple(dict.fromkeys(valid)) or DEFAULT_DOH_SERVERS


def get_probe_urls(env: Optional[Mapping[str, str]] = None) -> Tuple[str, ...]:
    """Return validated HTTPS-only 204 probe URLs from VPN_PROBE_URLS."""
    env_map = os.environ if env is None else env
    raw = str(env_map.get("VPN_PROBE_URLS") or "").strip()
    if not raw:
        return DEFAULT_PROBE_URLS
    valid: List[str] = []
    for tok in raw.split(","):
        cand = tok.strip()
        if not cand:
            continue
        parsed = urllib.parse.urlsplit(cand)
        if parsed.scheme.lower() == "https" and parsed.hostname and not is_ssrf_host(parsed.hostname):
            valid.append(cand)
    return tuple(dict.fromkeys(valid)) or DEFAULT_PROBE_URLS


def _is_allowed_vpn_env_key(key: str) -> bool:
    if not key or key not in ALLOWED_VPN_ENV_KEYS:
        return False
    if key.startswith(("LD_", "HOST_VPN_", "VPN_MOCK_")):
        return False
    if key.endswith(_DISALLOWED_ENV_SUFFIXES):
        return False
    return True


def load_host_vpn_env(
    env_path: Optional[str] = None,
    *,
    apply_to_environ: bool = True,
) -> Dict[str, str]:
    """
    Safely parse `/etc/devinfra-vpn/vpn.env` without shell execution (OPS-04, CTL-12):
    - Uses `os.lstat` (rejects symlinks and non-regular files).
    - Requires owner UID 0 and mode 0600 (no group/other bits) when running as root;
      mode not group/world-writable when non-root.
    - Loads strictly allowlisted `VPN_*` keys; caller environment variables always win.
    """
    path = (env_path or os.environ.get("HOST_VPN_ENV_FILE") or os.path.join(ETC_DIR, "vpn.env")).strip()
    if not path or not os.path.lexists(path):
        return {}
    try:
        st = os.lstat(path)
    except OSError:
        return {}
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        log(f"Refusing to load {path}: must be a regular non-symlink file")
        return {}
    mode = stat.S_IMODE(st.st_mode)
    if os.geteuid() == 0:
        if st.st_uid != 0:
            log(f"Refusing to load {path}: owner UID={st.st_uid} (must be root/0)")
            return {}
        if (mode & 0o077) != 0:
            log(f"Refusing to load {path}: insecure permissions {oct(mode)} (must be 0600)")
            return {}
    elif (mode & 0o022) != 0:
        log(f"Refusing to load {path}: insecure permissions {oct(mode)} (must not be group/world writable)")
        return {}

    loaded: Dict[str, str] = {}
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
        with os.fdopen(fd, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except OSError as exc:
        log(f"Refusing to load {path}: {exc}")
        return {}

    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key_part, val_part = line.split("=", 1)
        key = key_part.strip()
        if key.startswith("export "):
            key = key[len("export ") :].strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            continue
        if not _is_allowed_vpn_env_key(key):
            log(f"Ignoring disallowed env key '{key}' in {path}")
            continue
        val = val_part.strip()
        if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
            val = val[1:-1]
        if "\x00" in val or "\r" in val or "\n" in val:
            continue
        loaded[key] = val
        if apply_to_environ and key not in os.environ:
            os.environ[key] = val
    return loaded


def log(msg: str) -> None:
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{ts}] [host-vpn-updater] {msg}", flush=True)


def sanitize_proxy_env() -> None:
    """Drop inherited system proxy env vars so internal fetches never loop into host proxies."""
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        os.environ.pop(key, None)


def is_truthy(val: Any) -> bool:
    if val is None:
        return False
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return val != 0
    return str(val).strip().lower() in {"1", "true", "yes", "on"}


def is_ip_literal(host: str) -> bool:
    """Return True if host is a literal IPv4 or IPv6 address (including bracketed IPv6)."""
    cand = (host or "").strip()
    if not cand:
        return False
    if cand.startswith("[") and cand.endswith("]"):
        cand = cand[1:-1]
    if not cand:
        return False
    try:
        ipaddress.ip_address(cand)
        return True
    except ValueError:
        return False


def get_sync_timezone(env: Optional[Mapping[str, str]] = None) -> bool:
    """Return whether GeoIP timezone synchronization is enabled (default True)."""
    env_map = os.environ if env is None else env
    raw = env_map.get("VPN_SYNC_TIMEZONE")
    if raw is None or str(raw).strip() == "":
        return is_truthy(DEFAULT_SYNC_TIMEZONE)
    return is_truthy(raw)


def get_sync_locale(env: Optional[Mapping[str, str]] = None) -> bool:
    """Return whether GeoIP locale synchronization is enabled (default False)."""
    env_map = os.environ if env is None else env
    raw = env_map.get("VPN_SYNC_LOCALE")
    if raw is None or str(raw).strip() == "":
        return is_truthy(DEFAULT_SYNC_LOCALE)
    return is_truthy(raw)


def get_tun_auto_redirect(env: Optional[Mapping[str, str]] = None) -> bool:
    """Return whether opt-in sing-box tun-in.auto_redirect is enabled (default False)."""
    env_map = os.environ if env is None else env
    raw = env_map.get("VPN_TUN_AUTO_REDIRECT")
    if raw is None or str(raw).strip() == "":
        return is_truthy(DEFAULT_TUN_AUTO_REDIRECT)
    return is_truthy(raw)


def get_geoip_api_url(env: Optional[Mapping[str, str]] = None) -> str:
    """Return configured VPN_GEOIP_API_URL or DEFAULT_GEOIP_API_URL when unset/empty."""
    env_map = os.environ if env is None else env
    raw = str(env_map.get("VPN_GEOIP_API_URL") or "").strip()
    return raw or DEFAULT_GEOIP_API_URL


def safe_port(raw: Optional[str], default: int) -> int:
    try:
        num = int(str(raw or "").strip())
        if 1 <= num <= 65535:
            return num
    except ValueError:
        pass
    return default


def _is_blocked_ip_obj(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        if _is_blocked_ip_obj(ip.ipv4_mapped):
            return True
    if (
        ip.is_loopback
        or ip.is_unspecified
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_private
        or ip.is_reserved
    ):
        return True
    for net in _METADATA_NETWORKS:
        if ip.version == net.version and ip in net:
            return True
    return False


def is_ssrf_host(host: str) -> bool:
    """
    Reject loopback, unspecified, link-local, private, reserved, multicast, cloud metadata
    (incl. 100.100.100.200/32 & fd00:ec2::254/128), IDNA/fullwidth homographs, and
    non-canonical IPv4 forms (hex/octal/decimal/shortened inet_aton forms) (SUB-04).
    """
    if not host:
        return True
    raw = str(host).strip()
    if not raw or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return True
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    if "%" in raw:
        return True

    norm = unicodedata.normalize("NFKC", raw).replace("。", ".").strip().rstrip(".").lower()
    if not norm:
        return True
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in norm):
        return True

    if norm in {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata.goog",
    }:
        return True
    if norm.endswith(".localhost") or norm.endswith(".localdomain"):
        return True

    try:
        ip = ipaddress.ip_address(norm)
        return _is_blocked_ip_obj(ip)
    except ValueError:
        pass

    # IDNA-normalize non-ASCII hosts (e.g. fullwidth digits/letters) before inet_aton / label checks
    try:
        ascii_host = norm.encode("idna").decode("ascii").lower().rstrip(".")
    except (UnicodeError, ValueError):
        return True
    if not ascii_host:
        return True
    if ascii_host in {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata.goog",
    } or ascii_host.endswith(".localhost"):
        return True

    try:
        ip = ipaddress.ip_address(ascii_host)
        return _is_blocked_ip_obj(ip)
    except ValueError:
        pass

    # Reject alternate IPv4 notations accepted by socket.inet_aton (0x7f000001, 2130706433, 127.1, 0177.0.0.1)
    try:
        packed = socket.inet_aton(ascii_host)
        canon_ip = ipaddress.IPv4Address(packed)
        if ascii_host != str(canon_ip) or _is_blocked_ip_obj(canon_ip):
            return True
    except OSError:
        pass

    return False


_TAG_CRLF_RE = re.compile(r"[\r\n\t]+")
_TAG_STRIP_RE = re.compile(r"[^\w\-\.\s\(\)\[\]/:+@]+")
_TAG_WS_RE = re.compile(r"\s+")


def sanitize_tag(raw_tag: str, fallback: str) -> str:
    tag = urllib.parse.unquote(raw_tag or "").strip()
    tag = _TAG_CRLF_RE.sub(" ", tag)
    tag = _TAG_STRIP_RE.sub("", tag)
    tag = _TAG_WS_RE.sub(" ", tag).strip()
    return tag[:64] if tag else fallback


def is_low_priority_tag(tag: str) -> bool:
    return bool(LOW_PRIORITY_TAG_RE.search(tag or ""))


def is_lte_node(tag: str) -> bool:
    return bool(LTE_NODE_TAG_RE.search(tag or ""))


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

        # Require UP state when link flags are present (avoid treating DOWN tailscale0/tun0 as active)
        flags_tok = parts[2] if len(parts) > 2 else ""
        is_explicit_down = flags_tok.startswith("<") and flags_tok.endswith(">") and "UP" not in flags_tok.strip("<>").split(",")
        if (
            not is_explicit_down
            and not iface.startswith("tunl")
            and iface.startswith(("tailscale", "wg", "tun", "tap", "nordlynx", "ppp", "zt", "mullvad", "proton"))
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


def subtract_cidrs(cidrs: Sequence[str], blocked: Sequence[str] = METADATA_BLOCK_CIDRS) -> List[str]:
    """Subtract blocked metadata CIDRs from any IPv4/IPv6 CIDR list so TUN never bypasses metadata blocks."""
    blocked_nets = [ipaddress.ip_network(b, strict=False) for b in blocked]
    result: List[str] = []
    seen = set()
    for raw in cidrs:
        try:
            cur_nets = [ipaddress.ip_network(str(raw).strip(), strict=False)]
        except ValueError:
            continue
        for bnet in blocked_nets:
            next_nets = []
            for cnet in cur_nets:
                if cnet.version == bnet.version and cnet.overlaps(bnet):
                    if cnet.subnet_of(bnet):
                        continue
                    next_nets.extend(cnet.address_exclude(bnet))
                else:
                    next_nets.append(cnet)
            cur_nets = next_nets
        for out_net in cur_nets:
            s = str(out_net)
            if s not in seen:
                seen.add(s)
                result.append(s)
    return result


def validate_lan_allow_cidrs(raw: str) -> Tuple[List[str], List[str]]:
    """
    Validate comma-separated VPN_LAN_ALLOW_CIDRS strictly (D6, CTL-09):
    - Accepts ONLY subnets contained within RFC1918, RFC3927 link-local, IPv6 ULA, or IPv6 LLA.
    - Rejects 0.0.0.0/0, ::/0, public CIDRs, and ANY CIDR overlapping the 6 metadata CIDRs.
    Returns (valid_cidrs, rejected_entries).
    """
    valid: List[str] = []
    rejected: List[str] = []
    seen = set()
    for chunk in (raw or "").split(","):
        tok = chunk.strip()
        if not tok:
            continue
        try:
            net = ipaddress.ip_network(tok, strict=False)
        except ValueError:
            rejected.append(tok)
            continue
        if net.prefixlen == 0:
            rejected.append(tok)
            continue
        allowed_supers = _ALLOWED_LAN_SUPERNETS_V4 if net.version == 4 else _ALLOWED_LAN_SUPERNETS_V6
        if not any(net.subnet_of(sup) for sup in allowed_supers):
            rejected.append(tok)
            continue
        if any(net.version == b.version and net.overlaps(b) for b in _METADATA_NETWORKS):
            rejected.append(tok)
            continue
        canon = str(net)
        if canon not in seen:
            seen.add(canon)
            valid.append(canon)
    return valid, rejected


def compute_route_exclude_addresses(
    allow_lan: bool = True,
    docker_mode: str = "auto",
    coexist_vpn: str = "safe",
    host_info: Optional[Dict[str, Any]] = None,
    lan_allow_cidrs: Optional[str] = None,
) -> List[str]:
    """
    Build sing-box tun-in.route_exclude_address list for a Linux host (D2, D5, D6):
    - Always excludes loopback (127.0.0.0/8, ::1/128).
    - Excludes safe RFC1918 + IPv6 LLA (or validated VPN_LAN_ALLOW_CIDRS) when VPN_ALLOW_LAN=1.
    - Excludes auto-detected Docker/Podman/Libvirt bridge CIDRs when VPN_DOCKER_MODE != off.
    - Excludes Tailscale CGNAT (100.64.0.0/10 minus 100.100.100.200/32) + IPv6 ULA when Tailscale is UP & safe.
    - Unconditionally subtracts all 6 metadata CIDRs.
    """
    info = inspect_host_interfaces() if host_info is None else host_info
    excludes: List[str] = list(LOOPBACK_EXCLUDE_CIDRS)

    if allow_lan:
        raw_custom = (lan_allow_cidrs or "").strip()
        if raw_custom:
            custom_ok, custom_bad = validate_lan_allow_cidrs(raw_custom)
            if custom_bad:
                log(f"Rejected unsafe VPN_LAN_ALLOW_CIDRS entries: {', '.join(custom_bad)}")
            excludes.extend(custom_ok)
        else:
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
            if TAILSCALE_IPV6_CIDR not in excludes:
                excludes.append(TAILSCALE_IPV6_CIDR)

    # Subtract all 6 cloud/host metadata CIDRs unconditionally (e.g. 100.100.100.200/32 out of 100.64.0.0/10)
    return subtract_cidrs(excludes, METADATA_BLOCK_CIDRS)


def parse_upstream_proxy(raw_url: str) -> Optional[Dict[str, Any]]:
    """
    Parse optional VPN_UPSTREAM_PROXY (http:// or socks5://) into a sing-box outbound
    with routing_mark=255 so sing-box can chain cleanly over a pre-existing corporate/local proxy (D5).
    """
    raw = (raw_url or "").strip()
    if not raw:
        return None
    if any(ch in raw for ch in ("\r", "\n", "\x00")):
        raise ValueError("Invalid control characters in VPN_UPSTREAM_PROXY")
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
    try:
        parsed_port = parsed.port
    except ValueError:
        raise ValueError(f"Invalid VPN_UPSTREAM_PROXY port for host {host!r}") from None
    port = default_port if parsed_port is None else parsed_port
    if not host or not (1 <= port <= 65535):
        raise ValueError(f"Invalid VPN_UPSTREAM_PROXY endpoint host={host!r} port={port}")

    ob: Dict[str, Any] = {
        "type": ob_type,
        "tag": "upstream-proxy",
        "server": host,
        "server_port": port,
        "routing_mark": DEFAULT_FWMARK,
    }
    # ST-4: attach domain_resolver when upstream proxy server is a hostname (e.g. proxy.corp.local)
    if not is_ip_literal(host):
        ob["domain_resolver"] = "dns-direct"
    if parsed.username:
        ob["username"] = urllib.parse.unquote(parsed.username)
    if parsed.password:
        ob["password"] = urllib.parse.unquote(parsed.password)
    return ob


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
    if invalid_entries:
        log(f"Warning: ignored invalid VPN_AGENT_POLICY entries: {', '.join(invalid_entries)}")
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


def apply_agent_policy_rules(
    cfg: Dict[str, Any],
    policy_info: Dict[str, Any],
    *,
    allow_lan: bool = True,
    ipv6_mode: str = "block",
) -> None:
    if policy_info.get("policy") != "allowlist":
        return

    exact_domains: List[str] = list(policy_info.get("exact_domains") or [])
    suffix_domains: List[str] = list(policy_info.get("suffix_domains") or [])

    route = cfg.setdefault("route", {})
    base_rules: List[Dict[str, Any]] = [
        {"action": "sniff"},
        {"inbound": "dns-in", "action": "hijack-dns"},
        {"protocol": "dns", "action": "hijack-dns"},
        {"ip_cidr": list(METADATA_BLOCK_CIDRS), "action": "reject"},
    ]
    if ipv6_mode == "block":
        base_rules.append({"ip_version": 6, "action": "reject"})
    if allow_lan:
        base_rules.append({"ip_is_private": True, "outbound": "direct"})
    if exact_domains:
        base_rules.append({"domain": exact_domains, "outbound": "proxy-select"})
    if suffix_domains:
        base_rules.append({"domain_suffix": suffix_domains, "outbound": "proxy-select"})
    # Reject ALL remaining traffic (including ICMP) in allowlist mode (SB-07)
    base_rules.append({"action": "reject"})
    route["rules"] = base_rules

    dns = cfg.setdefault("dns", {})
    dns_server_tags = {
        str(srv.get("tag")) for srv in (dns.get("servers") or []) if isinstance(srv, dict) and srv.get("tag")
    }
    remote_tag = "dns-remote" if "dns-remote" in dns_server_tags else str(dns.get("final") or "")
    dns_rules: List[Dict[str, Any]] = []
    if remote_tag and remote_tag in dns_server_tags:
        if exact_domains:
            dns_rules.append({"domain": exact_domains, "server": remote_tag})
        if suffix_domains:
            dns_rules.append({"domain_suffix": suffix_domains, "server": remote_tag})
    dns_rules.append({"query_type": list(_DNS_REJECT_QTYPES), "action": "reject"})
    dns["rules"] = dns_rules


def fsync_dir(dir_path: str) -> None:
    try:
        dfd = os.open(dir_path, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def write_atomic_bytes(path: str, data: bytes, mode: int = 0o600) -> None:
    """Atomically write bytes with mkstemp, O_NOFOLLOW check, fchmod, fsync, replace, and dir fsync (SUB-08)."""
    parent = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(parent, exist_ok=True)
    if os.path.lexists(path) and stat.S_ISLNK(os.lstat(path).st_mode):
        raise PermissionError(f"Refusing to overwrite symlink: {path}")
    fd, tmp_path = tempfile.mkstemp(prefix=f".{os.path.basename(path)}.", dir=parent)
    try:
        os.fchmod(fd, mode)
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        fd = -1
        if os.path.lexists(path) and stat.S_ISLNK(os.lstat(path).st_mode):
            raise PermissionError(f"Refusing to overwrite symlink: {path}")
        os.replace(tmp_path, path)
        fsync_dir(parent)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            if os.path.lexists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        raise


def write_policy_state(policy_info: Dict[str, Any]) -> None:
    try:
        os.makedirs(RUN_VPN_DIR, exist_ok=True)
        path = os.path.join(RUN_VPN_DIR, "policy")
        write_atomic_bytes(path, (policy_info.get("summary", "open") + "\n").encode("utf-8"), mode=0o644)

        json_path = os.path.join(RUN_VPN_DIR, "policy.json")
        payload = {"schema_version": SCHEMA_VERSION, **policy_info}
        raw = (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        write_atomic_bytes(json_path, raw, mode=0o644)
    except OSError:
        pass


def read_text_file(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def write_secure_json(path: str, data: Dict[str, Any]) -> None:
    raw = (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    write_atomic_bytes(path, raw, mode=0o600)


def file_sha256(path: str) -> str:
    if not os.path.isfile(path):
        return ""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(65536), b""):
            h.update(block)
    return h.hexdigest()


def ensure_clash_secret(run_vpn_dir: Optional[str] = None) -> str:
    """
    Create or return `/run/devinfra-vpn/clash_secret` strictly `0600 root:root` (D4, SUB-14).
    Never chowns to `vpnstatus` and never widens permissions to 0640.
    """
    base_dir = run_vpn_dir or RUN_VPN_DIR
    secret_path = os.path.join(base_dir, "clash_secret")
    if os.path.lexists(secret_path) and not stat.S_ISLNK(os.lstat(secret_path).st_mode):
        existing = read_text_file(secret_path)
        if existing:
            try:
                st = os.lstat(secret_path)
                if stat.S_IMODE(st.st_mode) != 0o600:
                    os.chmod(secret_path, 0o600)
            except OSError as exc:
                log(f"Warning: could not enforce 0600 on {secret_path}: {exc}")
            return existing
    generated = secrets.token_hex(24)
    try:
        write_atomic_bytes(secret_path, (generated + "\n").encode("utf-8"), mode=0o600)
    except OSError as exc:
        log(f"Warning: failed to persist clash_secret to {secret_path}: {exc}")
    return generated
