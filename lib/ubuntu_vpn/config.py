"""ubuntu-vpn module: ubuntu_vpn.config (Python 3.10+ stdlib only)."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import secrets
import subprocess
import time
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from ubuntu_vpn import SCHEMA_VERSION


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
    if not cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        return True
    if ":" in cleaned or cleaned.replace(".", "").isdigit():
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

        json_path = os.path.join(RUN_VPN_DIR, "policy.json")
        json_tmp = json_path + ".tmp"
        payload = {"schema_version": SCHEMA_VERSION, **policy_info}
        with open(json_tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
            f.write("\n")
        os.chmod(json_tmp, 0o644)
        os.replace(json_tmp, json_path)
    except OSError:
        pass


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
