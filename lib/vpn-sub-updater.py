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
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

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
ACTIVE_NODE_META_FILENAME = "active_node.json"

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


def is_truthy(val: Optional[str]) -> bool:
    if val is None:
        return False
    return val.strip().lower() in {"1", "true", "yes", "on"}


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


def decode_subscription_payload(raw_bytes: bytes) -> List[str]:
    """Decode plain URI list or base64-encoded URI list into raw URI lines."""
    text = raw_bytes.decode("utf-8", errors="ignore").strip()
    if not text:
        return []

    def extract_uris(content: str) -> List[str]:
        return [
            line.strip()
            for line in content.splitlines()
            if line.strip() and "://" in line and not line.strip().startswith("#")
        ]

    direct_lines = extract_uris(text)
    if direct_lines:
        return direct_lines

    compact = re.sub(r"\s+", "", text)
    padding = (-len(compact)) % 4
    padded = compact + ("=" * padding)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = decoder(padded).decode("utf-8", errors="ignore")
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
    elif net_type not in {"tcp", ""}:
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
        "skipped_filtered": 0,
        "skipped_duplicate": 0,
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
            node.get("uuid") or node.get("password") or "",
            (node.get("tls") or {}).get("server_name", ""),
            (node.get("transport") or {}).get("service_name", ""),
        )
        if dedup_key in seen_keys:
            stats["skipped_duplicate"] += 1
            continue
        seen_keys.add(dedup_key)
        parsed_nodes.append(node)

    order = [p.strip().lower() for p in (protocol_order or ["vless", "hysteria2"]) if p.strip()]
    capped = _select_balanced_nodes(parsed_nodes, order, max_nodes=max_nodes)
    _assign_unique_tags(capped)
    stats["selected"] = len(capped)
    return capped, stats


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
        *node_outbounds,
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


def fetch_subscription_bytes(
    url: str,
    max_bytes: int = MAX_SUB_BYTES,
    timeout: int = FETCH_TIMEOUT,
    use_fwmark: bool = False,
    upstream_proxy_url: str = "",
) -> bytes:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported subscription scheme: {parsed.scheme}")
    if is_ssrf_host(parsed.hostname or ""):
        raise ValueError("Subscription URL points to a blocked local/private host")

    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "sing-box/1.12.8 (devinfra-host-vpn)",
            "Accept": "text/plain, */*",
        },
    )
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


def run_bootstrap_cmd(action: str, arg: Optional[str] = None) -> None:
    if not os.path.exists(VPN_CTL_BIN):
        return
    cmd = [VPN_CTL_BIN, action]
    if arg:
        cmd.append(arg)
    try:
        subprocess.run(cmd, capture_output=True, text=True, timeout=10)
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
            probed, probed_n, reachable_n = probe_reachable_nodes(
                auto_pool,
                protocol_order=protocol_order,
                max_nodes=1,
            )
            best = probed[0] if probed else auto_pool[0]
            log(
                f"Single-node cold-start probe: probed={probed_n} reachable={reachable_n} "
                f"picked='{best['tag']}'"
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

            # Revoke temporary bootstrap rule strictly BEFORE probing or restarting sing-box
            if bootstrap_opened:
                run_bootstrap_cmd("bootstrap-revoke")
                bootstrap_opened = False

            uris = decode_subscription_payload(raw_bytes)
            # v2: parse ALL valid non-SSRF servers (500+) into the persistent catalog
            all_nodes, stats = parse_subscription_uris(
                uris,
                allow_insecure=s["allow_insecure"],
                node_filter=s["node_filter"],
                node_exclude=s["node_exclude"],
                protocol_order=s["protocol_order"],
                max_nodes=0,
            )

            catalog_updated_at = ""
            if all_nodes and not export_sfa_path:
                catalog_updated_at = save_node_catalog(all_nodes, state_dir=STATE_DIR)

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
                )

            lte_count = sum(1 for n in all_nodes if is_lte_node(n["tag"]))
            log(
                f"Parsed subscription: total={stats['total_uris']} catalog={len(all_nodes)} "
                f"(lte={lte_count}) active_outbounds={len(nodes)} default={chosen_default} "
                f"pin_mode={pin_mode} skipped_insecure={stats['skipped_insecure']} "
                f"skipped_ssrf={stats['skipped_ssrf']} skipped_filtered={stats['skipped_filtered']} "
                f"skipped_dup={stats['skipped_duplicate']}"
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


def list_catalog_nodes(filter_text: str = "", no_lte: bool = False) -> int:
    """List ALL nodes from the persistent 500+ server catalog (preserving original 1-based indices)."""
    catalog, updated_at = load_node_catalog(STATE_DIR)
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
    active_label = f"#{active_idx} {active_sel}" if active_idx else active_sel
    upd_part = f" | updated: {updated_at}" if updated_at else ""
    print(f"Catalog: {len(catalog)} servers ({lte_total} LTE){upd_part} | Active: {active_label} [{pin_mode}]")

    needle = (filter_text or "").strip().lower()
    matched = 0
    for idx, node in enumerate(catalog, 1):
        tag = str(node.get("tag") or "")
        proto = str(node.get("type") or "?")
        lte = is_lte_node(tag)
        if no_lte and lte:
            continue
        if needle and needle not in tag.lower() and needle not in proto.lower():
            continue
        mark = "*" if tag == active_sel else " "
        lte_badge = " [LTE]" if lte else ""
        print(f" {mark} {idx:4d}. [{proto:<9}] {tag}{lte_badge}")
        matched += 1

    if needle or no_lte:
        print(f"Showing {matched} of {len(catalog)} servers (use the exact #number with 'sudo vpn-ctl select <num>').")
    else:
        print("Tip: filter with 'sudo vpn-ctl list <country|text>' or 'sudo vpn-ctl list --no-lte' | switch: 'sudo vpn-ctl select <num|tag>'")
    return 0


def activate_catalog_node(selector: str, skip_validate: bool = False) -> Tuple[bool, str, str]:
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
    parser.add_argument("--list", action="store_true", help="List all servers in the full catalog")
    parser.add_argument("--filter", default="", help="Filter servers by substring when using --list")
    parser.add_argument("--no-lte", action="store_true", help="Hide LTE/mobile servers when using --list")
    parser.add_argument("--activate", default="", help="Activate any server from the full catalog by #index or tag")
    parser.add_argument("--sync-meta", action="store_true", help="Rebuild non-secret active_node.json from disk")
    args = parser.parse_args()

    if args.list:
        return list_catalog_nodes(filter_text=args.filter, no_lte=args.no_lte)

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
