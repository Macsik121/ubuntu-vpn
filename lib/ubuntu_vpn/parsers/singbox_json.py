"""ubuntu-vpn module: ubuntu_vpn.parsers.singbox_json (Python 3.10+ stdlib only)."""

from __future__ import annotations

import json
from typing import Any, Dict, Optional

from ubuntu_vpn.config import is_ip_literal, is_ssrf_host, safe_port, sanitize_tag

_UNTRUSTED_OUTBOUND_FIELDS = (
    "detour",
    "domain_strategy",
    "routing_mark",
    "bind_interface",
    "inet4_bind_address",
    "inet6_bind_address",
)


def _has_ctrl(val: str) -> bool:
    return any(ch in ("\x00", "\r", "\n") for ch in (val or ""))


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
        if not host or not priv_key or not pub_key or not (1 <= port <= 65535) or _has_ctrl(host) or _has_ctrl(priv_key) or _has_ctrl(pub_key):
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
            "mtu": max(1200, min(1420, safe_port(str(ob.get("mtu") or "1280"), 1280))),
        }
        if not is_ip_literal(host):
            wg_node["domain_resolver"] = "dns-direct"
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
    if not host or not (1 <= port <= 65535) or _has_ctrl(host):
        stats["skipped_invalid"] += 1
        return None
    if is_ssrf_host(host):
        stats["skipped_ssrf"] += 1
        return None

    tls = ob.get("tls") if isinstance(ob.get("tls"), dict) else {}
    if bool(tls.get("insecure", False)) and not allow_insecure:
        stats["skipped_insecure"] += 1
        return None
    if _has_ctrl(str(tls.get("server_name") or "")) or _has_ctrl(str(ob.get("uuid") or "")) or _has_ctrl(str(ob.get("password") or "")):
        stats["skipped_invalid"] += 1
        return None
    if ptype == "vless":
        encryption = str(ob.get("encryption") or "").strip().lower()
        if encryption and encryption != "none":
            stats["skipped_vless_enc"] = stats.get("skipped_vless_enc", 0) + 1
            stats["skipped_unsupported"] = stats.get("skipped_unsupported", 0) + 1
            return None
        # SUB-05: reject plaintext VLESS when VPN_ALLOW_INSECURE=0
        if not bool(tls.get("enabled", False)) and not allow_insecure:
            stats["skipped_insecure"] += 1
            return None

    cleaned = json.loads(json.dumps(ob))
    if ptype == "vless":
        cleaned.pop("encryption", None)
    cleaned["tag"] = sanitize_tag(str(ob.get("tag") or ""), f"{ptype}-{host}-{port}")
    cleaned["server"] = host
    cleaned["server_port"] = port
    if is_ip_literal(host):
        cleaned.pop("domain_resolver", None)
    else:
        cleaned["domain_resolver"] = "dns-direct"
    # V3-NEW-21: strip untrusted routing/binding fields from external sing-box subscriptions
    for field in _UNTRUSTED_OUTBOUND_FIELDS:
        cleaned.pop(field, None)
    return cleaned
