"""ubuntu-vpn module: ubuntu_vpn.catalog (Python 3.10+ stdlib only)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import time
import urllib.parse
from typing import Any, Dict, List, Mapping, Optional, Tuple

from ubuntu_vpn import SCHEMA_VERSION
from ubuntu_vpn.locking import LockTimeoutError, acquire_metrics_lock
from ubuntu_vpn.config import (
    ACTIVE_NODE_META_FILENAME,
    CATALOG_FILENAME,
    METRICS_FILENAME,
    RAW_URIS_FILENAME,
    RUN_VPN_DIR,
    STATE_DIR,
    is_lte_node,
    is_truthy,
    read_text_file,
    write_secure_json,
)
from ubuntu_vpn.reputation import (
    classify_ip_reputation,
    format_ip_reputation_badge,
    format_latency_badge,
    is_clean_metric,
    upsert_ip_reputation_cache,
)

INTERNAL_CATALOG_NODE_KEYS: Tuple[str, ...] = (
    "source",
    "node_id",
    "raw_tag",
    "source_profile",
    "detour_chain",
)


def strip_internal_node_fields(node: Mapping[str, Any]) -> Dict[str, Any]:
    """Return a deep copy of a catalog node with internal ubuntu-vpn metadata stripped for sing-box."""
    cleaned: Dict[str, Any] = json.loads(json.dumps(dict(node)))
    for key in INTERNAL_CATALOG_NODE_KEYS:
        cleaned.pop(key, None)
    return cleaned


def materialize_node_with_detours(
    node: Mapping[str, Any],
    detour_prefix: str,
    upstream_tag: str = "",
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """
    Strip internal metadata from `node` and expand any internal `detour_chain` hops
    (from Xray `sockopt.dialerProxy`) into standalone helper sing-box outbounds with
    deterministic tags `<detour_prefix>_0`, `<detour_prefix>_1`, ...
    Helper outbounds must be placed in `cfg["outbounds"]` outside `proxy-select`/`auto-proxy`.
    """
    primary_ob = strip_internal_node_fields(node)
    raw_chain = node.get("detour_chain")
    helper_obs: List[Dict[str, Any]] = []
    if isinstance(raw_chain, list) and raw_chain:
        valid_hops = [strip_internal_node_fields(h) for h in raw_chain if isinstance(h, Mapping)]
        if valid_hops:
            for h_idx, hop_ob in enumerate(valid_hops):
                hop_ob["tag"] = f"{detour_prefix}_{h_idx}"
                helper_obs.append(hop_ob)
            primary_ob["detour"] = helper_obs[0]["tag"]
            for h_idx in range(len(helper_obs) - 1):
                helper_obs[h_idx]["detour"] = helper_obs[h_idx + 1]["tag"]
            if upstream_tag:
                helper_obs[-1]["detour"] = upstream_tag
            return primary_ob, helper_obs

    if upstream_tag:
        primary_ob["detour"] = upstream_tag
    return primary_ob, helper_obs


def _node_endpoint_hash_material(node: Mapping[str, Any]) -> str:
    proto = str(node.get("type") or "").strip().lower()
    server = str(node.get("server") or "").strip().lower()
    port = int(node.get("server_port") or 0)
    credential = str(
        node.get("uuid")
        or node.get("password")
        or node.get("private_key")
        or node.get("auth_str")
        or ""
    )
    flow = str(node.get("flow") or "").strip().lower()
    tls_cfg = node.get("tls") if isinstance(node.get("tls"), dict) else {}
    reality_cfg = tls_cfg.get("reality") if isinstance(tls_cfg.get("reality"), dict) else {}
    utls_cfg = tls_cfg.get("utls") if isinstance(tls_cfg.get("utls"), dict) else {}
    sni = str(tls_cfg.get("server_name") or "").strip().lower()
    pbk = str(reality_cfg.get("public_key") or "").strip()
    sid = str(reality_cfg.get("short_id") or "").strip()
    insec = "1" if tls_cfg.get("insecure") else ""
    fp = str(utls_cfg.get("fingerprint") or "").strip().lower()
    tr_cfg = node.get("transport") if isinstance(node.get("transport"), dict) else {}
    tr_type = str(tr_cfg.get("type") or "").strip().lower()
    path = str(tr_cfg.get("path") or tr_cfg.get("service_name") or "").strip()
    tr_host = ""
    if isinstance(tr_cfg.get("headers"), dict):
        tr_host = str(tr_cfg["headers"].get("Host") or tr_cfg["headers"].get("host") or "").strip().lower()
    elif isinstance(tr_cfg.get("host"), list):
        tr_host = ",".join(str(x).strip().lower() for x in tr_cfg["host"] if str(x).strip())
    elif tr_cfg.get("host"):
        tr_host = str(tr_cfg["host"]).strip().lower()
    ed = str(int(tr_cfg.get("max_early_data") or 0)) if tr_cfg.get("max_early_data") else ""
    detours = node.get("detour_chain")
    detour_part = (
        "|".join(_node_endpoint_hash_material(h) for h in detours if isinstance(h, Mapping))
        if isinstance(detours, list) and detours
        else ""
    )
    return "\x1e".join(
        (proto, server, str(port), credential, flow, sni, pbk, sid, insec, fp, tr_type, path, tr_host, ed, detour_part)
    )


def compute_node_id(node: Mapping[str, Any], default_source: str = "default") -> str:
    """
    Deterministic 12-hex-char SHA-256 node identifier derived strictly from
    connection/routing fields (source, proto, server, port, credential, flow, TLS/Reality,
    transport, detour_chain). Invariant to display-tag renames and disambiguation prefixes.
    """
    source = str(node.get("source") or default_source).strip().lower() or "default"
    raw_key = f"{source}\x1f{_node_endpoint_hash_material(node)}"
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:12]


def _format_host_for_uri(server: str) -> str:
    srv = (server or "").strip()
    if ":" in srv and not srv.startswith("["):
        return f"[{srv}]"
    return srv


def node_to_share_uri(node: Mapping[str, Any]) -> str:
    """Serialize a catalog node back into a standard share URI compatible with NekoBox / v2rayNG."""
    proto = str(node.get("type") or "").strip().lower()
    tag = str(node.get("tag") or f"{proto}-node")
    frag = urllib.parse.quote(tag, safe="")
    host = _format_host_for_uri(str(node.get("server") or ""))
    port = int(node.get("server_port") or 443)
    tls = node.get("tls") if isinstance(node.get("tls"), dict) else {}
    reality = tls.get("reality") if isinstance(tls.get("reality"), dict) else {}
    utls = tls.get("utls") if isinstance(tls.get("utls"), dict) else {}
    tr = node.get("transport") if isinstance(node.get("transport"), dict) else {}
    tr_type = str(tr.get("type") or "").strip().lower()

    def _add_tr_params(params: List[Tuple[str, str]]) -> None:
        if tr_type in {"ws", "httpupgrade", "http"}:
            params.append(("type", "h2" if tr_type == "http" else tr_type))
            if tr.get("path"):
                params.append(("path", str(tr["path"])))
            hdr_host = ""
            if isinstance(tr.get("headers"), dict):
                hdr_host = str(tr["headers"].get("Host") or tr["headers"].get("host") or "")
            elif isinstance(tr.get("host"), list) and tr["host"]:
                hdr_host = str(tr["host"][0])
            elif isinstance(tr.get("host"), str):
                hdr_host = tr["host"]
            if hdr_host:
                params.append(("host", hdr_host))
        elif tr_type == "grpc":
            params.append(("type", "grpc"))
            if tr.get("service_name"):
                params.append(("serviceName", str(tr["service_name"])))
        else:
            params.append(("type", "tcp"))

    def _add_tls_params(params: List[Tuple[str, str]], include_security: bool = True) -> None:
        if reality.get("enabled"):
            if include_security:
                params.append(("security", "reality"))
            if tls.get("server_name"):
                params.append(("sni", str(tls["server_name"])))
            if utls.get("fingerprint"):
                params.append(("fp", str(utls["fingerprint"])))
            if reality.get("public_key"):
                params.append(("pbk", str(reality["public_key"])))
            if reality.get("short_id"):
                params.append(("sid", str(reality["short_id"])))
        elif tls.get("enabled"):
            if include_security:
                params.append(("security", "tls"))
            if tls.get("server_name"):
                params.append(("sni", str(tls["server_name"])))
            if utls.get("fingerprint"):
                params.append(("fp", str(utls["fingerprint"])))
            alpn = tls.get("alpn")
            if isinstance(alpn, list) and alpn:
                params.append(("alpn", ",".join(str(x) for x in alpn)))
            if tls.get("insecure"):
                params.append(("allowInsecure", "1"))
        elif include_security:
            params.append(("security", "none"))

    if proto == "vless":
        params: List[Tuple[str, str]] = [("encryption", "none")]
        if node.get("flow"):
            params.append(("flow", str(node["flow"])))
        _add_tls_params(params, include_security=True)
        _add_tr_params(params)
        q = urllib.parse.urlencode(params)
        return f"vless://{urllib.parse.quote(str(node.get('uuid') or ''), safe='')}@{host}:{port}?{q}#{frag}"

    if proto == "trojan":
        params = []
        _add_tls_params(params, include_security=True)
        _add_tr_params(params)
        q = urllib.parse.urlencode(params)
        return f"trojan://{urllib.parse.quote(str(node.get('password') or ''), safe='')}@{host}:{port}?{q}#{frag}"

    if proto == "hysteria2":
        params = []
        if tls.get("server_name"):
            params.append(("sni", str(tls["server_name"])))
        if tls.get("insecure"):
            params.append(("insecure", "1"))
        alpn = tls.get("alpn")
        if isinstance(alpn, list) and alpn:
            params.append(("alpn", ",".join(str(x) for x in alpn)))
        obfs = node.get("obfs") if isinstance(node.get("obfs"), dict) else {}
        if obfs.get("type"):
            params.append(("obfs", str(obfs["type"])))
            if obfs.get("password"):
                params.append(("obfs-password", str(obfs["password"])))
        q = urllib.parse.urlencode(params)
        q_part = f"?{q}" if q else ""
        return f"hysteria2://{urllib.parse.quote(str(node.get('password') or ''), safe='')}@{host}:{port}{q_part}#{frag}"

    if proto == "shadowsocks":
        method = str(node.get("method") or "aes-256-gcm")
        pwd = str(node.get("password") or "")
        userinfo = base64.urlsafe_b64encode(f"{method}:{pwd}".encode("utf-8")).decode("ascii").rstrip("=")
        return f"ss://{userinfo}@{host}:{port}#{frag}"

    if proto == "vmess":
        hdr_host = ""
        if isinstance(tr.get("headers"), dict):
            hdr_host = str(tr["headers"].get("Host") or tr["headers"].get("host") or "")
        elif isinstance(tr.get("host"), list) and tr["host"]:
            hdr_host = str(tr["host"][0])
        elif isinstance(tr.get("host"), str):
            hdr_host = tr["host"]
        v2_obj: Dict[str, Any] = {
            "v": "2",
            "ps": tag,
            "add": str(node.get("server") or ""),
            "port": str(port),
            "id": str(node.get("uuid") or ""),
            "aid": str(int(node.get("alter_id") or 0)),
            "scy": str(node.get("security") or "auto"),
            "net": "h2" if tr_type == "http" else (tr_type or "tcp"),
            "type": "none",
            "host": hdr_host,
            "path": str(tr.get("path") or tr.get("service_name") or ""),
            "tls": "tls" if tls.get("enabled") else "",
            "sni": str(tls.get("server_name") or ""),
            "fp": str(utls.get("fingerprint") or ""),
        }
        alpn = tls.get("alpn")
        if isinstance(alpn, list) and alpn:
            v2_obj["alpn"] = ",".join(str(x) for x in alpn)
        if tls.get("insecure"):
            v2_obj["allowInsecure"] = 1
        b64 = base64.b64encode(json.dumps(v2_obj, ensure_ascii=False).encode("utf-8")).decode("ascii")
        return f"vmess://{b64}"

    if proto == "tuic":
        params = [
            ("congestion_control", str(node.get("congestion_control") or "bbr")),
            ("udp_relay_mode", str(node.get("udp_relay_mode") or "native")),
        ]
        if tls.get("server_name"):
            params.append(("sni", str(tls["server_name"])))
        alpn = tls.get("alpn")
        if isinstance(alpn, list) and alpn:
            params.append(("alpn", ",".join(str(x) for x in alpn)))
        if tls.get("insecure"):
            params.append(("allow_insecure", "1"))
        q = urllib.parse.urlencode(params)
        u_uuid = urllib.parse.quote(str(node.get("uuid") or ""), safe="")
        u_pwd = urllib.parse.quote(str(node.get("password") or ""), safe="")
        return f"tuic://{u_uuid}:{u_pwd}@{host}:{port}?{q}#{frag}"

    if proto == "wireguard":
        addrs = node.get("local_address")
        addr_str = ",".join(str(a) for a in addrs) if isinstance(addrs, list) else str(addrs or "10.7.0.2/32")
        params = [
            ("publickey", str(node.get("peer_public_key") or "")),
            ("address", addr_str),
        ]
        if node.get("mtu"):
            params.append(("mtu", str(int(node["mtu"]))))
        res_b = node.get("reserved")
        if isinstance(res_b, list) and res_b:
            params.append(("reserved", ",".join(str(int(x)) for x in res_b)))
        if node.get("pre_shared_key"):
            params.append(("presharedkey", str(node["pre_shared_key"])))
        q = urllib.parse.urlencode(params)
        pk = urllib.parse.quote(str(node.get("private_key") or ""), safe="")
        return f"wireguard://{pk}@{host}:{port}?{q}#{frag}"

    return ""


def save_node_catalog(nodes: List[Dict[str, Any]], state_dir: Optional[str] = None) -> str:
    """Persist the complete parsed server catalog (all 500+ nodes) with 0600 permissions."""
    base_state = state_dir or STATE_DIR
    os.makedirs(base_state, exist_ok=True)
    for n in nodes:
        if isinstance(n, dict) and not n.get("node_id"):
            n["node_id"] = compute_node_id(n)
    updated_at = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    payload = {
        "schema_version": SCHEMA_VERSION,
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
        "schema_version": SCHEMA_VERSION,
        "tag": tag,
        "node_id": str(ob.get("node_id") or (compute_node_id(ob) if tag else "")),
        "source": str(ob.get("source") or ""),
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


def _node_matches_source(node: Mapping[str, Any], source_filter: str) -> bool:
    sf = (source_filter or "").strip().lower()
    if not sf:
        return True
    return str(node.get("source") or "default").strip().lower() == sf


def _find_catalog_node(
    catalog: List[Dict[str, Any]],
    selector: str,
    source_filter: str = "",
) -> Tuple[int, Optional[Dict[str, Any]]]:
    key = (selector or "").strip()
    if not key:
        return 0, None
    id_key = key[3:].strip().lower() if key.lower().startswith("id:") else key.lower()

    # 1. Exact node_id match
    for idx, node in enumerate(catalog, 1):
        if not _node_matches_source(node, source_filter):
            continue
        nid = str(node.get("node_id") or "").strip().lower()
        if nid and nid == id_key:
            return idx, node

    # 2. Exact tag match
    for idx, node in enumerate(catalog, 1):
        if not _node_matches_source(node, source_filter):
            continue
        if str(node.get("tag") or "") == key:
            return idx, node

    # 3. Exact raw_tag match (pre-disambiguation original server name, especially useful with --source)
    for idx, node in enumerate(catalog, 1):
        if not _node_matches_source(node, source_filter):
            continue
        if str(node.get("raw_tag") or "") == key:
            return idx, node

    # 4. Case-insensitive tag or raw_tag match
    key_lower = key.lower()
    for idx, node in enumerate(catalog, 1):
        if not _node_matches_source(node, source_filter):
            continue
        if str(node.get("tag") or "").lower() == key_lower or str(node.get("raw_tag") or "").lower() == key_lower:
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


def export_raw_subscription_uris(
    out_path: str,
    state_dir: Optional[str] = None,
    source_filter: str = "",
) -> int:
    """
    Export standard share URIs to stdout ('-') or a file (0600) for NekoBox / external client import.
    Synthesizes URIs directly from `nodes.catalog.json` when available (supporting XRAY_JSON,
    sing-box JSON, and `--source <name>` filtering), falling back to `nodes.uris.txt` otherwise.
    """
    base_state = state_dir or STATE_DIR
    catalog, _ = load_node_catalog(base_state)
    content = ""

    if catalog:
        filtered = [n for n in catalog if _node_matches_source(n, source_filter)]
        if source_filter and not filtered:
            sys.stderr.write(f"[vpn-ctl] ERROR: No catalog nodes found for source '{source_filter}'.\n")
            return 1
        exported = [u for u in (node_to_share_uri(n) for n in filtered) if u]
        if exported:
            content = "\n".join(exported) + "\n"

    if not content:
        if source_filter:
            sys.stderr.write(
                f"[vpn-ctl] No server catalog found for source '{source_filter}'. Run 'sudo vpn-ctl update' first.\n"
            )
            return 1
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
                "schema_version": SCHEMA_VERSION,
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
    if exit_ip:
        upsert_ip_reputation_cache({exit_ip: entry}, kind="exit_ip", state_dir=base_state)
    return entry


def list_catalog_nodes(
    filter_text: str = "",
    no_lte: bool = False,
    clean_only: bool = False,
    sort_results: bool = False,
    source_filter: str = "",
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
    tested_total = sum(
        1
        for n in catalog
        if str(n.get("tag") or "") in metrics or str(n.get("node_id") or "") in metrics
    )
    active_label = f"#{active_idx} {active_sel}" if active_idx else active_sel
    upd_part = f" | updated: {updated_at}" if updated_at else ""
    print(
        f"Catalog: {len(catalog)} servers ({lte_total} LTE, {tested_total} tested){upd_part} | "
        f"Active: {active_label} [{pin_mode}]"
    )

    has_named_sources = any(str(n.get("source") or "") not in {"", "default"} for n in catalog)
    needle = (filter_text or "").strip().lower()
    rows: List[Tuple[int, Dict[str, Any], Optional[Dict[str, Any]], bool]] = []
    for idx, node in enumerate(catalog, 1):
        if not _node_matches_source(node, source_filter):
            continue
        tag = str(node.get("tag") or "")
        proto = str(node.get("type") or "?")
        nid = str(node.get("node_id") or "")
        src_name = str(node.get("source") or "")
        lte = is_lte_node(tag)
        m = metrics.get(tag) or (metrics.get(nid) if nid else None)
        if no_lte and lte:
            continue
        if clean_only and not is_clean_metric(m):
            continue
        if (
            needle
            and needle not in tag.lower()
            and needle not in proto.lower()
            and needle not in nid.lower()
            and needle not in src_name.lower()
        ):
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
        src_name = str(node.get("source") or "")
        mark = "*" if tag == active_sel else " "
        lte_badge = " [LTE]" if lte else ""
        src_prefix = (
            f"[{src_name}] "
            if (has_named_sources and src_name and src_name != "default" and not tag.startswith(f"[{src_name}]"))
            else ""
        )
        display_name = f"{src_prefix}{tag}{lte_badge}"
        lat_s = format_latency_badge(m)
        rep_s = format_ip_reputation_badge(m)
        print(f" {mark} {idx:4d}. [{proto:<9}] {display_name:<42} | {lat_s} | {rep_s}")

    if needle or no_lte or clean_only or sort_results or source_filter:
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
