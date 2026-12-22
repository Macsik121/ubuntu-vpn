"""ubuntu-vpn module: ubuntu_vpn.builder (Python 3.10+ stdlib only)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from ubuntu_vpn.config import (
    DEFAULT_FWMARK,
    DEFAULT_TUN_ADDRESS,
    DEFAULT_TUN_IFACE,
    DEFAULT_TUN_IPV6_ADDRESS,
    DEFAULT_TUN_STACK,
    ETC_DIR,
    LAN_EXCLUDE_CIDRS,
    LOOPBACK_EXCLUDE_CIDRS,
    METADATA_BLOCK_CIDRS,
    RUN_VPN_DIR,
    SINGBOX_UNIT,
    SING_BOX_BIN,
    STATE_DIR,
    VALID_TUN_STACKS,
    VPN_CTL_BIN,
    apply_agent_policy_rules,
    compute_route_exclude_addresses,
    ensure_clash_secret,
    file_sha256,
    get_doh_servers,
    get_ipv6_mode,
    get_probe_urls,
    get_tun_auto_redirect,
    inspect_host_interfaces,
    is_ip_literal,
    is_truthy,
    log,
    parse_upstream_proxy,
    pick_safe_tun_address,
    read_text_file,
    resolve_agent_policy,
    safe_port,
    subtract_cidrs,
    tun_cidr_overlaps,
    write_secure_json,
)
from ubuntu_vpn.catalog import materialize_node_with_detours
from ubuntu_vpn.parsers.uris import _node_to_singbox_wireguard_endpoint
from ubuntu_vpn.sources import load_configured_sources

_META_OUTBOUND_TYPES = frozenset({"selector", "urltest", "direct", "block", "dns"})


def _enforce_outbound_domain_resolver(ob: Dict[str, Any]) -> None:
    """Enforce bootstrap-loop invariant: hostname servers use dns-direct; IP literals omit domain_resolver."""
    ob_type = str(ob.get("type") or "").strip().lower()
    if ob_type in _META_OUTBOUND_TYPES:
        return
    server = str(ob.get("server") or "").strip()
    if not server:
        return
    if is_ip_literal(server):
        ob.pop("domain_resolver", None)
    else:
        ob["domain_resolver"] = "dns-direct"


def _build_doh_servers(doh_servers: Optional[Tuple[str, ...]] = None) -> List[Dict[str, Any]]:
    srvs = doh_servers if doh_servers else get_doh_servers()
    out: List[Dict[str, Any]] = []
    for idx, addr in enumerate(srvs[:2]):
        suffix = "" if idx == 0 else f"-{idx + 1}"
        out.append(
            {
                "tag": f"dns-remote{suffix}",
                "type": "https",
                "server": addr,
                "server_port": 443,
                "path": "/dns-query",
                "detour": "proxy-select",
            }
        )
    for idx, addr in enumerate(srvs[:2]):
        suffix = "" if idx == 0 else f"-{idx + 1}"
        out.append(
            {
                "tag": f"dns-direct{suffix}",
                "type": "https",
                "server": addr,
                "server_port": 443,
                "path": "/dns-query",
            }
        )
    return out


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
    allow_lan: bool = True,
    ipv6_mode: Optional[str] = None,
    auto_redirect: Optional[bool] = None,
) -> Dict[str, Any]:
    """Build native Linux host sing-box 1.12 configuration preserving all D2-D6 invariants."""
    if not nodes:
        raise ValueError("Cannot build sing-box config with zero valid proxy nodes")

    safe_mtu = max(1200, min(1420, int(mtu)))
    safe_stack = (tun_stack or DEFAULT_TUN_STACK).strip().lower()
    if safe_stack not in VALID_TUN_STACKS:
        safe_stack = DEFAULT_TUN_STACK
    eff_ipv6_mode = (ipv6_mode or get_ipv6_mode()).strip().lower()
    if eff_ipv6_mode not in {"block", "tunnel"}:
        eff_ipv6_mode = "block"
    eff_auto_redirect = get_tun_auto_redirect() if auto_redirect is None else bool(auto_redirect)
    probe_url = get_probe_urls()[0]

    # Copy node dicts, strip internal catalog keys, and materialize any Xray dialerProxy
    # detour chains outside proxy-select / auto-proxy before sing-box serialization.
    upstream_ob = parse_upstream_proxy(upstream_proxy_url) if upstream_proxy_url.strip() else None
    if upstream_ob is not None:
        _enforce_outbound_domain_resolver(upstream_ob)
    upstream_tag = "upstream-proxy" if upstream_ob is not None else ""
    node_outbounds: List[Dict[str, Any]] = []
    helper_detour_outbounds: List[Dict[str, Any]] = []
    for idx, n in enumerate(nodes):
        prim_ob, det_obs = materialize_node_with_detours(
            n,
            detour_prefix=f"__detour_{idx}",
            upstream_tag=upstream_tag,
        )
        _enforce_outbound_domain_resolver(prim_ob)
        for det_ob in det_obs:
            _enforce_outbound_domain_resolver(det_ob)
        node_outbounds.append(prim_ob)
        helper_detour_outbounds.extend(det_obs)

    node_tags = [n["tag"] for n in node_outbounds]
    wg_endpoints = [
        _node_to_singbox_wireguard_endpoint(n)
        for n in [*node_outbounds, *helper_detour_outbounds]
        if str(n.get("type") or "").lower() == "wireguard"
    ]
    regular_outbounds = [
        n for n in node_outbounds if str(n.get("type") or "").lower() != "wireguard"
    ]
    regular_helper_detours = [
        n for n in helper_detour_outbounds if str(n.get("type") or "").lower() != "wireguard"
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
            "url": probe_url,
            "interval": "10m",
            "tolerance": 200,
            "idle_timeout": "30m",
            "interrupt_exist_connections": True,
        },
        *regular_outbounds,
        *regular_helper_detours,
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
        tun_addrs = [tun_address]
        if eff_ipv6_mode == "tunnel":
            tun_addrs.append(DEFAULT_TUN_IPV6_ADDRESS)
        tun_inbound: Dict[str, Any] = {
            "type": "tun",
            "tag": "tun-in",
            "interface_name": tun_iface or DEFAULT_TUN_IFACE,
            "address": tun_addrs,
            "mtu": safe_mtu,
            "auto_route": True,
            "strict_route": True,
            "stack": safe_stack,
        }
        if eff_auto_redirect:
            tun_inbound["auto_redirect"] = True
        raw_excludes = (
            list(route_exclude_address)
            if route_exclude_address is not None
            else (list(LOOPBACK_EXCLUDE_CIDRS) + (list(LAN_EXCLUDE_CIDRS) if allow_lan else []))
        )
        excludes = subtract_cidrs(raw_excludes, METADATA_BLOCK_CIDRS)
        if excludes:
            tun_inbound["route_exclude_address"] = excludes
        inbounds.append(tun_inbound)

    inbounds.append(
        {
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": safe_port(str(mixed_port), 2080),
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

    route_rules: List[Dict[str, Any]] = [
        {"action": "sniff"},
        {"inbound": "dns-in", "action": "hijack-dns"},
        {"protocol": "dns", "action": "hijack-dns"},
        {"ip_cidr": list(METADATA_BLOCK_CIDRS), "action": "reject"},
    ]
    if eff_ipv6_mode == "block":
        route_rules.append({"ip_version": 6, "action": "reject"})
    if allow_lan:
        route_rules.append({"ip_is_private": True, "outbound": "direct"})

    cfg: Dict[str, Any] = {
        "log": {
            "level": "info",
            "timestamp": True,
        },
        "dns": {
            "servers": _build_doh_servers(),
            "final": "dns-remote",
            "strategy": "ipv4_only" if eff_ipv6_mode == "block" else "prefer_ipv4",
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": True,
            "default_mark": DEFAULT_FWMARK,
            "default_domain_resolver": "dns-remote",
            "rules": route_rules,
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
    apply_agent_policy_rules(cfg, policy_info, allow_lan=allow_lan, ipv6_mode=eff_ipv6_mode)
    return cfg


def build_sfa_export_config(
    host_cfg: Dict[str, Any],
    ipv6_mode: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Produce an Android sing-box (SFA) compatible copy from a generated host config:
    removes Linux-only fwmark/dns-in/clash_api fields while keeping the exact same
    parsed proxy pool, urltest/selector groups, metadata blocks, IPv6 policy, and DoH DNS routing.
    """
    cfg = json.loads(json.dumps(host_cfg))
    eff_ipv6_mode = (ipv6_mode or get_ipv6_mode()).strip().lower()
    if eff_ipv6_mode not in {"block", "tunnel"}:
        eff_ipv6_mode = "block"
    tun_addrs = ["172.19.0.1/30"]
    if eff_ipv6_mode == "tunnel":
        tun_addrs.append(DEFAULT_TUN_IPV6_ADDRESS)
    cfg["inbounds"] = [
        {
            "type": "tun",
            "tag": "tun-in",
            "address": tun_addrs,
            "auto_route": True,
            "strict_route": True,
            "stack": "gvisor",
        }
    ]
    for ob in cfg.get("outbounds") or []:
        if isinstance(ob, dict):
            ob.pop("routing_mark", None)
    route = cfg.setdefault("route", {})
    route.pop("default_mark", None)
    rules = [
        r for r in (route.get("rules") or []) if not (isinstance(r, dict) and r.get("inbound") == "dns-in")
    ]
    if not any(isinstance(r, dict) and r.get("action") == "sniff" for r in rules):
        rules.insert(0, {"action": "sniff"})
    if not any(isinstance(r, dict) and r.get("ip_cidr") == list(METADATA_BLOCK_CIDRS) for r in rules):
        insert_at = 1
        while insert_at < len(rules) and isinstance(rules[insert_at], dict) and rules[insert_at].get("action") == "hijack-dns":
            insert_at += 1
        rules.insert(insert_at, {"ip_cidr": list(METADATA_BLOCK_CIDRS), "action": "reject"})
    if eff_ipv6_mode == "block":
        dns_obj = cfg.setdefault("dns", {})
        dns_obj["strategy"] = "ipv4_only"
        if not any(isinstance(r, dict) and r.get("ip_version") == 6 and r.get("action") == "reject" for r in rules):
            rules.insert(2, {"ip_version": 6, "action": "reject"})
    route["rules"] = rules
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
    allow_lan: bool = True,
    ipv6_mode: Optional[str] = None,
    auto_redirect: Optional[bool] = None,
) -> Dict[str, Any]:
    """
    Fail-closed static config hardener (F-P0-05, SB-01, SB-04, D2, D6):
    - Forces route.final='proxy-select' and dns.final='dns-remote'
    - Strips ANY type=='direct' outbound (incl. custom-named) from proxy-select/auto-proxy
    - Guards against empty selector/urltest after stripping
    - Stamps routing_mark=255 ONLY on canonical tag=='direct'
    - Enforces auto_route=True, strict_route=True, RFC2544 TUN address, metadata subtraction
    - Restricts extra non-loopback proxy inbounds to 127.0.0.1
    - Uses route rule {"action": "sniff"}, metadata reject, and IPv6 reject in 'block' mode
    """
    cfg = json.loads(json.dumps(raw_cfg))
    eff_ipv6_mode = (ipv6_mode or get_ipv6_mode()).strip().lower()
    if eff_ipv6_mode not in {"block", "tunnel"}:
        eff_ipv6_mode = "block"
    eff_auto_redirect = get_tun_auto_redirect() if auto_redirect is None else bool(auto_redirect)
    safe_dns_port = safe_port(str(dns_listen_port), 1053)

    inbounds = cfg.get("inbounds", [])
    has_dns_in = False
    new_inbounds: List[Dict[str, Any]] = []
    if isinstance(inbounds, list):
        for ib in inbounds:
            if not isinstance(ib, dict):
                continue
            ib.pop("sniff", None)
            ib_type = str(ib.get("type") or "").strip().lower()
            if ib.get("tag") == "dns-in":
                has_dns_in = True
                ib["listen"] = "127.0.0.1"
                ib["listen_port"] = safe_dns_port
                new_inbounds.append(ib)
                continue
            if ib_type == "tun":
                ib["auto_route"] = True
                ib["strict_route"] = True
                if eff_auto_redirect:
                    ib["auto_redirect"] = True
                else:
                    ib.pop("auto_redirect", None)
                addrs = ib.get("address") or (
                    [ib["inet4_address"]] if ib.get("inet4_address") else []
                )
                need_addr_migrate = (
                    not addrs
                    or bool(ib.get("inet4_address"))
                    or bool(ib.get("inet6_address"))
                    or any(not str(a).startswith(("198.18.", "198.19.")) for a in addrs if ":" not in str(a))
                )
                if need_addr_migrate:
                    tun_addrs = [tun_address]
                    if eff_ipv6_mode == "tunnel":
                        tun_addrs.append(DEFAULT_TUN_IPV6_ADDRESS)
                    ib["address"] = tun_addrs
                    ib.pop("inet4_address", None)
                    ib.pop("inet6_address", None)
                elif eff_ipv6_mode == "block":
                    ib["address"] = [str(a) for a in addrs if ":" not in str(a)] or [tun_address]
                base_excludes = (
                    list(route_exclude_address)
                    if route_exclude_address is not None
                    else (list(LOOPBACK_EXCLUDE_CIDRS) + (list(LAN_EXCLUDE_CIDRS) if allow_lan else []))
                )
                ib["route_exclude_address"] = subtract_cidrs(base_excludes, METADATA_BLOCK_CIDRS)
                new_inbounds.append(ib)
                continue
            if ib_type in {"mixed", "socks", "http"}:
                listen_addr = str(ib.get("listen") or "").strip()
                if listen_addr not in {"127.0.0.1", "::1"}:
                    ib["listen"] = "127.0.0.1"
                new_inbounds.append(ib)
                continue
            if ib_type in {"tproxy", "redirect", "direct"}:
                log(f"Dropping untrusted non-dns-in inbound '{ib.get('tag') or ib_type}' from static config")
                continue
            new_inbounds.append(ib)
    if not has_dns_in:
        new_inbounds.append(
            {
                "type": "direct",
                "tag": "dns-in",
                "listen": "127.0.0.1",
                "listen_port": safe_dns_port,
            }
        )
    cfg["inbounds"] = new_inbounds

    outbounds = cfg.get("outbounds", [])
    cleaned: List[Dict[str, Any]] = []
    direct_tags: set[str] = {"direct"}
    if isinstance(outbounds, list):
        cleaned = [ob for ob in outbounds if isinstance(ob, dict) and ob.get("tag")]
        for ob in cleaned:
            if str(ob.get("type") or "").strip().lower() == "direct":
                direct_tags.add(str(ob["tag"]))
        for ob in cleaned:
            ob_type = str(ob.get("type") or "").strip().lower()
            ob_tag = str(ob.get("tag") or "")
            if ob_type == "direct":
                # F-P0-05: stamp routing_mark=255 ONLY on canonical tag=='direct'
                if ob_tag == "direct":
                    ob["routing_mark"] = DEFAULT_FWMARK
                else:
                    ob.pop("routing_mark", None)
            elif ob_tag in {"proxy-select", "auto-proxy"}:
                filtered = [x for x in (ob.get("outbounds") or []) if x not in direct_tags]
                if not filtered:
                    raise ValueError(f"Static config '{ob_tag}' has zero non-direct outbounds after hardening")
                ob["outbounds"] = filtered
                ob["interrupt_exist_connections"] = True
                if ob_tag == "proxy-select":
                    cur_def = str(ob.get("default") or "")
                    if not cur_def or cur_def in direct_tags or cur_def not in filtered:
                        ob["default"] = "auto-proxy" if "auto-proxy" in filtered else filtered[0]
            else:
                _enforce_outbound_domain_resolver(ob)
        cfg["outbounds"] = cleaned

    endpoints = cfg.get("endpoints")
    if isinstance(endpoints, list):
        for ep in endpoints:
            if not isinstance(ep, dict):
                continue
            if str(ep.get("type") or "").strip().lower() != "wireguard":
                continue
            peers = ep.get("peers")
            peer0 = peers[0] if (isinstance(peers, list) and peers and isinstance(peers[0], dict)) else {}
            peer_addr = str(peer0.get("address") or ep.get("server") or "").strip()
            if not peer_addr:
                continue
            if is_ip_literal(peer_addr):
                ep.pop("domain_resolver", None)
            else:
                ep["domain_resolver"] = "dns-direct"

    dns_cfg = cfg.setdefault("dns", {})
    dns_servers = dns_cfg.setdefault("servers", [])
    if isinstance(dns_servers, list) and not any(
        isinstance(s, dict) and s.get("tag") == "dns-remote" for s in dns_servers
    ):
        dns_servers.insert(
            0,
            {
                "tag": "dns-remote",
                "type": "https",
                "server": get_doh_servers()[0],
                "server_port": 443,
                "path": "/dns-query",
                "detour": "proxy-select",
            },
        )
    needs_dns_direct = any(
        isinstance(item, dict) and item.get("domain_resolver") == "dns-direct"
        for item in [*(cfg.get("outbounds") or []), *(cfg.get("endpoints") or [])]
    )
    if (
        needs_dns_direct
        and isinstance(dns_servers, list)
        and not any(isinstance(s, dict) and s.get("tag") == "dns-direct" for s in dns_servers)
    ):
        dns_servers.append(
            {
                "tag": "dns-direct",
                "type": "https",
                "server": get_doh_servers()[0],
                "server_port": 443,
                "path": "/dns-query",
            }
        )
    if isinstance(dns_cfg.get("rules"), list):
        dns_cfg["rules"] = [
            r
            for r in dns_cfg["rules"]
            if not (
                isinstance(r, dict)
                and str(r.get("server") or "").strip().lower().startswith("dns-direct")
            )
        ]
    dns_cfg["final"] = "dns-remote"
    dns_cfg["strategy"] = "ipv4_only" if eff_ipv6_mode == "block" else "prefer_ipv4"

    route = cfg.setdefault("route", {})
    route["auto_detect_interface"] = True
    route["default_mark"] = DEFAULT_FWMARK
    route["default_domain_resolver"] = "dns-remote"
    route["final"] = "proxy-select"
    raw_rules = route.get("rules")
    rules: List[Dict[str, Any]] = list(raw_rules) if isinstance(raw_rules, list) else []
    rules = [
        r
        for r in rules
        if not (isinstance(r, dict) and (r.get("outbound") in direct_tags and r.get("ip_is_private") is True and not allow_lan))
    ]
    if not any(isinstance(r, dict) and r.get("ip_cidr") == list(METADATA_BLOCK_CIDRS) for r in rules):
        rules.insert(0, {"ip_cidr": list(METADATA_BLOCK_CIDRS), "action": "reject"})
    if eff_ipv6_mode == "block" and not any(
        isinstance(r, dict) and r.get("ip_version") == 6 and r.get("action") == "reject" for r in rules
    ):
        rules.insert(1, {"ip_version": 6, "action": "reject"})
    if not any(isinstance(r, dict) and r.get("protocol") == "dns" and r.get("action") == "hijack-dns" for r in rules):
        rules.insert(0, {"protocol": "dns", "action": "hijack-dns"})
    if not any(isinstance(r, dict) and r.get("inbound") == "dns-in" and r.get("action") == "hijack-dns" for r in rules):
        rules.insert(0, {"inbound": "dns-in", "action": "hijack-dns"})
    if not any(isinstance(r, dict) and r.get("action") == "sniff" for r in rules):
        rules.insert(0, {"action": "sniff"})
    route["rules"] = rules

    policy_info = resolve_agent_policy(
        policy=agent_policy,
        presets_raw=allow_presets,
        custom_domains_raw=allow_domains,
    )
    apply_agent_policy_rules(cfg, policy_info, allow_lan=allow_lan, ipv6_mode=eff_ipv6_mode)

    exp = cfg.setdefault("experimental", {})
    exp["cache_file"] = {"enabled": True, "path": cache_path}
    exp["clash_api"] = {
        "external_controller": f"127.0.0.1:{safe_port(str(clash_port), 9090)}",
        "secret": clash_secret,
    }
    return cfg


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


def promote_last_good(state_dir: Optional[str] = None) -> bool:
    """Promote validated config.active.json -> config.last-good.json ONLY after healthy restart (SUB-08)."""
    base_state = state_dir or STATE_DIR
    active_path = os.path.join(base_state, "config.active.json")
    last_good_path = os.path.join(base_state, "config.last-good.json")
    if not os.path.isfile(active_path):
        return False
    try:
        with open(active_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        if not isinstance(cfg, dict) or not cfg.get("outbounds"):
            return False
        write_secure_json(last_good_path, cfg)
        return True
    except Exception as exc:
        log(f"Warning: failed to promote config.last-good.json: {exc}")
        return False


def atomic_apply_config(
    cfg: Dict[str, Any],
    state_dir: Optional[str] = None,
    sing_box_bin: Optional[str] = None,
    save_last_good: bool = True,
) -> Tuple[bool, bool, str]:
    base_state = state_dir or STATE_DIR
    sb_bin = sing_box_bin or SING_BOX_BIN
    active_path = os.path.join(base_state, "config.active.json")
    last_good_path = os.path.join(base_state, "config.last-good.json")

    os.makedirs(base_state, exist_ok=True)
    fd, new_path = tempfile.mkstemp(prefix="config.new.", suffix=".json", dir=base_state)
    os.close(fd)
    try:
        write_secure_json(new_path, cfg)
        ok, err = validate_config_with_singbox(new_path, sing_box_bin=sb_bin)
        if not ok:
            return False, False, err

        old_hash = file_sha256(active_path)
        new_hash = file_sha256(new_path)
        changed = old_hash != new_hash

        os.replace(new_path, active_path)
        os.chmod(active_path, 0o600)
        new_path = ""
        if save_last_good:
            write_secure_json(last_good_path, cfg)
        return True, changed, ""
    finally:
        if new_path and os.path.lexists(new_path):
            try:
                os.remove(new_path)
            except OSError:
                pass


DEFAULT_MAX_CACHE_DB_BYTES = 16 * 1024 * 1024  # 16 MiB cap for sing-box cache.db


def clear_singbox_cache(state_dir: Optional[str] = None) -> None:
    base = state_dir or STATE_DIR
    for suffix in ("cache.db", "cache.db-wal", "cache.db-shm"):
        p = os.path.join(base, suffix)
        try:
            if os.path.exists(p):
                os.remove(p)
        except OSError:
            pass


def rotate_caches_if_needed(
    state_dir: Optional[str] = None,
    log_dir: Optional[str] = None,
    max_cache_bytes: Optional[int] = None,
    keep_diag: int = 10,
) -> Dict[str, Any]:
    """
    Day-2 cache hygiene (W4.2):
      1) Auto-rotates oversized `sing-box` `cache.db` (default > 16 MiB) to prevent unbounded disk/RAM growth.
      2) Prunes diagnostic bundles in `<log_dir>/diag/diag-*` keeping the newest `keep_diag` (10) directories.
    """
    base_state = state_dir or STATE_DIR
    base_log = log_dir or os.environ.get("HOST_VPN_LOG_DIR", "/var/log/devinfra-vpn")
    if max_cache_bytes is None:
        raw_cap = os.environ.get("VPN_MAX_CACHE_DB_BYTES", "").strip()
        try:
            max_cache_bytes = int(raw_cap) if raw_cap else DEFAULT_MAX_CACHE_DB_BYTES
        except ValueError:
            max_cache_bytes = DEFAULT_MAX_CACHE_DB_BYTES

    total_cache_sz = 0
    for fname in ("cache.db", "cache.db-wal", "cache.db-shm"):
        p = os.path.join(base_state, fname)
        try:
            if os.path.isfile(p):
                total_cache_sz += os.path.getsize(p)
        except OSError:
            pass

    cache_rotated = False
    # CM-03: skip live cache.db unlink when called without explicit test state_dir
    if state_dir is not None and max_cache_bytes > 0 and total_cache_sz > max_cache_bytes:
        clear_singbox_cache(base_state)
        cache_rotated = True

    diag_removed = 0
    diag_root = os.path.join(base_log, "diag")
    if keep_diag > 0 and os.path.isdir(diag_root):
        try:
            bundles = sorted(
                name
                for name in os.listdir(diag_root)
                if name.startswith("diag-")
                and os.path.isdir(os.path.join(diag_root, name))
                and not os.path.islink(os.path.join(diag_root, name))
            )
            if len(bundles) > keep_diag:
                for old_name in bundles[: len(bundles) - keep_diag]:
                    shutil.rmtree(os.path.join(diag_root, old_name), ignore_errors=True)
                    diag_removed += 1
        except OSError:
            pass

    return {"cache_db_rotated": cache_rotated, "cache_bytes": total_cache_sz, "diag_removed": diag_removed}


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


def restart_singbox() -> bool:
    """
    Restart sing-box without unlinking cache.db while sing-box is still running (CM-03).
    - systemd: ExecStartPre cleans cache.db* right before start.
    - non-systemd: stop -> clear cache.db* -> start.
    Returns True on success (or when no init backend is present), False on restart failure.
    """
    cmd = detect_init_restart_cmd()
    if not cmd:
        log("No supported init backend detected; skipping automatic sing-box restart")
        return True
    try:
        if cmd[0] != "systemctl" and len(cmd) >= 3:
            stop_cmd = [cmd[0], cmd[1], "stop"] if cmd[0] == "rc-service" else [cmd[0], "stop", cmd[2]]
            start_cmd = [cmd[0], cmd[1], "start"] if cmd[0] == "rc-service" else [cmd[0], "start", cmd[2]]
            subprocess.run(stop_cmd, capture_output=True, text=True, timeout=15)
            clear_singbox_cache()
            res = subprocess.run(start_cmd, capture_output=True, text=True, timeout=25)
        else:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=25)
        if res.returncode == 0:
            log(f"Reloaded sing-box cleanly via {' '.join(cmd)}")
            return True
        log(f"{' '.join(cmd)} returned {res.returncode}: {res.stderr.strip()}")
        return False
    except Exception as exc:
        log(f"Could not restart sing-box automatically: {exc}")
        return False


def run_bootstrap_cmd(action: str, *hosts: str) -> bool:
    """Run vpn-ctl bootstrap-allow/revoke and propagate exit status (F-P0-03, F-P0-04)."""
    if not os.path.exists(VPN_CTL_BIN):
        log(f"ERROR: {VPN_CTL_BIN} not found for {action}")
        return False
    cmd = [VPN_CTL_BIN, action, *[h for h in hosts if h]]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        if res.returncode != 0:
            log(f"ERROR: {action} exited {res.returncode}: {(res.stderr or res.stdout).strip()}")
            return False
        return True
    except Exception as exc:
        log(f"ERROR: {action} failed: {exc}")
        return False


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
    # F-P0-02 / D1: disable direct SO_MARK=255 pre-probing by default
    no_bootstrap = is_truthy(os.environ.get("VPN_NO_BOOTSTRAP", "0"))
    probe_enabled = False if no_bootstrap else is_truthy(os.environ.get("VPN_PROBE_NODES", "0"))
    single_node_mode = is_truthy(os.environ.get("VPN_SINGLE_NODE_MODE", "1"))
    exclude_lte = is_truthy(os.environ.get("VPN_EXCLUDE_LTE", "1"))
    auto_failover = is_truthy(os.environ.get("VPN_AUTO_FAILOVER", "0"))
    allow_lan = is_truthy(os.environ.get("VPN_ALLOW_LAN", "1"))
    lan_allow_cidrs = os.environ.get("VPN_LAN_ALLOW_CIDRS", "").strip()
    ipv6_mode = get_ipv6_mode()
    docker_mode = os.environ.get("VPN_DOCKER_MODE", "auto").strip().lower() or "auto"
    coexist_vpn = os.environ.get("VPN_COEXIST_VPN", "safe").strip().lower() or "safe"
    upstream_proxy = os.environ.get("VPN_UPSTREAM_PROXY", "").strip()
    node_filter = os.environ.get("VPN_NODE_FILTER", "")
    node_exclude = os.environ.get("VPN_NODE_EXCLUDE", "")
    tun_iface = os.environ.get("VPN_TUN_IFACE", DEFAULT_TUN_IFACE).strip() or DEFAULT_TUN_IFACE
    tun_stack = os.environ.get("VPN_TUN_STACK", DEFAULT_TUN_STACK).strip().lower() or DEFAULT_TUN_STACK
    preferred_tun = os.environ.get("VPN_TUN_ADDRESS", DEFAULT_TUN_ADDRESS).strip() or DEFAULT_TUN_ADDRESS
    tun_auto_redirect = get_tun_auto_redirect()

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
        lan_allow_cidrs=lan_allow_cidrs,
    )

    protocol_order = [
        p.strip() for p in os.environ.get("VPN_PROTOCOL_ORDER", "vless,hysteria2").split(",")
    ]
    try:
        max_nodes = max(1, min(200, int(os.environ.get("VPN_MAX_NODES", "30"))))
    except ValueError:
        max_nodes = 30
    try:
        mtu = max(1200, min(1420, int(os.environ.get("VPN_MTU", "1280"))))
    except ValueError:
        mtu = 1280

    eff_env = dict(os.environ)
    if sub_url and not eff_env.get("VPN_SUBSCRIPTION_URL", "").strip():
        eff_env["VPN_SUBSCRIPTION_URL"] = sub_url
    sources = load_configured_sources(etc_dir=ETC_DIR, env=eff_env)

    agent_policy = os.environ.get("VPN_AGENT_POLICY", "open").strip().lower() or "open"
    allow_presets = os.environ.get("VPN_ALLOW_PRESETS", "ai,git,pkg")
    allow_domains = os.environ.get("VPN_ALLOW_DOMAINS", "")
    extra_policy_exact: List[str] = []
    for cand_url in [*(src.url for src in sources), sub_url]:
        host = (urllib.parse.urlsplit(cand_url).hostname or "").strip() if cand_url else ""
        if host and host not in extra_policy_exact:
            extra_policy_exact.append(host)

    policy_info = resolve_agent_policy(
        policy=agent_policy,
        presets_raw=allow_presets,
        custom_domains_raw=allow_domains,
        extra_exact_domains=extra_policy_exact,
    )

    return {
        "sub_url": sub_url,
        "sources": sources,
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
        "lan_allow_cidrs": lan_allow_cidrs,
        "ipv6_mode": ipv6_mode,
        "no_bootstrap": no_bootstrap,
        "docker_mode": docker_mode,
        "coexist_vpn": coexist_vpn,
        "upstream_proxy": upstream_proxy,
        "node_filter": node_filter,
        "node_exclude": node_exclude,
        "tun_iface": tun_iface,
        "tun_stack": tun_stack,
        "tun_auto_redirect": tun_auto_redirect,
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
