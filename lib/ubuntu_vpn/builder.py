"""ubuntu-vpn module: ubuntu_vpn.builder (Python 3.10+ stdlib only)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from ubuntu_vpn.config import (
    DEFAULT_FWMARK,
    DEFAULT_TUN_ADDRESS,
    DEFAULT_TUN_IFACE,
    DEFAULT_TUN_STACK,
    ETC_DIR,
    LAN_EXCLUDE_CIDRS,
    LOOPBACK_EXCLUDE_CIDRS,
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
    inspect_host_interfaces,
    is_truthy,
    log,
    parse_upstream_proxy,
    pick_safe_tun_address,
    read_text_file,
    resolve_agent_policy,
    safe_port,
    tun_cidr_overlaps,
    write_secure_json,
)
from ubuntu_vpn.catalog import materialize_node_with_detours
from ubuntu_vpn.parsers.uris import _node_to_singbox_wireguard_endpoint
from ubuntu_vpn.sources import load_configured_sources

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

    # Copy node dicts, strip internal catalog keys, and materialize any Xray dialerProxy
    # detour chains outside proxy-select / auto-proxy before sing-box serialization.
    upstream_ob = parse_upstream_proxy(upstream_proxy_url) if upstream_proxy_url.strip() else None
    upstream_tag = "upstream-proxy" if upstream_ob is not None else ""
    node_outbounds: List[Dict[str, Any]] = []
    helper_detour_outbounds: List[Dict[str, Any]] = []
    for idx, n in enumerate(nodes):
        prim_ob, det_obs = materialize_node_with_detours(
            n,
            detour_prefix=f"__detour_{idx}",
            upstream_tag=upstream_tag,
        )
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
            "url": "https://www.gstatic.com/generate_204",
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
    if max_cache_bytes > 0 and total_cache_sz > max_cache_bytes:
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
