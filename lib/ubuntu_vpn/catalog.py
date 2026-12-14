"""ubuntu-vpn module: ubuntu_vpn.catalog (Python 3.10+ stdlib only)."""

from __future__ import annotations

import json
import os
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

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
)

def save_node_catalog(nodes: List[Dict[str, Any]], state_dir: Optional[str] = None) -> str:
    """Persist the complete parsed server catalog (all 500+ nodes) with 0600 permissions."""
    base_state = state_dir or STATE_DIR
    os.makedirs(base_state, exist_ok=True)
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
    return entry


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
