"""ubuntu-vpn module: ubuntu_vpn.cli (Python 3.10+ stdlib only)."""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from ubuntu_vpn.locking import acquire_ctl_lock
from ubuntu_vpn.config import (
    DEFAULT_SUB_USER_AGENT,
    ETC_DIR,
    RUN_VPN_DIR,
    SING_BOX_BIN,
    STATE_DIR,
    is_lte_node,
    is_truthy,
    log,
    read_text_file,
    sanitize_proxy_env,
    write_policy_state,
    write_secure_json,
)
from ubuntu_vpn.redaction import (
    redact_env_content,
    redact_json_content,
    redact_text,
    redact_url,
    save_diag_report_secure,
)
from ubuntu_vpn.parsers import parse_subscription_payload, summarize_unusable_payload
from ubuntu_vpn.fetcher import (
    FALLBACK_SUB_USER_AGENTS,
    detect_hwid_panel_notice,
    ensure_device_hwid,
    fetch_subscription_bytes,
    normalize_subscription_url,
)
from ubuntu_vpn.catalog import (
    _find_catalog_node,
    export_raw_subscription_uris,
    extract_node_metadata,
    get_preferred_selected_node,
    list_catalog_nodes,
    load_node_catalog,
    persist_selected_node,
    record_live_node_metric,
    save_node_catalog,
    save_raw_subscription_uris,
    sync_active_node_metadata_from_disk,
    write_active_node_metadata,
)
from ubuntu_vpn.builder import (
    _load_runtime_build_settings,
    atomic_apply_config,
    build_sfa_export_config,
    build_singbox_config,
    clear_singbox_cache,
    harden_static_config,
    heal_active_config,
    restart_singbox,
    run_bootstrap_cmd,
)
from ubuntu_vpn.prober import (
    _urltest_batch_via_singbox,
    preflight_catalog_node,
    probe_reachable_nodes,
    urltest_catalog_nodes,
)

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
    # W1.3: unified dispatcher also exposes lightweight vpn-ctl helper subcommands
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        from ubuntu_vpn import ctl as _ctl

        if sys.argv[1] in _ctl.COMMANDS:
            return _ctl.main(sys.argv[1:])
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
    raise SystemExit(main())
