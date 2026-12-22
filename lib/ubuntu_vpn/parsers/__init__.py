"""ubuntu-vpn module: ubuntu_vpn.parsers (Python 3.10+ stdlib only)."""

from __future__ import annotations

import base64
import json
import re
import urllib.parse
from typing import Any, Dict, List, Mapping, Optional, Tuple

from ubuntu_vpn.config import is_low_priority_tag, log
from ubuntu_vpn.parsers.uris import (
    decode_subscription_payload,
    outbound_to_share_uri,
    parse_hysteria2_uri,
    parse_shadowsocks_uri,
    parse_trojan_uri,
    parse_tuic_uri,
    parse_vless_uri,
    parse_vmess_uri,
    parse_wireguard_uri,
)
from ubuntu_vpn.parsers.xray_json import (
    _convert_xray_outbound_to_singbox,
    _extract_xray_dialer_proxy,
)
from ubuntu_vpn.parsers.singbox_json import _normalize_singbox_outbound
from ubuntu_vpn.parsers.uris import (  # noqa: F401
    PROXY_URI_SCHEME_RE,
    SINGBOX_UTLS_FINGERPRINTS,
    _node_to_singbox_wireguard_endpoint,
    _normalize_utls_fingerprint,
)
from ubuntu_vpn.parsers.xray_json import (  # noqa: F401
    XRAY_TLS_PIN_BOOL_KEYS_NORM,
    XRAY_TLS_PIN_VALUE_KEYS_NORM,
    _has_xray_tls_pin_or_verify_override,
)

_XRAY_SKIP_PROTOS = {"freedom", "blackhole", "dns", "loopback", ""}


def _extract_transport_host(tr: Mapping[str, Any]) -> str:
    hdrs = tr.get("headers")
    if isinstance(hdrs, dict):
        h = hdrs.get("Host") or hdrs.get("host")
        if h:
            return str(h).strip().lower()
    raw_h = tr.get("host")
    if isinstance(raw_h, list):
        return ",".join(str(x).strip().lower() for x in raw_h if str(x).strip())
    if raw_h:
        return str(raw_h).strip().lower()
    return ""


def _node_connection_signature(node: Mapping[str, Any]) -> Tuple[Any, ...]:
    """
    Complete wire-level connection signature for deduplication (prevents collapsing
    distinct multi-exit nodes sharing an entry relay IP+port+UUID+SNI via different
    Reality shortId/publicKey, WS/CDN Host headers, flow, uTLS, TLS pinning, or detour chain).
    """
    tls = node.get("tls") if isinstance(node.get("tls"), dict) else {}
    reality = tls.get("reality") if isinstance(tls.get("reality"), dict) else {}
    utls = tls.get("utls") if isinstance(tls.get("utls"), dict) else {}
    tr = node.get("transport") if isinstance(node.get("transport"), dict) else {}
    obfs = node.get("obfs") if isinstance(node.get("obfs"), dict) else {}
    alpn_raw = tls.get("alpn")
    alpn_tup = tuple(str(a).strip().lower() for a in alpn_raw) if isinstance(alpn_raw, list) else ()
    detours = node.get("detour_chain")
    detour_tup = (
        tuple(_node_connection_signature(hop) for hop in detours if isinstance(hop, Mapping))
        if isinstance(detours, list) and detours
        else ()
    )
    return (
        str(node.get("type") or "").lower(),
        str(node.get("server") or "").lower(),
        int(node.get("server_port") or 0),
        str(
            node.get("uuid")
            or node.get("password")
            or node.get("private_key")
            or node.get("auth_str")
            or ""
        ),
        str(node.get("flow") or "").lower(),
        str(node.get("method") or "").lower(),
        str(node.get("congestion_control") or "").lower(),
        str(obfs.get("type") or "").lower(),
        str(obfs.get("password") or ""),
        bool(tls.get("enabled")),
        str(tls.get("server_name") or "").lower(),
        bool(tls.get("insecure")),
        alpn_tup,
        str(utls.get("fingerprint") or "").lower(),
        str(reality.get("public_key") or ""),
        str(reality.get("short_id") or ""),
        str(tr.get("type") or "").lower(),
        str(tr.get("service_name") or ""),
        str(tr.get("path") or ""),
        _extract_transport_host(tr),
        int(tr.get("max_early_data") or 0),
        str(node.get("peer_public_key") or ""),
        detour_tup,
    )


def parse_json_subscription_payload(
    raw_bytes: bytes,
    allow_insecure: bool = False,
    node_filter: str = "",
    node_exclude: str = "",
    protocol_order: Optional[List[str]] = None,
    max_nodes: int = 30,
    allow_pinned_tls_compat: bool = True,
) -> Optional[Tuple[List[Dict[str, Any]], Dict[str, int], str]]:
    """
    Parse Remnawave/Happ XRAY_JSON (single config or array of configs) or native sing-box JSON.
    Returns (nodes, stats, format_name) if raw_bytes is valid JSON (or base64-wrapped JSON), else None.
    """
    text = raw_bytes.decode("utf-8-sig", errors="ignore").strip()
    if not text:
        return None

    parsed_obj: Any = None
    if text.startswith(("{", "[")):
        try:
            parsed_obj = json.loads(text)
        except Exception:
            return None
    else:
        non_comment = "\n".join(
            ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")
        )
        if non_comment and not non_comment.startswith("<"):
            compact = re.sub(r"\s+", "", non_comment)
            padded = compact + ("=" * ((-len(compact)) % 4))
            for dec in (base64.b64decode, base64.urlsafe_b64decode):
                try:
                    cand = dec(padded).decode("utf-8-sig", errors="ignore").strip()
                    if cand.startswith(("{", "[")):
                        parsed_obj = json.loads(cand)
                        break
                except Exception:
                    continue
    if parsed_obj is None:
        return None

    stats: Dict[str, int] = {
        "total_uris": 0,
        "parsed": 0,
        "skipped_insecure": 0,
        "skipped_ssrf": 0,
        "skipped_invalid": 0,
        "skipped_unsupported": 0,
        "skipped_xhttp": 0,
        "skipped_vless_enc": 0,
        "skipped_filtered": 0,
        "skipped_duplicate": 0,
        "pinned_tls_compat": 0,
        "selected": 0,
    }
    try:
        inc_re = re.compile(node_filter, re.IGNORECASE) if node_filter.strip() else None
        exc_re = re.compile(node_exclude, re.IGNORECASE) if node_exclude.strip() else None
    except re.error as exc:
        log(f"ERROR: Invalid node filter/exclude regex ({exc}); rejecting JSON payload fail-closed")
        stats["skipped_invalid"] += 1
        return [], stats, "json"

    docs: List[Dict[str, Any]] = []
    if isinstance(parsed_obj, dict):
        docs = [parsed_obj]
    elif isinstance(parsed_obj, list):
        docs = [d for d in parsed_obj if isinstance(d, dict)]
    else:
        return None

    fmt_name = "json"
    candidate_nodes: List[Dict[str, Any]] = []
    for doc in docs:
        doc_remark = str(doc.get("remarks") or doc.get("name") or doc.get("tag") or "").strip()
        doc_obs = doc.get("outbounds") if isinstance(doc.get("outbounds"), list) else None
        doc_eps = doc.get("endpoints") if isinstance(doc.get("endpoints"), list) else None
        is_xray_doc = bool(
            doc_obs and any(isinstance(item, dict) and "protocol" in item for item in doc_obs)
        )
        if is_xray_doc and doc_obs is not None:
            fmt_name = "xray-json"
            proxy_obs: List[Dict[str, Any]] = [
                item
                for item in doc_obs
                if isinstance(item, dict)
                and "protocol" in item
                and str(item.get("protocol") or "").strip().lower() not in _XRAY_SKIP_PROTOS
            ]
            by_xray_tag: Dict[str, Dict[str, Any]] = {}
            for item in proxy_obs:
                xtag = str(item.get("tag") or "").strip()
                if xtag and xtag not in by_xray_tag:
                    by_xray_tag[xtag] = item

            helper_tags = set()
            for item in proxy_obs:
                own_tag = str(item.get("tag") or "").strip()
                dp = _extract_xray_dialer_proxy(item)
                if dp and dp in by_xray_tag and dp != own_tag:
                    helper_tags.add(dp)

            primary_obs = [
                item for item in proxy_obs if str(item.get("tag") or "").strip() not in helper_tags
            ]
            if not primary_obs and proxy_obs:
                primary_obs = [proxy_obs[0]]

            for item in primary_obs:
                stats["total_uris"] += 1
                p_node = _convert_xray_outbound_to_singbox(
                    item,
                    doc_remark,
                    allow_insecure,
                    stats,
                    allow_pinned_tls_compat=allow_pinned_tls_compat,
                )
                if p_node is None:
                    continue
                chain_hops: List[Dict[str, Any]] = []
                visited = {str(item.get("tag") or "").strip()}
                cur_dp = _extract_xray_dialer_proxy(item)
                chain_broken = False
                while cur_dp and cur_dp in by_xray_tag:
                    if cur_dp in visited:
                        log(f"Rejecting Xray node '{p_node.get('tag')}': cyclic dialerProxy chain at '{cur_dp}'")
                        stats["skipped_invalid"] += 1
                        chain_broken = True
                        break
                    if len(chain_hops) >= 4:
                        log(f"Rejecting Xray node '{p_node.get('tag')}': dialerProxy chain exceeds 4 hops")
                        stats["skipped_invalid"] += 1
                        chain_broken = True
                        break
                    visited.add(cur_dp)
                    hop_raw = by_xray_tag[cur_dp]
                    hop_node = _convert_xray_outbound_to_singbox(
                        hop_raw,
                        str(hop_raw.get("tag") or cur_dp),
                        allow_insecure,
                        stats,
                        allow_pinned_tls_compat=allow_pinned_tls_compat,
                    )
                    if hop_node is None:
                        chain_broken = True
                        break
                    chain_hops.append(hop_node)
                    cur_dp = _extract_xray_dialer_proxy(hop_raw)
                if chain_broken:
                    continue
                if chain_hops:
                    p_node["detour_chain"] = chain_hops
                candidate_nodes.append(p_node)
            continue

        raw_outbounds: List[Tuple[Dict[str, Any], str]] = []
        has_ob_or_ep = False
        if doc_obs is not None:
            has_ob_or_ep = True
            for ob in doc_obs:
                if isinstance(ob, dict):
                    raw_outbounds.append((ob, doc_remark))
        if doc_eps is not None:
            has_ob_or_ep = True
            for ep in doc_eps:
                if isinstance(ep, dict):
                    raw_outbounds.append((ep, doc_remark))
        if not has_ob_or_ep and ("protocol" in doc or "type" in doc):
            raw_outbounds.append((doc, doc_remark))

        for ob, remark in raw_outbounds:
            node: Optional[Dict[str, Any]] = None
            if "protocol" in ob:
                fmt_name = "xray-json"
                if str(ob.get("protocol") or "").lower() in _XRAY_SKIP_PROTOS:
                    continue
                stats["total_uris"] += 1
                node = _convert_xray_outbound_to_singbox(
                    ob,
                    remark,
                    allow_insecure,
                    stats,
                    allow_pinned_tls_compat=allow_pinned_tls_compat,
                )
            elif "type" in ob:
                fmt_name = "singbox-json"
                if str(ob.get("type") or "").lower() in {"selector", "urltest", "direct", "block", "dns", ""}:
                    continue
                stats["total_uris"] += 1
                node = _normalize_singbox_outbound(ob, allow_insecure, stats)
            if node is not None:
                candidate_nodes.append(node)

    seen_keys = set()
    parsed_nodes: List[Dict[str, Any]] = []
    for node in candidate_nodes:
        stats["parsed"] += 1
        tag = node["tag"]
        if inc_re and not inc_re.search(tag):
            stats["skipped_filtered"] += 1
            continue
        if exc_re and exc_re.search(tag):
            stats["skipped_filtered"] += 1
            continue
        dedup_key = _node_connection_signature(node)
        if dedup_key in seen_keys:
            stats["skipped_duplicate"] += 1
            continue
        seen_keys.add(dedup_key)
        parsed_nodes.append(node)

    order = [p.strip().lower() for p in (protocol_order or ["vless", "hysteria2", "trojan", "shadowsocks", "vmess", "tuic", "wireguard"]) if p.strip()]
    capped = _select_balanced_nodes(parsed_nodes, order, max_nodes=max_nodes)
    _assign_unique_tags(capped)
    stats["selected"] = len(capped)
    return capped, stats, fmt_name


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

    cap = max(1, min(200, int(max_nodes)))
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
    allow_pinned_tls_compat: bool = True,
) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    stats: Dict[str, int] = {
        "total_uris": len(uris),
        "parsed": 0,
        "skipped_insecure": 0,
        "skipped_ssrf": 0,
        "skipped_invalid": 0,
        "skipped_unsupported": 0,
        "skipped_xhttp": 0,
        "skipped_vless_enc": 0,
        "skipped_filtered": 0,
        "skipped_duplicate": 0,
        "pinned_tls_compat": 0,
        "selected": 0,
    }

    try:
        inc_re = re.compile(node_filter, re.IGNORECASE) if node_filter.strip() else None
        exc_re = re.compile(node_exclude, re.IGNORECASE) if node_exclude.strip() else None
    except re.error as exc:
        log(f"ERROR: Invalid node filter/exclude regex ({exc}); rejecting URIs fail-closed")
        stats["skipped_invalid"] += 1
        return [], stats

    seen_keys = set()
    parsed_nodes: List[Dict[str, Any]] = []

    for uri in uris:
        scheme = uri.split("://", 1)[0].strip().lower()
        node: Optional[Dict[str, Any]] = None
        if scheme == "vless":
            node = parse_vless_uri(
                uri, allow_insecure, stats, allow_pinned_tls_compat=allow_pinned_tls_compat
            )
        elif scheme in {"hysteria2", "hy2"}:
            node = parse_hysteria2_uri(uri, allow_insecure, stats)
        elif scheme == "trojan":
            node = parse_trojan_uri(
                uri, allow_insecure, stats, allow_pinned_tls_compat=allow_pinned_tls_compat
            )
        elif scheme == "ss":
            node = parse_shadowsocks_uri(uri, allow_insecure, stats)
        elif scheme == "vmess":
            node = parse_vmess_uri(uri, allow_insecure, stats)
        elif scheme == "tuic":
            node = parse_tuic_uri(uri, allow_insecure, stats)
        elif scheme in {"wireguard", "wg"}:
            node = parse_wireguard_uri(uri, allow_insecure, stats)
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

        dedup_key = _node_connection_signature(node)
        if dedup_key in seen_keys:
            stats["skipped_duplicate"] += 1
            continue
        seen_keys.add(dedup_key)
        parsed_nodes.append(node)

    order = [p.strip().lower() for p in (protocol_order or ["vless", "hysteria2", "trojan", "shadowsocks", "vmess", "tuic", "wireguard"]) if p.strip()]
    capped = _select_balanced_nodes(parsed_nodes, order, max_nodes=max_nodes)
    _assign_unique_tags(capped)
    stats["selected"] = len(capped)
    return capped, stats


def parse_subscription_payload(
    raw_bytes: bytes,
    allow_insecure: bool = False,
    node_filter: str = "",
    node_exclude: str = "",
    protocol_order: Optional[List[str]] = None,
    max_nodes: int = 30,
    allow_pinned_tls_compat: bool = True,
) -> Tuple[List[Dict[str, Any]], Dict[str, int], List[str], str]:
    """
    Unified subscription parser supporting:
    - Plain & base64 proxy URI lists (vless, hysteria2, trojan, ss, vmess)
    - Remnawave / Happ XRAY_JSON (single config or array of configs)
    - Native sing-box JSON subscriptions
    Returns (nodes, stats, exportable_uris, detected_format).
    """
    uris = decode_subscription_payload(raw_bytes)
    if uris:
        nodes, stats = parse_subscription_uris(
            uris,
            allow_insecure=allow_insecure,
            node_filter=node_filter,
            node_exclude=node_exclude,
            protocol_order=protocol_order,
            max_nodes=max_nodes,
            allow_pinned_tls_compat=allow_pinned_tls_compat,
        )
        return nodes, stats, uris, "uris"

    json_res = parse_json_subscription_payload(
        raw_bytes,
        allow_insecure=allow_insecure,
        node_filter=node_filter,
        node_exclude=node_exclude,
        protocol_order=protocol_order,
        max_nodes=max_nodes,
        allow_pinned_tls_compat=allow_pinned_tls_compat,
    )
    if json_res is not None:
        nodes, stats, fmt_name = json_res
        synth_uris = [u for u in (outbound_to_share_uri(n) for n in nodes) if u]
        return nodes, stats, synth_uris, fmt_name

    # Detect non-proxy response shape for clear non-secret diagnostics
    head = raw_bytes[:512].decode("utf-8", errors="ignore").strip()
    fmt = "empty"
    if head:
        low = head.lower()
        if low.startswith("<!doctype html") or low.startswith("<html") or "<html" in low:
            fmt = "html-page"
        elif low.startswith("happ://crypt"):
            fmt = "happ-encrypted"
        elif "proxies:" in low:
            fmt = "clash-yaml"
        else:
            fmt = "unknown"
    empty_stats: Dict[str, int] = {
        "total_uris": 0,
        "parsed": 0,
        "skipped_insecure": 0,
        "skipped_ssrf": 0,
        "skipped_invalid": 0,
        "skipped_unsupported": 0,
        "skipped_xhttp": 0,
        "skipped_vless_enc": 0,
        "skipped_filtered": 0,
        "skipped_duplicate": 0,
        "pinned_tls_compat": 0,
        "selected": 0,
    }
    return [], empty_stats, [], fmt


def summarize_unusable_payload(raw_bytes: bytes, uris: List[str], fmt: str) -> str:
    """Build a strictly non-secret diagnostic summary explaining why 0 proxy nodes were parsed."""
    parts = [f"format={fmt}", f"bytes={len(raw_bytes)}"]
    if uris:
        previews: List[str] = []
        for u in uris[:3]:
            try:
                sp = urllib.parse.urlsplit(u)
                sch = (sp.scheme or "?").lower()
                frag = urllib.parse.unquote(sp.fragment or "").strip()
                q = urllib.parse.parse_qs(sp.query)
                tr = (q.get("type") or [""])[0]
                sec = (q.get("security") or [""])[0]
                desc = f"{sch}://"
                if tr or sec:
                    desc += f"({','.join(x for x in (tr, sec) if x)})"
                if frag:
                    desc += f"#{frag[:60]}"
                previews.append(desc)
            except Exception:
                previews.append("<malformed-uri>")
        parts.append("samples=[" + "; ".join(previews) + "]")
    elif fmt == "html-page":
        parts.append("hint=panel returned an HTML web page instead of a subscription payload")
    elif fmt == "happ-encrypted":
        parts.append("hint=panel returned happ://crypt* payload decryptable only inside Happ app")
    elif fmt == "clash-yaml":
        parts.append("hint=panel returned Clash YAML; trying v2rayNG/sing-box User-Agent")
    return " ".join(parts)
