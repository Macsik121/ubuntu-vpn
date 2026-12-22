"""ubuntu-vpn module: ubuntu_vpn.parsers.xray_json (Python 3.10+ stdlib only)."""

from __future__ import annotations

from typing import Any, Dict, Optional

from ubuntu_vpn.config import (
    is_ssrf_host,
    is_truthy,
    safe_port,
    sanitize_tag,
)
from ubuntu_vpn.parsers.uris import (
    _apply_ws_early_data,
    _normalize_utls_fingerprint,
    _normalize_vless_flow,
    _resolve_tls_sni,
)

XRAY_TLS_PIN_VALUE_KEYS_NORM = {
    "pinnedpeercertsha256",
    "pinnedpeercertificatechainsha256",
    "pinnedpeercertificatepublickeysha256",
    "verifypeercertbyname",
    "verifypeercertinnames",
    "certificates",
    "pcs",
    "vcn",
}

XRAY_TLS_PIN_BOOL_KEYS_NORM = {
    "disablesystemroot",
    "allowinsecureifpinnedpeercertificate",
}


_TRIVIAL_PIN_STRINGS = {"", "none", "null", "false", "0"}


def _has_control_chars(val: str) -> bool:
    return any(ch in ("\x00", "\r", "\n") for ch in (val or ""))


def _has_xray_tls_pin_or_verify_override(ts: Dict[str, Any]) -> bool:
    """
    Detect Xray-core v25/v26+ TLS certificate-pinning or custom peer-name verification
    fields with a REAL non-empty pin/cert value (e.g. pinnedPeerCertSha256,
    verifyPeerCertByName, certificates).
    V3-NEW-02 / Red Line #4: pinless booleans (disableSystemRoot /
    allowInsecureIfPinnedPeerCertificate) alone NEVER grant tls.insecure: true.
    """
    for raw_k, val in ts.items():
        norm_k = str(raw_k).strip().lower().replace("_", "").replace("-", "")
        if norm_k in XRAY_TLS_PIN_VALUE_KEYS_NORM:
            if isinstance(val, str):
                cleaned = val.strip()
                if cleaned and cleaned.lower() not in _TRIVIAL_PIN_STRINGS and not _has_control_chars(cleaned):
                    return True
            elif isinstance(val, list) and any(
                (isinstance(item, dict) and bool(item))
                or (
                    isinstance(item, str)
                    and item.strip()
                    and item.strip().lower() not in _TRIVIAL_PIN_STRINGS
                    and not _has_control_chars(item)
                )
                for item in val
            ):
                return True
    return False


def _extract_xray_dialer_proxy(ob: Dict[str, Any]) -> str:
    """Extract Xray `streamSettings.sockopt.dialerProxy` target tag if present."""
    stream = ob.get("streamSettings") if isinstance(ob.get("streamSettings"), dict) else {}
    sockopt = stream.get("sockopt") if isinstance(stream.get("sockopt"), dict) else {}
    return str(sockopt.get("dialerProxy") or sockopt.get("dialer_proxy") or "").strip()


def _convert_xray_outbound_to_singbox(
    ob: Dict[str, Any],
    fallback_remark: str,
    allow_insecure: bool,
    stats: Dict[str, int],
    allow_pinned_tls_compat: bool = True,
) -> Optional[Dict[str, Any]]:
    """Convert an Xray-core outbound JSON dict (Remnawave XRAY_JSON / Happ format) to sing-box 1.12."""
    proto = str(ob.get("protocol") or "").strip().lower()
    if proto in {"freedom", "blackhole", "dns", "loopback", ""}:
        return None
    settings = ob.get("settings") if isinstance(ob.get("settings"), dict) else {}
    stream = ob.get("streamSettings") if isinstance(ob.get("streamSettings"), dict) else {}
    raw_tag = fallback_remark or str(ob.get("tag") or "")

    outbound: Optional[Dict[str, Any]] = None
    host = ""
    port = 0

    if proto == "vless":
        vnext = settings.get("vnext")
        if not isinstance(vnext, list) or not vnext or not isinstance(vnext[0], dict):
            stats["skipped_invalid"] += 1
            return None
        srv = vnext[0]
        users = srv.get("users")
        if not isinstance(users, list) or not users or not isinstance(users[0], dict):
            stats["skipped_invalid"] += 1
            return None
        usr = users[0]
        encryption = str(usr.get("encryption") or "").strip().lower()
        if encryption and encryption != "none":
            stats["skipped_vless_enc"] = stats.get("skipped_vless_enc", 0) + 1
            stats["skipped_unsupported"] = stats.get("skipped_unsupported", 0) + 1
            return None
        host = str(srv.get("address") or "").strip()
        port = safe_port(str(srv.get("port") or ""), 0)
        uuid = str(usr.get("id") or "").strip()
        if not host or not uuid or not (1 <= port <= 65535) or _has_control_chars(host) or _has_control_chars(uuid):
            stats["skipped_invalid"] += 1
            return None
        if is_ssrf_host(host):
            stats["skipped_ssrf"] += 1
            return None
        outbound = {
            "type": "vless",
            "tag": sanitize_tag(raw_tag, f"vless-{host}-{port}"),
            "server": host,
            "server_port": port,
            "uuid": uuid,
            "domain_resolver": "dns-direct",
        }
        flow = _normalize_vless_flow(str(usr.get("flow") or ""))
        net = str(stream.get("network") or "tcp").strip().lower()
        if flow and net in {"tcp", "raw", ""}:
            outbound["flow"] = flow
    elif proto == "trojan":
        srvs = settings.get("servers")
        if not isinstance(srvs, list) or not srvs or not isinstance(srvs[0], dict):
            stats["skipped_invalid"] += 1
            return None
        srv = srvs[0]
        host = str(srv.get("address") or "").strip()
        port = safe_port(str(srv.get("port") or ""), 0)
        pwd = str(srv.get("password") or "").strip()
        if not host or not pwd or not (1 <= port <= 65535) or _has_control_chars(host) or _has_control_chars(pwd):
            stats["skipped_invalid"] += 1
            return None
        if is_ssrf_host(host):
            stats["skipped_ssrf"] += 1
            return None
        outbound = {
            "type": "trojan",
            "tag": sanitize_tag(raw_tag, f"trojan-{host}-{port}"),
            "server": host,
            "server_port": port,
            "password": pwd,
            "domain_resolver": "dns-direct",
        }
    elif proto == "shadowsocks":
        srvs = settings.get("servers")
        if not isinstance(srvs, list) or not srvs or not isinstance(srvs[0], dict):
            stats["skipped_invalid"] += 1
            return None
        srv = srvs[0]
        host = str(srv.get("address") or "").strip()
        port = safe_port(str(srv.get("port") or ""), 0)
        method = str(srv.get("method") or "").strip()
        pwd = str(srv.get("password") or "").strip()
        if not host or not method or not pwd or not (1 <= port <= 65535) or _has_control_chars(host) or _has_control_chars(pwd):
            stats["skipped_invalid"] += 1
            return None
        if is_ssrf_host(host):
            stats["skipped_ssrf"] += 1
            return None
        outbound = {
            "type": "shadowsocks",
            "tag": sanitize_tag(raw_tag, f"ss-{host}-{port}"),
            "server": host,
            "server_port": port,
            "method": method,
            "password": pwd,
            "domain_resolver": "dns-direct",
        }
    elif proto == "vmess":
        vnext = settings.get("vnext")
        if not isinstance(vnext, list) or not vnext or not isinstance(vnext[0], dict):
            stats["skipped_invalid"] += 1
            return None
        srv = vnext[0]
        users = srv.get("users")
        if not isinstance(users, list) or not users or not isinstance(users[0], dict):
            stats["skipped_invalid"] += 1
            return None
        usr = users[0]
        encryption = str(usr.get("encryption") or "").strip().lower()
        if encryption and encryption != "none":
            stats["skipped_vless_enc"] = stats.get("skipped_vless_enc", 0) + 1
            stats["skipped_unsupported"] = stats.get("skipped_unsupported", 0) + 1
            return None
        host = str(srv.get("address") or "").strip()
        port = safe_port(str(srv.get("port") or ""), 0)
        uuid = str(usr.get("id") or "").strip()
        if not host or not uuid or not (1 <= port <= 65535) or _has_control_chars(host) or _has_control_chars(uuid):
            stats["skipped_invalid"] += 1
            return None
        if is_ssrf_host(host):
            stats["skipped_ssrf"] += 1
            return None
        outbound = {
            "type": "vmess",
            "tag": sanitize_tag(raw_tag, f"vmess-{host}-{port}"),
            "server": host,
            "server_port": port,
            "uuid": uuid,
            "security": str(usr.get("security") or "auto"),
            "alter_id": int(usr.get("alterId") or 0),
            "domain_resolver": "dns-direct",
        }
    else:
        stats["skipped_unsupported"] += 1
        return None

    # Stream security (TLS / Reality)
    sec = str(stream.get("security") or "").strip().lower()
    # SUB-05: reject plaintext VLESS when VPN_ALLOW_INSECURE=0
    if proto == "vless" and sec not in {"tls", "reality"} and not allow_insecure:
        stats["skipped_insecure"] += 1
        return None
    if sec == "reality":
        rs = stream.get("realitySettings") if isinstance(stream.get("realitySettings"), dict) else {}
        pbk = str(rs.get("publicKey") or rs.get("password") or "").strip()
        if not pbk or _has_control_chars(pbk):
            stats["skipped_invalid"] += 1
            return None
        sni = str(rs.get("serverName") or host).strip()
        if _has_control_chars(sni):
            stats["skipped_invalid"] += 1
            return None
        fp = _normalize_utls_fingerprint(str(rs.get("fingerprint") or "chrome"), for_reality=True) or "chrome"
        sid = str(rs.get("shortId") or "").strip()
        if _has_control_chars(sid):
            stats["skipped_invalid"] += 1
            return None
        reality_cfg: Dict[str, Any] = {"enabled": True, "public_key": pbk}
        if sid:
            reality_cfg["short_id"] = sid
        outbound["tls"] = {
            "enabled": True,
            "server_name": sni,
            "utls": {"enabled": True, "fingerprint": fp},
            "reality": reality_cfg,
        }
    elif sec == "tls" or proto == "trojan":
        ts = stream.get("tlsSettings") if isinstance(stream.get("tlsSettings"), dict) else {}
        insecure_flag = is_truthy(ts.get("allowInsecure"))
        has_pin_override = _has_xray_tls_pin_or_verify_override(ts)
        need_insecure_compat = False
        if has_pin_override:
            if allow_pinned_tls_compat or allow_insecure:
                need_insecure_compat = True
                stats["pinned_tls_compat"] = stats.get("pinned_tls_compat", 0) + 1
            else:
                stats["skipped_insecure"] += 1
                return None
        elif insecure_flag:
            if not allow_insecure:
                stats["skipped_insecure"] += 1
                return None
            need_insecure_compat = True
        raw_sni = str(ts.get("serverName") or "")
        if _has_control_chars(raw_sni):
            stats["skipped_invalid"] += 1
            return None
        sni = _resolve_tls_sni(raw_sni, host)
        tls_cfg: Dict[str, Any] = {"enabled": True}
        if sni:
            tls_cfg["server_name"] = sni
        fp = _normalize_utls_fingerprint(str(ts.get("fingerprint") or ""))
        if fp:
            tls_cfg["utls"] = {"enabled": True, "fingerprint": fp}
        alpn = ts.get("alpn")
        if isinstance(alpn, list) and alpn:
            tls_cfg["alpn"] = [str(a) for a in alpn if str(a).strip()]
        if need_insecure_compat:
            tls_cfg["insecure"] = True
        outbound["tls"] = tls_cfg

    # Stream transport
    net = str(stream.get("network") or "tcp").strip().lower()
    if net == "grpc":
        gs = stream.get("grpcSettings") if isinstance(stream.get("grpcSettings"), dict) else {}
        tr: Dict[str, Any] = {"type": "grpc"}
        if gs.get("serviceName"):
            tr["service_name"] = str(gs["serviceName"])
        outbound["transport"] = tr
    elif net == "ws":
        ws = stream.get("wsSettings") if isinstance(stream.get("wsSettings"), dict) else {}
        tr = {"type": "ws"}
        ed_explicit = safe_port(str(ws.get("ed") or ws.get("maxEarlyData") or ""), 0)
        _apply_ws_early_data(tr, str(ws.get("path") or ""), explicit_ed=ed_explicit)
        hdrs = ws.get("headers") if isinstance(ws.get("headers"), dict) else {}
        ws_host = hdrs.get("Host") or hdrs.get("host") or ws.get("host")
        if ws_host:
            tr["headers"] = {"Host": str(ws_host)}
        outbound["transport"] = tr
    elif net == "httpupgrade":
        hu = stream.get("httpupgradeSettings") if isinstance(stream.get("httpupgradeSettings"), dict) else {}
        tr = {"type": "httpupgrade"}
        if hu.get("path"):
            tr["path"] = str(hu["path"])
        if hu.get("host"):
            tr["host"] = str(hu["host"])
        outbound["transport"] = tr
    elif net in {"http", "h2"}:
        hs = stream.get("httpSettings") if isinstance(stream.get("httpSettings"), dict) else {}
        tr = {"type": "http"}
        if hs.get("path"):
            tr["path"] = str(hs["path"])
        if isinstance(hs.get("host"), list) and hs["host"]:
            tr["host"] = [str(h) for h in hs["host"] if str(h).strip()]
        elif isinstance(hs.get("host"), str) and hs["host"].strip():
            tr["host"] = [hs["host"].strip()]
        outbound["transport"] = tr
    elif net in {"xhttp", "splithttp"}:
        stats["skipped_xhttp"] = stats.get("skipped_xhttp", 0) + 1
        stats["skipped_unsupported"] = stats.get("skipped_unsupported", 0) + 1
        return None
    elif net not in {"tcp", "raw", ""}:
        stats["skipped_unsupported"] += 1
        return None

    return outbound
