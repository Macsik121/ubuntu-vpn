"""ubuntu-vpn module: ubuntu_vpn.parsers.uris (Python 3.10+ stdlib only)."""

from __future__ import annotations

import base64
import json
import re
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from ubuntu_vpn.config import (
    is_ip_literal,
    is_ssrf_host,
    is_truthy,
    safe_port,
    sanitize_tag,
)

PROXY_URI_SCHEME_RE = re.compile(
    r"^(?:vless|hysteria2|hy2|trojan|ss|vmess|tuic|wireguard|wg|happ)://",
    re.IGNORECASE,
)


def decode_subscription_payload(raw_bytes: bytes) -> List[str]:
    """
    Decode plain proxy URI list or base64-encoded proxy URI list into raw URI lines.
    - Matches ONLY real proxy schemes (never random https:// URLs inside JSON or HTML).
    - Strips leading `#...` metadata comment lines before base64 decoding.
    """
    text = raw_bytes.decode("utf-8-sig", errors="ignore").strip()
    if not text:
        return []

    def extract_uris(content: str) -> List[str]:
        out: List[str] = []
        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if PROXY_URI_SCHEME_RE.match(line):
                out.append(line)
        return out

    direct_lines = extract_uris(text)
    if direct_lines:
        return direct_lines

    # Strip `#profile-title:` / `#subscription-userinfo:` headers before base64 decode
    non_comment = "\n".join(
        ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")
    )
    if not non_comment or non_comment.lstrip().startswith(("{", "[", "<")):
        return []

    compact = re.sub(r"\s+", "", non_comment)
    padding = (-len(compact)) % 4
    padded = compact + ("=" * padding)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = decoder(padded).decode("utf-8-sig", errors="ignore")
            lines = extract_uris(decoded)
            if lines:
                return lines
        except Exception:
            continue
    return []


SINGBOX_UTLS_FINGERPRINTS = {
    "chrome",
    "firefox",
    "edge",
    "safari",
    "360",
    "qq",
    "ios",
    "android",
    "random",
    "randomized",
}


_REALITY_UNSAFE_UTLS_FINGERPRINTS = {"android", "360"}


def _normalize_utls_fingerprint(fp: str, *, for_reality: bool = False) -> str:
    """Map Xray-only uTLS fingerprint aliases onto sing-box 1.12 supported values.

    When ``for_reality=True``, avoids ``android``/``360`` fingerprints whose Go uTLS
    profiles lack TLS 1.3 key shares required by REALITY in sing-box 1.12.8.
    """
    low = (fp or "").strip().lower()
    if not low or low == "none":
        return ""
    resolved = low if low in SINGBOX_UTLS_FINGERPRINTS else ""
    if not resolved:
        for prefix in ("chrome", "firefox", "safari", "edge", "ios", "android", "qq", "360", "randomized", "random"):
            if low.startswith(prefix):
                resolved = prefix
                break
        else:
            resolved = "chrome"
    if for_reality and resolved in _REALITY_UNSAFE_UTLS_FINGERPRINTS:
        return "chrome"
    return resolved


_is_ip_literal = is_ip_literal


def _set_domain_resolver(outbound: Dict[str, Any], host: str) -> None:
    """Attach domain_resolver='dns-direct' strictly for hostname servers (never IP literals)."""
    if is_ip_literal(host):
        outbound.pop("domain_resolver", None)
    else:
        outbound["domain_resolver"] = "dns-direct"


def _resolve_tls_sni(explicit_sni: str, fallback_host: str, *, for_reality: bool = False) -> str:
    """
    Resolve TLS SNI while respecting RFC 6066 (never send raw IPv4/IPv6 literals as TLS SNI
    when serverName/sni is omitted on bare-IP TLS servers). Reality requires a domain server_name.
    """
    raw = (explicit_sni or "").strip()
    if raw:
        if not for_reality and _is_ip_literal(raw):
            return ""
        return raw
    fb = (fallback_host or "").strip()
    if not for_reality and _is_ip_literal(fb):
        return ""
    return fb


def _normalize_vless_flow(flow: str) -> str:
    val = (flow or "").strip()
    if val.lower() == "xtls-rprx-vision-udp443":
        return "xtls-rprx-vision"
    return val


def _extract_ws_early_data(raw_path: str, explicit_ed: int = 0) -> Tuple[str, int]:
    """
    Convert Xray/NekoBox WebSocket path suffix `/ws?ed=2048` into native sing-box 1.12
    `(clean_path, max_early_data)` fields (`early_data_header_name = "Sec-WebSocket-Protocol"`).
    """
    ed = max(0, int(explicit_ed or 0))
    path = (raw_path or "").strip()
    if "?" in path:
        base_p, q_str = path.split("?", 1)
        q_pairs = urllib.parse.parse_qsl(q_str, keep_blank_values=True)
        kept_pairs: List[Tuple[str, str]] = []
        for k, v in q_pairs:
            if k.lower() == "ed" and v.strip().isdigit():
                ed = max(ed, int(v.strip()))
            else:
                kept_pairs.append((k, v))
        clean_base = base_p or "/"
        path = f"{clean_base}?{urllib.parse.urlencode(kept_pairs)}" if kept_pairs else clean_base
    return path, ed


def _apply_ws_early_data(transport: Dict[str, Any], raw_path: str, explicit_ed: int = 0) -> None:
    clean_path, ed = _extract_ws_early_data(raw_path, explicit_ed=explicit_ed)
    if clean_path:
        transport["path"] = clean_path
    if ed > 0:
        transport["max_early_data"] = ed
        transport["early_data_header_name"] = "Sec-WebSocket-Protocol"


def _has_ctrl(val: str) -> bool:
    return any(ch in ("\x00", "\r", "\n") for ch in (val or ""))


def _is_meaningful_pin(val: str) -> bool:
    low = (val or "").strip().lower()
    return bool(low) and low not in {"none", "null", "false", "0"} and not _has_ctrl(val)


def parse_vless_uri(
    uri: str,
    allow_insecure: bool,
    stats: Dict[str, int],
    allow_pinned_tls_compat: bool = True,
) -> Optional[Dict[str, Any]]:
    try:
        parsed = urllib.parse.urlsplit(uri)
    except ValueError:
        stats["skipped_invalid"] += 1
        return None

    uuid = urllib.parse.unquote(parsed.username or "").strip()
    host = parsed.hostname or ""
    try:
        port = 443 if parsed.port is None else parsed.port
    except ValueError:
        stats["skipped_invalid"] += 1
        return None

    if not uuid or not host or not (1 <= port <= 65535) or _has_ctrl(uuid) or _has_ctrl(host) or any(ch.isspace() for ch in uuid):
        stats["skipped_invalid"] += 1
        return None
    if is_ssrf_host(host):
        stats["skipped_ssrf"] += 1
        return None

    q = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}
    encryption = (q.get("encryption") or "").strip().lower()
    if encryption and encryption != "none":
        stats["skipped_vless_enc"] = stats.get("skipped_vless_enc", 0) + 1
        stats["skipped_unsupported"] = stats.get("skipped_unsupported", 0) + 1
        return None
    security = (q.get("security") or "").strip().lower()
    net_type = (q.get("type") or "tcp").strip().lower()
    raw_sni = (q.get("sni") or "").strip()
    fp = _normalize_utls_fingerprint(q.get("fp") or "", for_reality=(security == "reality"))
    flow = _normalize_vless_flow(q.get("flow") or "")
    pbk = (q.get("pbk") or "").strip().replace(" ", "+")
    sid = (q.get("sid") or "").strip()
    alpn_raw = (q.get("alpn") or "").strip()
    pcs = (q.get("pcs") or q.get("pinnedPeerCertSha256") or "").strip()
    vcn = (q.get("vcn") or q.get("verifyPeerCertByName") or "").strip()
    service_name = (q.get("serviceName") or q.get("path") or "").strip()

    if any(_has_ctrl(x) for x in (raw_sni, pbk, sid, alpn_raw, flow)):
        stats["skipped_invalid"] += 1
        return None

    # SUB-05: reject plaintext VLESS when VPN_ALLOW_INSECURE=0
    if security not in {"tls", "reality"} and not allow_insecure:
        stats["skipped_insecure"] += 1
        return None

    raw_insecure = is_truthy(q.get("allowInsecure")) or is_truthy(q.get("insecure"))
    has_pin_override = security == "tls" and (_is_meaningful_pin(pcs) or _is_meaningful_pin(vcn))
    need_insecure_compat = False
    if has_pin_override:
        if allow_pinned_tls_compat or allow_insecure:
            need_insecure_compat = True
            stats["pinned_tls_compat"] = stats.get("pinned_tls_compat", 0) + 1
        else:
            stats["skipped_insecure"] += 1
            return None
    elif raw_insecure:
        if not allow_insecure:
            stats["skipped_insecure"] += 1
            return None
        need_insecure_compat = True

    tag = sanitize_tag(parsed.fragment, f"vless-{host}-{port}")
    outbound: Dict[str, Any] = {
        "type": "vless",
        "tag": tag,
        "server": host,
        "server_port": port,
        "uuid": uuid,
    }
    _set_domain_resolver(outbound, host)

    if flow and net_type in {"tcp", "raw", ""}:
        outbound["flow"] = flow

    if security in {"tls", "reality"}:
        sni = _resolve_tls_sni(raw_sni, host, for_reality=(security == "reality"))
        tls_cfg: Dict[str, Any] = {"enabled": True}
        if sni:
            tls_cfg["server_name"] = sni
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
            if need_insecure_compat:
                tls_cfg["insecure"] = True
        outbound["tls"] = tls_cfg

    if net_type == "grpc":
        transport: Dict[str, Any] = {"type": "grpc"}
        if service_name:
            transport["service_name"] = service_name
        outbound["transport"] = transport
    elif net_type == "ws":
        transport = {"type": "ws"}
        ed_param = safe_port(q.get("ed"), 0)
        _apply_ws_early_data(transport, q.get("path") or "", explicit_ed=ed_param)
        if q.get("host"):
            transport["headers"] = {"Host": q["host"]}
        outbound["transport"] = transport
    elif net_type == "httpupgrade":
        transport = {"type": "httpupgrade"}
        if q.get("path"):
            transport["path"] = q["path"]
        if q.get("host"):
            transport["host"] = q["host"]
        outbound["transport"] = transport
    elif net_type in {"http", "h2"}:
        transport = {"type": "http"}
        if q.get("path"):
            transport["path"] = q["path"]
        if q.get("host"):
            hosts = [h.strip() for h in q["host"].split(",") if h.strip()]
            if hosts:
                transport["host"] = hosts
        outbound["transport"] = transport
    elif net_type in {"xhttp", "splithttp"}:
        stats["skipped_xhttp"] = stats.get("skipped_xhttp", 0) + 1
        stats["skipped_unsupported"] = stats.get("skipped_unsupported", 0) + 1
        return None
    elif net_type not in {"tcp", "raw", ""}:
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
        port = 443 if parsed.port is None else parsed.port
    except ValueError:
        stats["skipped_invalid"] += 1
        return None

    if not password or not host or not (1 <= port <= 65535) or _has_ctrl(password) or _has_ctrl(host):
        stats["skipped_invalid"] += 1
        return None
    if is_ssrf_host(host):
        stats["skipped_ssrf"] += 1
        return None

    q = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}
    raw_sni = q.get("sni") or ""
    if _has_ctrl(raw_sni) or _has_ctrl(q.get("obfs-password") or ""):
        stats["skipped_invalid"] += 1
        return None
    sni = _resolve_tls_sni(raw_sni, host)
    alpn_raw = (q.get("alpn") or "").strip()
    obfs_type = (q.get("obfs") or "").strip()
    obfs_pass = (q.get("obfs-password") or "").strip()
    insecure_flag = is_truthy(q.get("insecure")) or is_truthy(q.get("allowInsecure"))

    if insecure_flag and not allow_insecure:
        stats["skipped_insecure"] += 1
        return None

    tag = sanitize_tag(parsed.fragment, f"hy2-{host}-{port}")
    tls_cfg: Dict[str, Any] = {"enabled": True}
    if sni:
        tls_cfg["server_name"] = sni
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
        "tls": tls_cfg,
    }
    _set_domain_resolver(outbound, host)
    if obfs_type:
        outbound["obfs"] = {"type": obfs_type, "password": obfs_pass}
    return outbound


def parse_trojan_uri(
    uri: str,
    allow_insecure: bool,
    stats: Dict[str, int],
    allow_pinned_tls_compat: bool = True,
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
        port = 443 if parsed.port is None else parsed.port
    except ValueError:
        stats["skipped_invalid"] += 1
        return None

    if not password or not host or not (1 <= port <= 65535) or _has_ctrl(password) or _has_ctrl(host):
        stats["skipped_invalid"] += 1
        return None
    if is_ssrf_host(host):
        stats["skipped_ssrf"] += 1
        return None

    q = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}
    raw_sni = q.get("sni") or q.get("peer") or ""
    if _has_ctrl(raw_sni):
        stats["skipped_invalid"] += 1
        return None
    sni = _resolve_tls_sni(raw_sni, host)
    fp = _normalize_utls_fingerprint(q.get("fp") or "")
    alpn_raw = (q.get("alpn") or "").strip()
    net_type = (q.get("type") or "tcp").strip().lower()
    pcs = (q.get("pcs") or q.get("pinnedPeerCertSha256") or "").strip()
    vcn = (q.get("vcn") or q.get("verifyPeerCertByName") or "").strip()
    raw_insecure = is_truthy(q.get("allowInsecure")) or is_truthy(q.get("insecure"))
    has_pin_override = _is_meaningful_pin(pcs) or _is_meaningful_pin(vcn)
    need_insecure_compat = False
    if has_pin_override:
        if allow_pinned_tls_compat or allow_insecure:
            need_insecure_compat = True
            stats["pinned_tls_compat"] = stats.get("pinned_tls_compat", 0) + 1
        else:
            stats["skipped_insecure"] += 1
            return None
    elif raw_insecure:
        if not allow_insecure:
            stats["skipped_insecure"] += 1
            return None
        need_insecure_compat = True

    tls_cfg: Dict[str, Any] = {"enabled": True}
    if sni:
        tls_cfg["server_name"] = sni
    if fp:
        tls_cfg["utls"] = {"enabled": True, "fingerprint": fp}
    if alpn_raw:
        alpn_list = [item.strip() for item in alpn_raw.split(",") if item.strip()]
        if alpn_list:
            tls_cfg["alpn"] = alpn_list
    if need_insecure_compat:
        tls_cfg["insecure"] = True

    outbound: Dict[str, Any] = {
        "type": "trojan",
        "tag": sanitize_tag(parsed.fragment, f"trojan-{host}-{port}"),
        "server": host,
        "server_port": port,
        "password": password,
        "tls": tls_cfg,
    }
    _set_domain_resolver(outbound, host)
    if net_type == "ws":
        transport: Dict[str, Any] = {"type": "ws"}
        _apply_ws_early_data(transport, q.get("path") or "", explicit_ed=safe_port(q.get("ed"), 0))
        if q.get("host"):
            transport["headers"] = {"Host": q["host"]}
        outbound["transport"] = transport
    elif net_type == "grpc":
        transport = {"type": "grpc"}
        svc = (q.get("serviceName") or q.get("path") or "").strip()
        if svc:
            transport["service_name"] = svc
        outbound["transport"] = transport
    elif net_type == "httpupgrade":
        transport = {"type": "httpupgrade"}
        if q.get("path"):
            transport["path"] = q["path"]
        if q.get("host"):
            transport["host"] = q["host"]
        outbound["transport"] = transport
    elif net_type in {"xhttp", "splithttp"}:
        stats["skipped_xhttp"] = stats.get("skipped_xhttp", 0) + 1
        stats["skipped_unsupported"] = stats.get("skipped_unsupported", 0) + 1
        return None
    elif net_type not in {"tcp", "raw", ""}:
        stats["skipped_unsupported"] += 1
        return None
    return outbound


def parse_shadowsocks_uri(
    uri: str, allow_insecure: bool, stats: Dict[str, int]
) -> Optional[Dict[str, Any]]:
    _ = allow_insecure
    try:
        parsed = urllib.parse.urlsplit(uri)
    except ValueError:
        stats["skipped_invalid"] += 1
        return None

    tag = sanitize_tag(parsed.fragment, "")
    method = ""
    password = ""
    host = ""
    port = 0

    if parsed.hostname and parsed.port:
        host = parsed.hostname
        port = int(parsed.port)
        user_raw = urllib.parse.unquote(parsed.username or "")
        if parsed.password is not None:
            method = user_raw.strip()
            password = urllib.parse.unquote(parsed.password)
        else:
            compact = user_raw.strip()
            padded = compact + ("=" * ((-len(compact)) % 4))
            decoded = ""
            for dec in (base64.urlsafe_b64decode, base64.b64decode):
                try:
                    decoded = dec(padded).decode("utf-8", errors="strict")
                    break
                except Exception:
                    continue
            if ":" in decoded:
                method, password = decoded.split(":", 1)
    else:
        body = uri[len("ss://") :].split("#", 1)[0].split("?", 1)[0].strip()
        padded = body + ("=" * ((-len(body)) % 4))
        decoded = ""
        for dec in (base64.urlsafe_b64decode, base64.b64decode):
            try:
                decoded = dec(padded).decode("utf-8", errors="strict")
                break
            except Exception:
                continue
        if "@" in decoded and ":" in decoded:
            creds, hostport = decoded.rsplit("@", 1)
            if ":" in creds and ":" in hostport:
                method, password = creds.split(":", 1)
                h_part, p_part = hostport.rsplit(":", 1)
                host = h_part.strip("[]")
                port = safe_port(p_part, 0)

    if not method or not password or not host or not (1 <= port <= 65535):
        stats["skipped_invalid"] += 1
        return None
    if is_ssrf_host(host):
        stats["skipped_ssrf"] += 1
        return None

    outbound: Dict[str, Any] = {
        "type": "shadowsocks",
        "tag": tag or f"ss-{host}-{port}",
        "server": host,
        "server_port": port,
        "method": method.strip(),
        "password": password,
    }
    _set_domain_resolver(outbound, host)
    return outbound


def parse_vmess_uri(
    uri: str, allow_insecure: bool, stats: Dict[str, int]
) -> Optional[Dict[str, Any]]:
    body = uri[len("vmess://") :].split("#", 1)[0].strip()
    padded = body + ("=" * ((-len(body)) % 4))
    data: Optional[Dict[str, Any]] = None
    for dec in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            obj = json.loads(dec(padded).decode("utf-8", errors="ignore"))
            if isinstance(obj, dict):
                data = obj
                break
        except Exception:
            continue
    if not data:
        stats["skipped_invalid"] += 1
        return None

    host = str(data.get("add") or "").strip()
    port = safe_port(str(data.get("port") or ""), 0)
    uuid = str(data.get("id") or "").strip()
    if not host or not uuid or not (1 <= port <= 65535) or any(_has_ctrl(x) for x in (host, uuid, str(data.get("sni") or ""), str(data.get("host") or ""))):
        stats["skipped_invalid"] += 1
        return None
    if is_ssrf_host(host):
        stats["skipped_ssrf"] += 1
        return None

    net_type = str(data.get("net") or "tcp").strip().lower()
    tls_val = str(data.get("tls") or "").strip().lower()
    sni = _resolve_tls_sni(str(data.get("sni") or data.get("host") or ""), host)
    fp = _normalize_utls_fingerprint(str(data.get("fp") or ""))
    insecure_flag = is_truthy(str(data.get("allowInsecure") or "")) or is_truthy(str(data.get("insecure") or ""))
    if insecure_flag and not allow_insecure:
        stats["skipped_insecure"] += 1
        return None

    outbound: Dict[str, Any] = {
        "type": "vmess",
        "tag": sanitize_tag(str(data.get("ps") or ""), f"vmess-{host}-{port}"),
        "server": host,
        "server_port": port,
        "uuid": uuid,
        "security": str(data.get("scy") or "auto").strip() or "auto",
        "alter_id": int(data.get("aid") or 0),
    }
    _set_domain_resolver(outbound, host)
    if tls_val in {"tls", "1", "true"}:
        tls_cfg: Dict[str, Any] = {"enabled": True}
        if sni:
            tls_cfg["server_name"] = sni
        if fp:
            tls_cfg["utls"] = {"enabled": True, "fingerprint": fp}
        if insecure_flag and allow_insecure:
            tls_cfg["insecure"] = True
        outbound["tls"] = tls_cfg

    if net_type == "ws":
        transport: Dict[str, Any] = {"type": "ws"}
        _apply_ws_early_data(transport, str(data.get("path") or ""), explicit_ed=safe_port(str(data.get("ed") or ""), 0))
        if data.get("host"):
            transport["headers"] = {"Host": str(data["host"])}
        outbound["transport"] = transport
    elif net_type == "grpc":
        transport = {"type": "grpc"}
        if data.get("path"):
            transport["service_name"] = str(data["path"])
        outbound["transport"] = transport
    elif net_type == "httpupgrade":
        transport = {"type": "httpupgrade"}
        if data.get("path"):
            transport["path"] = str(data["path"])
        if data.get("host"):
            transport["host"] = str(data["host"])
        outbound["transport"] = transport
    elif net_type in {"xhttp", "splithttp"}:
        stats["skipped_xhttp"] = stats.get("skipped_xhttp", 0) + 1
        stats["skipped_unsupported"] = stats.get("skipped_unsupported", 0) + 1
        return None
    elif net_type not in {"tcp", "raw", ""}:
        stats["skipped_unsupported"] += 1
        return None
    return outbound


def parse_tuic_uri(
    uri: str, allow_insecure: bool, stats: Dict[str, int]
) -> Optional[Dict[str, Any]]:
    try:
        parsed = urllib.parse.urlsplit(uri)
    except ValueError:
        stats["skipped_invalid"] += 1
        return None

    raw_user = urllib.parse.unquote(parsed.username or "").strip()
    raw_pass = urllib.parse.unquote(parsed.password or "").strip()
    if not raw_pass and ":" in raw_user:
        uuid_part, pwd_part = raw_user.split(":", 1)
    else:
        uuid_part, pwd_part = raw_user, raw_pass

    host = parsed.hostname or ""
    try:
        port = parsed.port or 443
    except ValueError:
        stats["skipped_invalid"] += 1
        return None

    if not uuid_part or not host or not (1 <= port <= 65535) or _has_ctrl(uuid_part) or _has_ctrl(pwd_part) or _has_ctrl(host):
        stats["skipped_invalid"] += 1
        return None
    if is_ssrf_host(host):
        stats["skipped_ssrf"] += 1
        return None

    q = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}
    sni = _resolve_tls_sni(q.get("sni") or "", host)
    alpn_raw = (q.get("alpn") or "h3").strip()
    cc = (q.get("congestion_control") or "bbr").strip().lower()
    if cc not in {"cubic", "new_reno", "bbr"}:
        cc = "bbr"
    udp_mode = (q.get("udp_relay_mode") or "").strip().lower()
    insecure_flag = (
        is_truthy(q.get("allow_insecure"))
        or is_truthy(q.get("allowInsecure"))
        or is_truthy(q.get("insecure"))
    )
    if insecure_flag and not allow_insecure:
        stats["skipped_insecure"] += 1
        return None

    tls_cfg: Dict[str, Any] = {"enabled": True}
    if sni:
        tls_cfg["server_name"] = sni
    alpn_list = [item.strip() for item in alpn_raw.split(",") if item.strip()]
    if alpn_list:
        tls_cfg["alpn"] = alpn_list
    if insecure_flag and allow_insecure:
        tls_cfg["insecure"] = True

    outbound: Dict[str, Any] = {
        "type": "tuic",
        "tag": sanitize_tag(parsed.fragment, f"tuic-{host}-{port}"),
        "server": host,
        "server_port": port,
        "uuid": uuid_part,
        "password": pwd_part,
        "congestion_control": cc,
        "tls": tls_cfg,
    }
    _set_domain_resolver(outbound, host)
    if udp_mode in {"native", "quic"}:
        outbound["udp_relay_mode"] = udp_mode
    return outbound


def parse_wireguard_uri(
    uri: str, allow_insecure: bool, stats: Dict[str, int]
) -> Optional[Dict[str, Any]]:
    _ = allow_insecure
    try:
        parsed = urllib.parse.urlsplit(uri)
    except ValueError:
        stats["skipped_invalid"] += 1
        return None

    priv_key = urllib.parse.unquote(parsed.username or "").strip().replace(" ", "+")
    host = parsed.hostname or ""
    try:
        port = 51820 if parsed.port is None else parsed.port
    except ValueError:
        stats["skipped_invalid"] += 1
        return None

    q = {k.lower(): v[0] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}
    pub_key = (
        q.get("publickey") or q.get("public_key") or q.get("peer_public_key") or ""
    ).strip().replace(" ", "+")
    psk = (q.get("presharedkey") or q.get("pre_shared_key") or q.get("psk") or "").strip().replace(" ", "+")
    addr_raw = (q.get("address") or q.get("ip") or "10.7.0.2/32").strip()
    addrs = [a.strip() for a in addr_raw.split(",") if a.strip()]
    addrs = [(a if "/" in a else (f"{a}/128" if ":" in a else f"{a}/32")) for a in addrs] or ["10.7.0.2/32"]
    wg_mtu = max(1200, min(1420, safe_port(q.get("mtu"), 1280)))

    if not priv_key or not pub_key or not host or not (1 <= port <= 65535) or any(_has_ctrl(x) for x in (priv_key, pub_key, psk, host)):
        stats["skipped_invalid"] += 1
        return None
    if is_ssrf_host(host):
        stats["skipped_ssrf"] += 1
        return None

    reserved_vals: Optional[List[int]] = None
    res_raw = (q.get("reserved") or "").strip()
    if res_raw:
        parts = [p.strip() for p in res_raw.split(",") if p.strip()]
        if len(parts) == 3 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
            reserved_vals = [int(p) for p in parts]

    node: Dict[str, Any] = {
        "type": "wireguard",
        "tag": sanitize_tag(parsed.fragment, f"wg-{host}-{port}"),
        "server": host,
        "server_port": port,
        "private_key": priv_key,
        "peer_public_key": pub_key,
        "local_address": addrs,
        "mtu": wg_mtu,
    }
    _set_domain_resolver(node, host)
    if psk:
        node["pre_shared_key"] = psk
    if reserved_vals is not None:
        node["reserved"] = reserved_vals
    return node


def _node_to_singbox_wireguard_endpoint(node: Dict[str, Any]) -> Dict[str, Any]:
    """Convert canonical internal WireGuard node dict into sing-box 1.12 native endpoint object."""
    peer: Dict[str, Any] = {
        "address": str(node["server"]),
        "port": int(node["server_port"]),
        "public_key": str(node["peer_public_key"]),
        "allowed_ips": ["0.0.0.0/0", "::/0"],
    }
    if node.get("pre_shared_key"):
        peer["pre_shared_key"] = str(node["pre_shared_key"])
    if isinstance(node.get("reserved"), list) and len(node["reserved"]) == 3:
        peer["reserved"] = [int(x) for x in node["reserved"]]

    ep: Dict[str, Any] = {
        "type": "wireguard",
        "tag": str(node["tag"]),
        "system": False,
        "mtu": max(1200, min(1500, int(node.get("mtu") or 1280))),
        "address": list(node.get("local_address") or ["10.7.0.2/32"]),
        "private_key": str(node["private_key"]),
        "peers": [peer],
    }
    if not is_ip_literal(str(node["server"])):
        ep["domain_resolver"] = str(node.get("domain_resolver") or "dns-direct")
    if node.get("detour"):
        ep["detour"] = str(node["detour"])
    return ep


def outbound_to_share_uri(node: Dict[str, Any]) -> Optional[str]:
    """Synthesize a portable share URI from a sing-box outbound (for export-uris / NekoBox)."""
    ptype = str(node.get("type") or "").lower()
    host = str(node.get("server") or "")
    port = int(node.get("server_port") or 443)
    host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
    frag = urllib.parse.quote(str(node.get("tag") or f"{ptype}-{host}"), safe="")
    tls = node.get("tls") if isinstance(node.get("tls"), dict) else {}
    tr = node.get("transport") if isinstance(node.get("transport"), dict) else {}

    if ptype == "vless" and node.get("uuid"):
        params: Dict[str, str] = {"encryption": "none"}
        if node.get("flow"):
            params["flow"] = str(node["flow"])
        tr_type = str(tr.get("type") or "tcp")
        params["type"] = tr_type
        if tr_type == "grpc" and tr.get("service_name"):
            params["serviceName"] = str(tr["service_name"])
        elif tr_type in {"ws", "httpupgrade"}:
            if tr.get("path"):
                params["path"] = str(tr["path"])
            h = tr.get("host") or (tr.get("headers") or {}).get("Host")
            if h:
                params["host"] = str(h)
        if tls.get("enabled"):
            reality = tls.get("reality") if isinstance(tls.get("reality"), dict) else {}
            if reality.get("enabled"):
                params["security"] = "reality"
                if reality.get("public_key"):
                    params["pbk"] = str(reality["public_key"])
                if reality.get("short_id"):
                    params["sid"] = str(reality["short_id"])
            else:
                params["security"] = "tls"
            if tls.get("server_name"):
                params["sni"] = str(tls["server_name"])
            utls = tls.get("utls") if isinstance(tls.get("utls"), dict) else {}
            if utls.get("fingerprint"):
                params["fp"] = str(utls["fingerprint"])
            if tls.get("insecure"):
                params["allowInsecure"] = "1"
        return f"vless://{node['uuid']}@{host_fmt}:{port}?{urllib.parse.urlencode(params)}#{frag}"

    if ptype == "hysteria2" and node.get("password"):
        params = {}
        if tls.get("server_name"):
            params["sni"] = str(tls["server_name"])
        if tls.get("insecure"):
            params["insecure"] = "1"
        obfs = node.get("obfs") if isinstance(node.get("obfs"), dict) else {}
        if obfs.get("type"):
            params["obfs"] = str(obfs["type"])
            if obfs.get("password"):
                params["obfs-password"] = str(obfs["password"])
        qs = f"?{urllib.parse.urlencode(params)}" if params else ""
        pwd = urllib.parse.quote(str(node["password"]), safe="")
        return f"hysteria2://{pwd}@{host_fmt}:{port}/{qs}#{frag}"

    if ptype == "trojan" and node.get("password"):
        params = {}
        if tls.get("server_name"):
            params["sni"] = str(tls["server_name"])
        if tr.get("type"):
            params["type"] = str(tr["type"])
        if tls.get("insecure"):
            params["allowInsecure"] = "1"
        qs = f"?{urllib.parse.urlencode(params)}" if params else ""
        pwd = urllib.parse.quote(str(node["password"]), safe="")
        return f"trojan://{pwd}@{host_fmt}:{port}{qs}#{frag}"

    if ptype == "shadowsocks" and node.get("method") and node.get("password"):
        userinfo = base64.urlsafe_b64encode(f"{node['method']}:{node['password']}".encode("utf-8")).decode("ascii").rstrip("=")
        return f"ss://{userinfo}@{host_fmt}:{port}#{frag}"

    if ptype == "vmess" and node.get("uuid"):
        tr_type = str(tr.get("type") or "tcp")
        tr_host = ""
        if isinstance(tr.get("headers"), dict) and tr["headers"].get("Host"):
            tr_host = str(tr["headers"]["Host"])
        elif isinstance(tr.get("host"), list) and tr["host"]:
            tr_host = str(tr["host"][0])
        elif tr.get("host"):
            tr_host = str(tr["host"])
        tr_path = str(tr.get("service_name") if tr_type == "grpc" else (tr.get("path") or ""))
        vmess_obj = {
            "v": "2",
            "ps": str(node.get("tag") or f"vmess-{host}"),
            "add": host,
            "port": str(port),
            "id": str(node["uuid"]),
            "aid": str(int(node.get("alter_id") or 0)),
            "scy": str(node.get("security") or "auto"),
            "net": tr_type,
            "type": "none",
            "host": tr_host,
            "path": tr_path,
            "tls": "tls" if tls.get("enabled") else "",
            "sni": str(tls.get("server_name") or ""),
        }
        b64_payload = base64.b64encode(json.dumps(vmess_obj, separators=(",", ":")).encode("utf-8")).decode("ascii")
        return f"vmess://{b64_payload}"

    if ptype == "tuic" and node.get("uuid"):
        params = {"congestion_control": str(node.get("congestion_control") or "bbr")}
        if tls.get("server_name"):
            params["sni"] = str(tls["server_name"])
        if isinstance(tls.get("alpn"), list) and tls["alpn"]:
            params["alpn"] = ",".join(str(a) for a in tls["alpn"])
        if node.get("udp_relay_mode"):
            params["udp_relay_mode"] = str(node["udp_relay_mode"])
        if tls.get("insecure"):
            params["allow_insecure"] = "1"
        u_enc = urllib.parse.quote(str(node["uuid"]), safe="")
        p_enc = urllib.parse.quote(str(node.get("password") or ""), safe="")
        return f"tuic://{u_enc}:{p_enc}@{host_fmt}:{port}?{urllib.parse.urlencode(params)}#{frag}"

    if ptype == "wireguard" and node.get("private_key") and node.get("peer_public_key"):
        params = {
            "publickey": str(node["peer_public_key"]),
            "address": ",".join(str(a) for a in (node.get("local_address") or ["10.7.0.2/32"])),
            "mtu": str(int(node.get("mtu") or 1280)),
        }
        if node.get("pre_shared_key"):
            params["presharedkey"] = str(node["pre_shared_key"])
        if isinstance(node.get("reserved"), list) and len(node["reserved"]) == 3:
            params["reserved"] = ",".join(str(int(x)) for x in node["reserved"])
        priv_enc = urllib.parse.quote(str(node["private_key"]), safe="")
        return f"wireguard://{priv_enc}@{host_fmt}:{port}?{urllib.parse.urlencode(params)}#{frag}"

    return None
