#!/usr/bin/env python3
"""
Native Linux Host read-only VPN Status Dashboard & JSON API (127.0.0.1:9099).
- Strictly loopback-bound (127.0.0.1 / ::1 / localhost), zero secrets exposed, strict CSP headers.
- D4 isolated: reads ONLY status-snapshot.json, status.env, sing-box.log, and cached
  non-secret nodes.metrics.json (ZERO journalctl calls, ZERO clash_secret reads!).
- Fail-closed probe gating: active egress probes run ONLY when mode=='strict',
  state=='UP', sing-box running, TUN UP (and active client connected for background refresh).
- HTTPS-only strict HTTP 204 probes, _NoRedirectHandler, Host/Origin/Sec-Fetch-Site CSRF
  guards, BUST_COOLDOWN rate limiting, daemon_threads=True, and handler timeouts.
"""

from __future__ import annotations

import concurrent.futures
import html
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

_SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

try:
    from ubuntu_vpn.redaction import redact_text as _shared_redact_text  # type: ignore
except Exception:
    _shared_redact_text = None

HOST = os.environ.get("VPN_STATUS_BIND", "127.0.0.1")
PORT = int(os.environ.get("VPN_STATUS_PORT", "9099"))
RUN_VPN_DIR = os.environ.get("HOST_VPN_RUN_DIR", "/run/devinfra-vpn")
STATE_DIR = os.environ.get("HOST_VPN_STATE_DIR", "/var/lib/devinfra-vpn")
LOG_DIR = os.environ.get("HOST_VPN_LOG_DIR", "/var/log/devinfra-vpn")
TUN_IFACE = os.environ.get("VPN_TUN_IFACE", "sing-tun")

_EGRESS_LOCK = threading.Lock()
_EGRESS_CACHE: Dict[str, Any] = {
    "ts": 0.0,
    "geoip_ts": 0.0,
    "last_bust_ts": 0.0,
    "node": "",
    "sb_pid": "",
    "mode": "",
    "data": None,
}
_LAST_CLIENT_TS = 0.0
CLIENT_ACTIVE_WINDOW = 60.0
EGRESS_CACHE_TTL = 15.0
GEOIP_CACHE_TTL = 180.0
BUST_COOLDOWN = 2.0
MAX_GEOIP_BYTES = 65536
MAX_LOG_TAIL_BYTES = 65536

GEOIP_PROVIDERS: Tuple[Tuple[str, str, str], ...] = (
    ("ipinfo.io", "https://ipinfo.io/json", "json"),
    ("api.ip.sb", "https://api.ip.sb/geoip", "json"),
    ("ipwho.is", "https://ipwho.is/", "json"),
    ("ifconfig.me", "https://ifconfig.me/ip", "text"),
)
DEFAULT_CONNECTIVITY_204_URLS: Tuple[str, ...] = (
    "https://www.gstatic.com/generate_204",
    "https://cp.cloudflare.com/generate_204",
)

# Fallback OBS-05 regex set when ubuntu_vpn.redaction is unavailable
_FALLBACK_SHARE_RE = re.compile(
    r"\b(vless|hysteria2|hy2|hysteria|trojan|ssr?|vmess|tuic|wireguard|wg|happ)://[^\s\"'<>]+",
    re.IGNORECASE,
)
_FALLBACK_URL_RE = re.compile(
    r"\b(https?|socks5h?)://[^\s\"'<>)\]]*(?:/<redacted>|[^\s\"'<>)\]]+)",
    re.IGNORECASE,
)
_FALLBACK_AUTH_RE = re.compile(
    r"(?i)\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{4,}"
)
_FALLBACK_HEADER_RE = re.compile(
    r"(?i)\b(Cookie|Set-Cookie|X-Api-Key|Authorization)(\s*:\s*)([^\r\n]+)"
)
_FALLBACK_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_FALLBACK_KV_RE = re.compile(
    r"(?i)\b(api[_-]?key|private[_-]?key|public[_-]?key|peer_public_key|pre_shared_key|"
    r"presharedkey|short[_-]?id|psk|key|pbk|sid|pcs|password|passwd|secret|clash_secret|"
    r"access_token|token|auth|x-hwid|hwid|obfs[_-]?password|uuid)"
    r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s\"',;&|)\]]+)"
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block all HTTP redirects on active probes to prevent SSRF / scheme downgrade."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _get_probe_urls() -> Tuple[str, ...]:
    raw = os.environ.get("VPN_PROBE_URLS", "").strip()
    if raw:
        urls = tuple(
            u for u in re.split(r"[\s,]+", raw) if u.lower().startswith("https://")
        )
        if urls:
            return urls
    return DEFAULT_CONNECTIVITY_204_URLS


def _is_loopback_host(host: str) -> bool:
    h = (host or "").strip().lower()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _validate_host_header(raw_hosts: Optional[List[str]], expected_port: int) -> bool:
    """Strict Host header check blocking DNS rebinding, user@host, paths, queries, and duplicate Host."""
    if not raw_hosts or len(raw_hosts) != 1:
        return False
    value = raw_hosts[0].strip()
    if not value or any(ch in value for ch in ("@", "/", "?", "#", "\\", " ", "\t", "\r", "\n")):
        return False
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in value):
        return False

    hostname = ""
    port: Optional[int] = None
    if value.startswith("["):
        end_bracket = value.find("]")
        if end_bracket <= 1:
            return False
        hostname = value[1:end_bracket]
        rest = value[end_bracket + 1 :]
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit():
                return False
            port = int(rest[1:])
    elif value.count(":") == 1:
        hostname, port_s = value.rsplit(":", 1)
        if not port_s.isdigit():
            return False
        port = int(port_s)
    elif ":" in value:
        return False
    else:
        hostname = value

    if not _is_loopback_host(hostname):
        return False
    if port is not None and port != expected_port:
        return False
    return True


def _validate_csrf_headers(headers: Any, expected_port: int) -> bool:
    """Block cross-site browser requests via Sec-Fetch-Site and Origin validation."""
    sfs = (headers.get("Sec-Fetch-Site") or "").strip().lower()
    if sfs and sfs not in {"same-origin", "none"}:
        return False

    origin = (headers.get("Origin") or "").strip()
    if origin:
        if origin.lower() == "null":
            return False
        try:
            parsed = urllib.parse.urlsplit(origin)
        except Exception:
            return False
        if parsed.scheme != "http" or parsed.username or parsed.password or parsed.path not in {"", "/"}:
            return False
        if not parsed.hostname or not _is_loopback_host(parsed.hostname):
            return False
        o_port = parsed.port if parsed.port is not None else 80
        if o_port != expected_port:
            return False
    return True


def _read_status_env_nonsecret() -> Dict[str, str]:
    out: Dict[str, str] = {}
    path = os.path.join(RUN_VPN_DIR, "status.env")
    try:
        if os.path.islink(path):
            return out
        with open(path, "r", encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                if k in {"VPN_STATUS_PORT", "VPN_STATUS_BIND", "VPN_TUN_IFACE"}:
                    out[k] = v.strip().strip("\"'")
    except OSError:
        pass
    return out


def read_text(path: str, default: str = "") -> str:
    try:
        if os.path.islink(path):
            return default
        with open(path, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return default


def read_status_snapshot() -> Dict[str, Any]:
    path = os.path.join(RUN_VPN_DIR, "status-snapshot.json")
    try:
        if os.path.islink(path):
            return {}
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def read_active_node_metadata() -> Dict[str, Any]:
    path = os.path.join(RUN_VPN_DIR, "active_node.json")
    try:
        if os.path.islink(path):
            return {}
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def read_cached_node_metrics(active_tag: str, node_id: str = "") -> Dict[str, Any]:
    """Read strictly non-secret `nodes.metrics.json` & `ip_reputation_cache.json` without network calls."""
    entry: Dict[str, Any] = {}
    metrics_candidates = (
        os.path.join(RUN_VPN_DIR, "nodes.metrics.json"),
        os.path.join(STATE_DIR, "nodes.metrics.json"),
    )
    for metrics_path in metrics_candidates:
        try:
            if os.path.islink(metrics_path):
                continue
            with open(metrics_path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            nodes_map = raw.get("nodes") if isinstance(raw, dict) and isinstance(raw.get("nodes"), dict) else raw
            if isinstance(nodes_map, dict):
                cand = nodes_map.get(active_tag) or (nodes_map.get(node_id) if node_id else None)
                if isinstance(cand, dict):
                    entry = dict(cand)
                    break
        except Exception:
            continue

    ip_s = str(entry.get("exit_ip") or entry.get("server_ip") or "").strip()
    if ip_s and not entry.get("ip_flag"):
        rep_candidates = (
            os.path.join(RUN_VPN_DIR, "ip_reputation_cache.json"),
            os.path.join(STATE_DIR, "ip_reputation_cache.json"),
        )
        for rep_path in rep_candidates:
            try:
                if os.path.islink(rep_path):
                    continue
                with open(rep_path, "r", encoding="utf-8") as f:
                    rep_cache = json.load(f)
                if isinstance(rep_cache, dict):
                    kind = "exit_ip" if entry.get("exit_ip") else "entry_ip"
                    bucket = rep_cache.get(kind) if isinstance(rep_cache.get(kind), dict) else {}
                    hit = bucket.get(ip_s)
                    if isinstance(hit, dict) and hit.get("ip_flag"):
                        entry["ip_flag"] = hit["ip_flag"]
                        entry["verified_exit"] = kind == "exit_ip"
                        entry.setdefault("country", str(hit.get("country") or ""))
                        entry.setdefault("org", str(hit.get("org") or ""))
                        break
            except Exception:
                continue
    return entry


def is_tun_up() -> bool:
    tun_iface = _read_status_env_nonsecret().get("VPN_TUN_IFACE") or TUN_IFACE
    try:
        res = subprocess.run(["ip", "link", "show", tun_iface], capture_output=True, timeout=2)
        return res.returncode == 0
    except Exception:
        return False


def get_tun_details() -> Tuple[str, int]:
    tun_iface = _read_status_env_nonsecret().get("VPN_TUN_IFACE") or TUN_IFACE
    tun_ip = ""
    tun_mtu = 0
    try:
        res = subprocess.run(
            ["ip", "-4", "-o", "addr", "show", "dev", tun_iface],
            capture_output=True,
            text=True,
            timeout=2,
        )
        if res.returncode == 0:
            parts = res.stdout.split()
            for idx, tok in enumerate(parts):
                if tok == "inet" and idx + 1 < len(parts):
                    tun_ip = parts[idx + 1]
                    break
    except Exception:
        pass
    try:
        res2 = subprocess.run(
            ["ip", "-o", "link", "show", "dev", tun_iface],
            capture_output=True,
            text=True,
            timeout=2,
        )
        if res2.returncode == 0:
            m = re.search(r"\bmtu\s+(\d+)", res2.stdout)
            if m:
                tun_mtu = int(m.group(1))
    except Exception:
        pass
    return tun_ip, tun_mtu


def get_singbox_pid() -> str:
    try:
        res = subprocess.run(["pgrep", "-x", "sing-box"], capture_output=True, text=True, timeout=2)
        if res.returncode == 0:
            lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip().isdigit()]
            return lines[0] if lines else ""
        return ""
    except Exception:
        return ""


def get_singbox_uptime(pid: str) -> str:
    if not pid or not pid.isdigit():
        return ""
    try:
        res = subprocess.run(
            ["ps", "-p", pid, "-o", "etime="],
            capture_output=True,
            text=True,
            timeout=2,
        )
        if res.returncode == 0:
            return res.stdout.strip()
    except Exception:
        pass
    return ""


def get_host_timezone() -> str:
    tz = read_text("/etc/timezone")
    if tz:
        return tz
    try:
        target = os.path.realpath("/etc/localtime")
        marker = "zoneinfo/"
        if marker in target:
            return target.split(marker, 1)[1].strip()
    except OSError:
        pass
    return time.tzname[0] if time.tzname else ""


def _parse_geoip_payload(provider: str, kind: str, body: str) -> Optional[Dict[str, str]]:
    text = body.strip()
    if not text:
        return None
    if kind == "text":
        ip_line = text.splitlines()[0].strip()
        if ip_line and len(ip_line) <= 64 and " " not in ip_line and "<" not in ip_line:
            return {"ip": ip_line, "country": "", "city": "", "org": "", "timezone": "", "source": provider}
        return None
    payload = json.loads(text)
    if not isinstance(payload, dict) or payload.get("success") is False:
        return None
    ip = str(payload.get("ip") or "").strip()
    if not ip:
        return None
    country = str(payload.get("country_code") or payload.get("country") or "").strip()
    city = str(payload.get("city") or "").strip()
    tz_val = payload.get("timezone")
    if isinstance(tz_val, dict):
        timezone = str(tz_val.get("id") or "").strip()
    else:
        timezone = str(tz_val or "").strip()
    org = str(payload.get("organization") or payload.get("org") or "").strip()
    if not org and isinstance(payload.get("connection"), dict):
        conn = payload["connection"]
        org = str(conn.get("org") or conn.get("isp") or "").strip()
    if not org and payload.get("isp"):
        org = str(payload.get("isp") or "").strip()
    return {
        "ip": ip,
        "country": country,
        "city": city,
        "org": org,
        "timezone": timezone,
        "source": provider,
    }


def _http_get_text(url: str, timeout: float = 3.0) -> Tuple[bool, str, str]:
    # Strictly HTTPS-only and no redirects
    if not url.lower().startswith("https://"):
        return False, "", "refusing non-HTTPS probe URL"

    curl_bin = shutil.which("curl")
    if curl_bin:
        try:
            proc = subprocess.run(
                [
                    curl_bin,
                    "-4",
                    "--noproxy",
                    "*",
                    "--max-redirs",
                    "0",
                    "-fsS",
                    "--max-time",
                    f"{max(1.0, float(timeout)):.1f}",
                    "-H",
                    "User-Agent: devinfra-host-vpn-status/1.0",
                    "-H",
                    "Accept: application/json, text/plain",
                    url,
                ],
                capture_output=True,
                text=True,
                timeout=timeout + 0.8,
            )
            if proc.returncode == 0:
                return True, proc.stdout[:MAX_GEOIP_BYTES], ""
            err_msg = (proc.stderr or proc.stdout or f"curl exit {proc.returncode}").strip()
            return False, "", err_msg.splitlines()[-1][:180] if err_msg else f"curl exit {proc.returncode}"
        except subprocess.TimeoutExpired:
            return False, "", f"egress/DNS probe timed out (>{timeout:.1f}s)"
        except Exception as exc:
            return False, "", str(exc)[:180]

    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "devinfra-host-vpn-status/1.0", "Accept": "application/json, text/plain"},
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())
        with opener.open(req, timeout=timeout) as resp:
            if getattr(resp, "status", 0) != 200:
                return False, "", f"HTTP {getattr(resp, 'status', 0)}"
            return True, resp.read(MAX_GEOIP_BYTES).decode("utf-8", errors="ignore"), ""
    except Exception as exc:
        return False, "", str(exc)[:180]


def _probe_http_204(timeout: float = 3.0) -> Tuple[bool, str]:
    curl_bin = shutil.which("curl")
    probe_urls = _get_probe_urls()
    proc_lock = threading.Lock()
    active_procs: List[subprocess.Popen[str]] = []

    def _terminate_losers(winner_proc: Optional[subprocess.Popen[str]] = None) -> None:
        with proc_lock:
            to_kill = [p for p in active_procs if p is not winner_proc and p.poll() is None]
        for p in to_kill:
            try:
                p.terminate()
            except OSError:
                pass
        for p in to_kill:
            try:
                p.wait(timeout=0.2)
            except Exception:
                try:
                    p.kill()
                except OSError:
                    pass

    def _one(url: str) -> Tuple[bool, str, Optional[subprocess.Popen[str]]]:
        if not url.lower().startswith("https://"):
            return False, "refusing non-HTTPS probe URL", None
        if curl_bin:
            proc: Optional[subprocess.Popen[str]] = None
            try:
                proc = subprocess.Popen(
                    [
                        curl_bin,
                        "-4",
                        "--noproxy",
                        "*",
                        "--max-redirs",
                        "0",
                        "-sS",
                        "--connect-timeout",
                        "2",
                        "--max-time",
                        f"{max(1.0, float(timeout)):.1f}",
                        "-o",
                        "/dev/null",
                        "-w",
                        "%{http_code}",
                        url,
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                with proc_lock:
                    active_procs.append(proc)
                out, err = proc.communicate(timeout=timeout + 0.8)
                code = (out or "").strip()
                if proc.returncode == 0 and code == "204":
                    return True, "", proc
                err_msg = (err or f"HTTP {code or '000'}").strip()
                return False, err_msg.splitlines()[-1][:180], proc
            except subprocess.TimeoutExpired:
                if proc is not None:
                    try:
                        proc.kill()
                        proc.wait(timeout=0.2)
                    except Exception:
                        pass
                return False, f"egress/DNS probe timed out (>{timeout:.1f}s)", proc
            except Exception as exc:
                return False, str(exc)[:180], proc
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "devinfra-host-vpn-status/1.0"})
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())
            with opener.open(req, timeout=timeout) as resp:
                if getattr(resp, "status", 0) == 204:
                    return True, "", None
                return False, f"HTTP {getattr(resp, 'status', 0)}", None
        except Exception as exc:
            return False, str(exc)[:180], None

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=len(probe_urls))
    futs = [pool.submit(_one, u) for u in probe_urls]
    last_err = "no connectivity"
    try:
        for fut in concurrent.futures.as_completed(futs):
            ok, err, proc = fut.result()
            if ok:
                _terminate_losers(winner_proc=proc)
                return True, ""
            if err:
                last_err = err
    finally:
        _terminate_losers(winner_proc=None)
        pool.shutdown(wait=False, cancel_futures=True)
    return False, last_err


def _probe_egress_once() -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "ok": False,
        "ip": "",
        "country": "",
        "city": "",
        "org": "",
        "timezone": "",
        "reputation": {"checked": False},
        "error": "",
    }
    l7_ok, l7_err = _probe_http_204(timeout=2.0)
    if not l7_ok:
        result["error"] = l7_err or "no egress"
        return result

    deadline = time.monotonic() + 4.0
    any_http_429 = False
    for provider, url, kind in GEOIP_PROVIDERS:
        remaining = deadline - time.monotonic()
        if remaining <= 0.4:
            break
        ok, body, err = _http_get_text(url, timeout=min(2.0, remaining))
        if ok:
            try:
                parsed = _parse_geoip_payload(provider, kind, body)
            except Exception:
                continue
            if parsed:
                result.update({"ok": True, **parsed})
                return result
        elif "429" in err:
            any_http_429 = True

    result["ok"] = True
    result["ip"] = "verified (GeoIP rate-limited)" if any_http_429 else "verified (HTTP 204)"
    result["source"] = "generate_204"
    return result


def probe_egress(
    force: bool = False,
    active_node: str = "",
    bust_geoip: bool = False,
    sb_pid: str = "",
    mode: str = "",
) -> Dict[str, Any]:
    now = time.monotonic()
    with _EGRESS_LOCK:
        cached = _EGRESS_CACHE["data"]
        cached_ts = _EGRESS_CACHE["ts"]
        geoip_ts = _EGRESS_CACHE["geoip_ts"]
        last_bust_ts = _EGRESS_CACHE["last_bust_ts"]
        cached_node = _EGRESS_CACHE["node"]
        cached_pid = _EGRESS_CACHE.get("sb_pid", "")
        cached_mode = _EGRESS_CACHE.get("mode", "")

        # OBS-04 / RT-13: enforce BUST_COOLDOWN on refresh/bust requests to prevent probe amplification
        if (force or bust_geoip) and cached is not None and (now - last_bust_ts) < BUST_COOLDOWN:
            return cached
        if force or bust_geoip:
            _EGRESS_CACHE["last_bust_ts"] = now

    same_session = (
        ((not active_node) or (cached_node == active_node))
        and ((not sb_pid) or (cached_pid == sb_pid))
        and ((not mode) or (cached_mode == mode))
        and (not bust_geoip)
    )

    if not force and not bust_geoip and cached is not None and same_session and (now - cached_ts) < EGRESS_CACHE_TTL:
        return cached

    if (
        cached is not None
        and cached.get("ok")
        and cached.get("source") != "generate_204"
        and same_session
        and (now - geoip_ts) < GEOIP_CACHE_TTL
    ):
        l7_ok, l7_err = _probe_http_204(timeout=2.0)
        if l7_ok:
            refreshed = dict(cached)
            with _EGRESS_LOCK:
                _EGRESS_CACHE["ts"] = time.monotonic()
                _EGRESS_CACHE["data"] = refreshed
            return refreshed
        failed = {"ok": False, "ip": "", "country": "", "org": "", "error": l7_err}
        with _EGRESS_LOCK:
            _EGRESS_CACHE["ts"] = time.monotonic()
            _EGRESS_CACHE["data"] = failed
        return failed

    result = _probe_egress_once()
    now_after = time.monotonic()
    with _EGRESS_LOCK:
        _EGRESS_CACHE["ts"] = now_after
        _EGRESS_CACHE["data"] = result
        _EGRESS_CACHE["sb_pid"] = sb_pid
        _EGRESS_CACHE["mode"] = mode
        if result.get("ok") and result.get("source") != "generate_204":
            _EGRESS_CACHE["geoip_ts"] = now_after
            _EGRESS_CACHE["node"] = active_node
    return result


def _probe_gate_reason(mode: str, state: str, sb_pid: str, tun_up: bool) -> Optional[Dict[str, Any]]:
    """Fail-closed probe gating: active probes allowed ONLY in verified strict+UP tunnel."""
    if mode != "strict":
        return {
            "ok": False,
            "ip": "",
            "country": "",
            "org": "",
            "error": f"live probe paused (mode={mode or 'unknown'})",
        }
    if not sb_pid:
        return {
            "ok": False,
            "ip": "",
            "country": "",
            "org": "",
            "error": "sing-box stopped (blocked by strict kill-switch)",
        }
    if not tun_up:
        return {
            "ok": False,
            "ip": "",
            "country": "",
            "org": "",
            "error": f"{TUN_IFACE} interface down (blocked by strict kill-switch)",
        }
    if state != "UP":
        return {
            "ok": False,
            "ip": "",
            "country": "",
            "org": "",
            "error": f"live probe paused (state={state or 'UNKNOWN'})",
        }
    return None


def _has_active_client() -> bool:
    return (time.monotonic() - _LAST_CLIENT_TS) < CLIENT_ACTIVE_WINDOW


def _touch_client() -> None:
    global _LAST_CLIENT_TS
    _LAST_CLIENT_TS = time.monotonic()


def _background_egress_refresher() -> None:
    while True:
        try:
            if _has_active_client():
                snap = read_status_snapshot()
                mode = str(snap.get("mode") or read_text(os.path.join(RUN_VPN_DIR, "mode"), "strict"))
                state = str(snap.get("state") or read_text(os.path.join(RUN_VPN_DIR, "state"), "UNKNOWN"))
                sb_pid = get_singbox_pid()
                tun_up = is_tun_up()
                blocked = _probe_gate_reason(mode, state, sb_pid, tun_up)
                if blocked is not None:
                    with _EGRESS_LOCK:
                        _EGRESS_CACHE["ts"] = time.monotonic()
                        _EGRESS_CACHE["data"] = blocked
                        _EGRESS_CACHE["sb_pid"] = sb_pid
                        _EGRESS_CACHE["mode"] = mode
                else:
                    leaf_node = str(snap.get("active_node") or read_active_node_metadata().get("tag") or "")
                    probe_egress(force=False, active_node=leaf_node, sb_pid=sb_pid, mode=mode)
        except Exception:
            pass
        time.sleep(EGRESS_CACHE_TTL)


_SAFE_LOG_URLS = frozenset(
    {
        "https://www.gstatic.com/generate_204",
        "https://cp.cloudflare.com/generate_204",
        "https://ipinfo.io/json",
        "https://api.ip.sb/geoip",
        "https://ipwho.is/",
        "https://ifconfig.me/ip",
    }
)


def _mask_dashboard_url(match: re.Match[str]) -> str:
    raw = match.group(0)
    trailing = ""
    while raw and raw[-1] in ".,;:":
        trailing = raw[-1] + trailing
        raw = raw[:-1]
    if raw in _SAFE_LOG_URLS:
        return raw + trailing
    try:
        p = urllib.parse.urlsplit(raw)
        if (
            p.scheme == "http"
            and p.hostname
            and _is_loopback_host(p.hostname)
            and not p.username
            and not p.password
            and not p.query
            and p.path in {"", "/", "/healthz", "/api/status", "/status"}
        ):
            return raw + trailing
    except Exception:
        pass
    return "<url-redacted>" + trailing


def _redact_log_line(line: str) -> str:
    cleaned = _FALLBACK_URL_RE.sub(_mask_dashboard_url, line.strip())
    if _shared_redact_text is not None:
        cleaned = _shared_redact_text(cleaned)
        return _FALLBACK_URL_RE.sub(_mask_dashboard_url, cleaned)
    cleaned = _FALLBACK_SHARE_RE.sub(lambda m: f"{m.group(1)}://<redacted>", cleaned)
    cleaned = _FALLBACK_HEADER_RE.sub(r"\1\2<redacted>", cleaned)
    cleaned = _FALLBACK_AUTH_RE.sub(r"\1 <redacted>", cleaned)
    cleaned = _FALLBACK_UUID_RE.sub("<uuid-redacted>", cleaned)
    cleaned = _FALLBACK_KV_RE.sub(r"\1\2<redacted>", cleaned)
    return _FALLBACK_URL_RE.sub(_mask_dashboard_url, cleaned)


def tail_singbox_errors(limit: int = 8) -> List[str]:
    """D4: Read recent sing-box WARN/ERROR/FATAL lines strictly from sing-box.log (zero journalctl!)."""
    file_path = os.path.join(LOG_DIR, "sing-box.log")
    if not os.path.isfile(file_path) or os.path.islink(file_path):
        return []
    try:
        with open(file_path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            start = max(0, size - MAX_LOG_TAIL_BYTES)
            f.seek(start)
            chunk = f.read().decode("utf-8", errors="ignore")
        lines = chunk.splitlines()[-200:]
        errs = [_redact_log_line(ln) for ln in lines if ("ERROR" in ln or "FATAL" in ln or "WARN" in ln)]
        return errs[-limit:]
    except OSError:
        return []


def collect_status(force_egress: bool = False, skip_egress: bool = False, bust_geoip: bool = False) -> Dict[str, Any]:
    snap = read_status_snapshot()
    mode = str(snap.get("mode") or read_text(os.path.join(RUN_VPN_DIR, "mode"), "strict"))
    state = str(snap.get("state") or read_text(os.path.join(RUN_VPN_DIR, "state"), "UNKNOWN"))
    agent_policy = str(
        snap.get("policy")
        or read_text(os.path.join(RUN_VPN_DIR, "policy"), os.environ.get("VPN_AGENT_POLICY", "open") or "open")
    )
    node_info = read_active_node_metadata()
    tun_up = is_tun_up()
    tun_ip, tun_mtu = get_tun_details()
    if not tun_ip:
        tun_ip = str(node_info.get("tun_address") or "")
    if not tun_mtu:
        tun_mtu = int(node_info.get("mtu") or 0)
    sb_pid = get_singbox_pid()
    sb_uptime = get_singbox_uptime(sb_pid) if sb_pid else ""
    host_tz = get_host_timezone()

    leaf_node = str(snap.get("active_node") or node_info.get("tag") or "n/a")
    sel_now = str(node_info.get("selector_now") or leaf_node)
    node_id = str(node_info.get("node_id") or "")
    cached_metric = read_cached_node_metrics(leaf_node, node_id=node_id)
    delay_ms: Optional[int] = None
    if isinstance(cached_metric.get("latency_ms"), (int, float)) and cached_metric["latency_ms"] > 0:
        delay_ms = int(cached_metric["latency_ms"])
    node_source = str(snap.get("source") or node_info.get("source") or cached_metric.get("source") or "")
    pin_mode = str(node_info.get("pin_mode") or ("AUTO" if sel_now == "auto-proxy" else "MANUAL"))
    auto_failover = bool(node_info.get("auto_failover", False))
    snap_node_count = int(snap.get("node_count") or 0) if isinstance(snap.get("node_count"), (int, float)) else 0
    catalog_total = int(node_info.get("catalog_total") or snap_node_count or 0)
    clash_ok = bool(snap.get("clash_ok", False))
    tun_iface = _read_status_env_nonsecret().get("VPN_TUN_IFACE") or TUN_IFACE

    if skip_egress:
        with _EGRESS_LOCK:
            cached = _EGRESS_CACHE["data"]
        egress = cached or {"ok": False, "ip": "", "country": "", "org": "", "error": "fast-mode (skipped)"}
    else:
        blocked = _probe_gate_reason(mode, state, sb_pid, tun_up)
        if blocked is not None:
            egress = blocked
        else:
            egress = probe_egress(
                force=force_egress,
                active_node=leaf_node,
                bust_geoip=bust_geoip,
                sb_pid=sb_pid,
                mode=mode,
            )

    return {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "mode": mode,
        "state": state,
        "pin_mode": pin_mode,
        "auto_failover": auto_failover,
        "agent_policy": agent_policy,
        "clash_ok": clash_ok,
        "snapshot_updated_at": int(snap.get("updated_at") or 0),
        "tun_iface": tun_iface,
        "tun_up": tun_up,
        "tun_ip": tun_ip,
        "tun_mtu": tun_mtu,
        "singbox_running": bool(sb_pid),
        "singbox_uptime": sb_uptime,
        "host_timezone": host_tz,
        "selector_now": sel_now,
        "auto_proxy_now": "",
        "active_node": leaf_node,
        "source": node_source,
        "node_id": node_id,
        "delay_ms": delay_ms,
        "reachable_nodes": snap_node_count,
        "total_nodes": snap_node_count,
        "catalog_total": catalog_total,
        "node_info": node_info,
        "cached_metric": cached_metric,
        "egress": egress,
        "recent_errors": [] if skip_egress else tail_singbox_errors(8),
    }


def render_html(st: Dict[str, Any]) -> str:
    state = st["state"]
    egress = st["egress"]
    node_info = st.get("node_info") or {}
    if state == "UP" and egress.get("ok"):
        badge_bg, badge_fg, headline = "#14532d", "#86efac", "HOST VPN CONNECTED & VERIFIED"
    elif state in {"DEGRADED_NO_EGRESS", "DOWN_STRICT", "KILLSWITCH_ERROR"} or (state == "UP" and not egress.get("ok")):
        badge_bg, badge_fg, headline = "#7f1d1d", "#fca5a5", f"ATTENTION: {state}"
    else:
        badge_bg, badge_fg, headline = "#78350f", "#fde68a", f"MODE: {st['mode'].upper()} ({state})"

    errs_html = "".join(f"<li>{html.escape(e)}</li>" for e in st["recent_errors"]) or "<li>No recent errors</li>"
    delay_str = f"{st['delay_ms']} ms" if st["delay_ms"] is not None else "n/a"
    cat_idx = node_info.get("catalog_index") or 0
    cat_total = st.get("catalog_total") or st.get("total_nodes") or 0
    idx_badge = f" (#{cat_idx}/{cat_total})" if cat_idx and cat_total else ""
    lte_badge = " [LTE]" if node_info.get("is_lte") else ""
    src_name = str(st.get("source") or node_info.get("source") or "").strip()
    src_badge = f" [{src_name}]" if src_name and src_name != "default" else ""

    proto_parts = []
    if node_info.get("type"):
        proto_parts.append(str(node_info["type"]))
    if node_info.get("security") and node_info.get("security") != "none":
        proto_parts.append(str(node_info["security"]))
    if node_info.get("transport"):
        proto_parts.append(str(node_info["transport"]))
    if node_info.get("utls"):
        proto_parts.append(f"uTLS={node_info['utls']}")
    if node_info.get("sni"):
        proto_parts.append(f"SNI={node_info['sni']}")
    proto_str = " · ".join(proto_parts) if proto_parts else "n/a"

    endpoint_str = (
        f"{node_info['server']}:{node_info['server_port']}"
        if node_info.get("server") and node_info.get("server_port")
        else "n/a"
    )
    sb_str = (
        f"RUNNING ({st['singbox_uptime']})"
        if st.get("singbox_running") and st.get("singbox_uptime")
        else ("RUNNING" if st.get("singbox_running") else "STOPPED")
    )
    tun_extra = " | ".join(
        p
        for p in (
            st.get("tun_ip") or "",
            f"MTU {st['tun_mtu']}" if st.get("tun_mtu") else "",
            f"stack={node_info['tun_stack']}" if node_info.get("tun_stack") else "",
        )
        if p
    )
    tun_str = f"{'UP' if st['tun_up'] else 'DOWN'}" + (f" ({tun_extra})" if tun_extra else "")

    if egress.get("ok"):
        loc = ", ".join(p for p in (egress.get("country"), egress.get("city")) if p)
        eg_parts = [html.escape(egress.get("ip") or "verified")]
        if loc:
            eg_parts[0] += f" ({html.escape(loc)})"
        if egress.get("org"):
            eg_parts.append(html.escape(egress["org"]))
        egress_str = " — ".join(eg_parts)
    else:
        egress_str = f"FAILED: {html.escape(egress.get('error') or 'no egress')}"

    rep = egress.get("reputation") or {}
    cm = st.get("cached_metric") if isinstance(st.get("cached_metric"), dict) else {}
    if rep.get("checked"):
        flags = [name for name in ("hosting", "proxy", "mobile") if rep.get(name)]
        if flags:
            rep_str = f"FLAGGED ({', '.join(flags)}) — whoerip.com may mark VPN: Detected"
        else:
            rep_str = "CLEAN (no hosting/proxy/mobile flags)"
    elif cm.get("ip_flag"):
        star = "*" if cm.get("verified_exit") else ""
        chk_t = f" · {cm['checked_at']}" if cm.get("checked_at") else ""
        rep_str = f"{cm['ip_flag']}{star} (cached{chk_t})"
    else:
        rep_str = "n/a (run 'vpn-ctl check-ip')"

    ip_tz = str(egress.get("timezone") or rep.get("timezone") or "")
    host_tz = str(st.get("host_timezone") or "")
    if ip_tz and host_tz:
        tz_status = "MATCH" if ip_tz == host_tz else "MISMATCH"
        tz_str = f"IP={ip_tz} | Host={host_tz} ({tz_status})"
    elif ip_tz:
        tz_str = f"IP={ip_tz}"
    else:
        tz_str = f"Host={host_tz or 'n/a'}"

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta http-equiv="refresh" content="8" />
  <title>Host VPN Status — devinfra-vpn</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }}
    .wrap {{ max-width: 860px; margin: 0 auto; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 20px; margin-bottom: 16px; }}
    .badge {{ display: inline-block; padding: 6px 12px; border-radius: 6px; font-weight: 700; font-size: 13px; background: {badge_bg}; color: {badge_fg}; }}
    h1 {{ margin: 12px 0 4px; font-size: 22px; }}
    .muted {{ color: #94a3b8; font-size: 13px; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 12px; margin-top: 16px; }}
    .kv {{ background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 12px; }}
    .k {{ font-size: 11px; text-transform: uppercase; letter-spacing: .06em; color: #94a3b8; }}
    .v {{ font-size: 14px; font-weight: 600; margin-top: 4px; word-break: break-word; }}
    ul {{ margin: 8px 0 0; padding-left: 18px; font-family: ui-monospace, monospace; font-size: 12px; color: #cbd5e1; }}
    li {{ margin-bottom: 4px; }}
    .links a {{ display: inline-block; margin-right: 12px; margin-top: 8px; padding: 8px 14px; border-radius: 8px; background: #334155; color: #f8fafc; text-decoration: none; font-size: 13px; font-weight: 600; }}
    .links a:hover {{ background: #475569; }}
    code {{ background: #0f172a; padding: 2px 6px; border-radius: 4px; font-size: 12px; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <span class="badge">{html.escape(headline)}</span>
      <h1>Linux Host sing-box Tunnel Status</h1>
      <div class="muted">Updated: {html.escape(st['timestamp'])} &middot; Auto-refreshes every 8s &middot; Loopback only ({html.escape(HOST)}:{PORT})</div>
      <div class="grid">
        <div class="kv"><div class="k">Mode / State</div><div class="v">{html.escape(st['mode'])} / {html.escape(st['state'])}</div></div>
        <div class="kv"><div class="k">Pinning / Auto-Failover</div><div class="v">{html.escape(st['pin_mode'])} / {'ON' if st['auto_failover'] else 'OFF'}</div></div>
        <div class="kv"><div class="k">Active Server</div><div class="v">{html.escape(st['active_node'] + idx_badge + lte_badge + src_badge)} ({delay_str})</div></div>
        <div class="kv"><div class="k">Endpoint</div><div class="v">{html.escape(endpoint_str)}</div></div>
        <div class="kv" style="grid-column: 1 / -1;"><div class="k">Protocol / Transport</div><div class="v">{html.escape(proto_str)}</div></div>
        <div class="kv"><div class="k">sing-box / TUN</div><div class="v">{html.escape(sb_str)} / {html.escape(tun_str)}</div></div>
        <div class="kv"><div class="k">Catalog / Active Pool</div><div class="v">{st['total_nodes']} active / {cat_total} in catalog</div></div>
        <div class="kv" style="grid-column: 1 / -1;"><div class="k">Live Egress</div><div class="v">{egress_str}</div></div>
        <div class="kv"><div class="k">IP Reputation</div><div class="v">{html.escape(rep_str)}</div></div>
        <div class="kv"><div class="k">Timezone Check</div><div class="v">{html.escape(tz_str)}</div></div>
      </div>
      <div class="links">
        <a href="/?refresh=1&amp;bust=1">Refresh Now</a>
        <a href="https://ipinfo.io/json" target="_blank" rel="noreferrer">Open ipinfo.io/json</a>
        <a href="https://whoerip.com" target="_blank" rel="noreferrer">whoerip.com Check</a>
        <a href="https://ipleak.net" target="_blank" rel="noreferrer">DNS / WebRTC Leak Test</a>
      </div>
    </div>
    <div class="card">
      <div class="k">Recent sing-box warnings / errors</div>
      <ul>{errs_html}</ul>
      <p class="muted" style="margin-top:12px;">
        Host CLI: <code>vpn-ctl status</code> &middot; <code>vpn-ctl check-ip</code> &middot; <code>sudo vpn-ctl list [filter]</code> &middot; <code>sudo vpn-ctl select &lt;num&gt;</code> &middot; <code>sudo vpn-ctl diag</code>
      </p>
    </div>
  </div>
</body>
</html>
"""


class StatusServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class StatusHandler(BaseHTTPRequestHandler):
    timeout = 5

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            )
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self) -> None:
        if len(self.path) > 2048:
            self._send_bytes(414, "text/plain; charset=utf-8", b"URI Too Long\n")
            return

        expected_port = self.server.server_port
        if not _validate_host_header(self.headers.get_all("Host"), expected_port):
            self._send_bytes(403, "text/plain; charset=utf-8", b"Forbidden: invalid Host header\n")
            return
        if not _validate_csrf_headers(self.headers, expected_port):
            self._send_bytes(403, "text/plain; charset=utf-8", b"Forbidden: cross-site request rejected\n")
            return

        parsed = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(parsed.query)
        force = q.get("refresh", ["0"])[0] == "1"
        fast = q.get("fast", ["0"])[0] == "1"
        bust = q.get("bust", ["0"])[0] == "1"

        if parsed.path == "/healthz":
            self._send_bytes(200, "application/json; charset=utf-8", b'{"status":"ok"}\n')
            return
        if parsed.path == "/api/status":
            _touch_client()
            data = collect_status(force_egress=force, skip_egress=fast, bust_geoip=bust)
            body = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
            self._send_bytes(200, "application/json; charset=utf-8", body)
            return
        if parsed.path in {"/", "/index.html", "/status"}:
            _touch_client()
            data = collect_status(force_egress=force, skip_egress=fast, bust_geoip=bust)
            body = render_html(data).encode("utf-8")
            self._send_bytes(200, "text/html; charset=utf-8", body)
            return

        try:
            self.send_response(404)
            self.end_headers()
        except (BrokenPipeError, ConnectionResetError):
            pass


def main() -> None:
    if not _is_loopback_host(HOST):
        raise SystemExit(f"[host-vpn-status] ERROR: Refusing non-loopback bind address '{HOST}'.")
    threading.Thread(target=_background_egress_refresher, name="egress-refresher", daemon=True).start()
    server = StatusServer((HOST, PORT), StatusHandler)
    print(f"[host-vpn-status] Listening on http://{HOST}:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
