#!/usr/bin/env python3
"""
Native Linux Host read-only VPN Status Dashboard & JSON API (127.0.0.1:9099).
- Strictly loopback-bound (127.0.0.1), zero secrets exposed, strict CSP headers.
- Reads ONLY /run/host-vpn/status-snapshot.json, /run/host-vpn/status.env, and
  /var/log/host-vpn/sing-box.log (no host journal, no admin API credentials).
- Fail-closed egress probes: never probes directly in fallback, error, unknown
  mode, or with zero active clients.
"""

from __future__ import annotations

import concurrent.futures
import html
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Set, Tuple


_ALLOWED_STATUS_ENV_KEYS = frozenset({
    "VPN_STATUS_BIND",
    "VPN_STATUS_PORT",
    "VPN_MIXED_PORT",
    "VPN_TUN_IFACE",
    "VPN_AGENT_POLICY",
    "HOST_VPN_SINGBOX_UNIT",
})


def _load_status_env(path: str) -> None:
    """Safely load allowlisted non-secret keys from status.env without overriding env."""
    if not os.path.isfile(path):
        return
    try:
        with open(path, "r", encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                key = key.strip()
                if key not in _ALLOWED_STATUS_ENV_KEYS:
                    continue
                val = val.strip()
                if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
                    val = val[1:-1]
                os.environ.setdefault(key, val)
    except OSError:
        return


def _safe_port(raw: Optional[str], default: int, allow_zero: bool = False) -> int:
    try:
        val = int((raw or "").strip())
    except ValueError:
        return default
    return val if ((allow_zero and val == 0) or (1 <= val <= 65535)) else default


def _is_loopback_host(host: str) -> bool:
    h = host.strip()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if not h:
        return False
    if h.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


_HOST_HEADER_RE = re.compile(r"^(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.\-]+)(?::([0-9]{1,5}))?$")


def validate_host_header(raw_hosts: Optional[List[str]], server_port: int, http_version: str = "HTTP/1.1") -> bool:
    """Strictly validate Host header(s): reject duplicates, user@host, paths, and non-loopback."""
    if not raw_hosts:
        return http_version == "HTTP/1.0"
    if len(raw_hosts) != 1:
        return False
    raw = raw_hosts[0]
    if not raw or raw != raw.strip():
        return False
    if any(ch in raw for ch in ("@", "/", "?", "#", "\\", " ", "\t", "\r", "\n")):
        return False
    m = _HOST_HEADER_RE.match(raw)
    if not m:
        return False
    host, port_str = m.group(1), m.group(2)
    if port_str is not None:
        try:
            port = int(port_str)
        except ValueError:
            return False
        if not (1 <= port <= 65535) or port != server_port:
            return False
    return _is_loopback_host(host)


def validate_csrf_headers(
    sec_fetch_site: Optional[str],
    origin: Optional[str],
    host_header: Optional[str],
    server_port: int,
) -> bool:
    """Reject cross-site browser requests (Sec-Fetch-Site / foreign Origin)."""
    if sec_fetch_site is not None:
        sfs = sec_fetch_site.strip().lower()
        if sfs and sfs not in {"same-origin", "none"}:
            return False
    if origin is not None:
        orig = origin.strip()
        if orig.lower() == "null":
            return False
        if orig:
            try:
                parsed = urllib.parse.urlsplit(orig)
            except ValueError:
                return False
            if parsed.scheme not in {"http", "https"}:
                return False
            if parsed.username or parsed.password or (parsed.path and parsed.path != "/") or parsed.query or parsed.fragment:
                return False
            orig_port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
            if not _is_loopback_host(parsed.hostname or "") or orig_port != server_port:
                return False
            if host_header:
                m = _HOST_HEADER_RE.match(host_header.strip())
                if m:
                    hdr_host = m.group(1).strip("[]").lower()
                    if (parsed.hostname or "").lower() != hdr_host:
                        return False
    return True


RUN_VPN_DIR = os.environ.get("HOST_VPN_RUN_DIR", "/run/host-vpn")
LOG_DIR = os.environ.get("HOST_VPN_LOG_DIR", "/var/log/host-vpn")
_load_status_env(os.path.join(RUN_VPN_DIR, "status.env"))

HOST = os.environ.get("VPN_STATUS_BIND", "127.0.0.1").strip() or "127.0.0.1"
PORT = _safe_port(os.environ.get("VPN_STATUS_PORT"), 9099)
MIXED_PORT = _safe_port(os.environ.get("VPN_MIXED_PORT"), 2080)
TUN_IFACE = os.environ.get("VPN_TUN_IFACE", "sing-tun")
SNAPSHOT_PATH = os.path.join(RUN_VPN_DIR, "status-snapshot.json")
LOG_PATH = os.path.join(LOG_DIR, "sing-box.log")

EGRESS_CACHE_TTL = 15.0
GEOIP_CACHE_TTL = 180.0
CLIENT_ACTIVE_WINDOW = 120.0
BUST_COOLDOWN = 2.0
_LOG_TAIL_BYTES = 128 * 1024
_LOG_CACHE_TTL = 4.0
_MAX_GEOIP_BYTES = 64 * 1024
_MAX_SNAPSHOT_BYTES = 64 * 1024

_CURL_BIN = shutil.which("curl")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:  # noqa: ARG002
        return None


_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())
_STOP_EVENT = threading.Event()

_EGRESS_LOCK = threading.Lock()
_EGRESS_CACHE: Dict[str, Any] = {
    "ts": 0.0, "geoip_ts": 0.0, "node": "", "sb_pid": "", "mode": "",
    "proxy_url": "", "data": None, "gen": 0, "last_client_ts": 0.0,
    "last_bust_ts": 0.0, "inflight": False, "event": None,
}
_LOG_CACHE_LOCK = threading.Lock()
_LOG_CACHE: Dict[str, Any] = {"key": None, "ts": 0.0, "lines": []}

_REDACT_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\b(?:https?|vless|vmess|trojan|ssr?|hy2|hysteria2?|tuic|socks[45][ah]?|wg)://[^\s\"'<>]+"), "<url-redacted>"),
    (re.compile(r"(?i)/sub/[^\s\"'<>?#&,;]+"), "/sub/<redacted>"),
    (re.compile(r"(?i)(\b(?:set-)?cookie[\"']?\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\r\n\"'<>]+)"), r"\1<redacted>"),
    (re.compile(r"(?i)(\bauthorization[\"']?\s*[:=]\s*[\"']?)(?:(?:Bearer|Basic)\s+)?[^\s\"',;}&]+"), r"\1<redacted>"),
    (re.compile(r"(?i)(\b(?:Bearer|Basic)\s+)[^\s\"',;}&]+"), r"\1<redacted>"),
    (re.compile(
        r"(?i)(\b(?:password|secret|access[_-]?token|refresh[_-]?token|api[_-]?key|token|"
        r"private[_-]?key|public[_-]?key|pbk|short[_-]?id|sid|psk|key|uuid|"
        r"auth(?:[_-]?str)?|obfs[_-]?password|userinfo)[\"']?\s*[:=]\s*)"
        r"(\"[^\"]*\"|'[^']*'|[^\s\"',;}&]+)"
    ), r"\1<redacted>"),
    (re.compile(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"), "<uuid-redacted>"),
)

GEOIP_PROVIDERS: Tuple[Tuple[str, str, str], ...] = (
    ("ipinfo.io", "https://ipinfo.io/json", "json"),
    ("api.ip.sb", "https://api.ip.sb/geoip", "json"),
    ("ipwho.is", "https://ipwho.is/", "json"),
    ("ifconfig.me", "https://ifconfig.me/ip", "text"),
)
CONNECTIVITY_204_URLS: Tuple[str, ...] = (
    "https://www.gstatic.com/generate_204",
    "https://cp.cloudflare.com/generate_204",
)


def _egress_err(msg: str) -> Dict[str, Any]:
    return {"ok": False, "ip": "", "country": "", "org": "", "error": msg}


def read_text(path: str, default: str = "") -> str:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return default


def read_snapshot() -> Dict[str, Any]:
    """Read privileged read-only status-snapshot.json; fail closed on missing/corrupt file."""
    default_policy = os.environ.get("VPN_AGENT_POLICY", "open") or "open"
    fallback: Dict[str, Any] = {
        "mode": "unknown",
        "state": "UNKNOWN",
        "active_node": "n/a",
        "node_count": 0,
        "policy": default_policy,
        "clash_ok": False,
        "updated_at": 0,
    }
    try:
        with open(SNAPSHOT_PATH, "r", encoding="utf-8") as f:
            raw = f.read(_MAX_SNAPSHOT_BYTES + 1)
        if len(raw) > _MAX_SNAPSHOT_BYTES:
            return fallback
        data = json.loads(raw)
        if not isinstance(data, dict):
            return fallback
        mode = str(data.get("mode") or "unknown").strip().lower()
        state = str(data.get("state") or "UNKNOWN").strip().upper()
        active_node = str(data.get("active_node") or "n/a").strip()
        raw_count = data.get("node_count", 0)
        node_count = int(raw_count) if isinstance(raw_count, (int, float)) and not isinstance(raw_count, bool) and raw_count >= 0 else 0
        policy = str(data.get("policy") or default_policy).strip()
        clash_ok = bool(data.get("clash_ok", False))
        raw_ts = data.get("updated_at", 0)
        updated_at = int(raw_ts) if isinstance(raw_ts, (int, float)) and not isinstance(raw_ts, bool) and raw_ts >= 0 else 0
        return {
            "mode": mode,
            "state": state,
            "active_node": active_node,
            "node_count": node_count,
            "policy": policy,
            "clash_ok": clash_ok,
            "updated_at": updated_at,
        }
    except (OSError, ValueError, TypeError):
        return fallback


def is_tun_up() -> bool:
    if TUN_IFACE and "/" not in TUN_IFACE and TUN_IFACE not in {".", ".."} and os.path.isdir("/sys/class/net"):
        return os.path.isdir(f"/sys/class/net/{TUN_IFACE}")
    try:
        return subprocess.run(["ip", "link", "show", TUN_IFACE], capture_output=True, timeout=2).returncode == 0
    except Exception:
        return False


def get_singbox_pid() -> str:
    if os.path.isdir("/proc"):
        try:
            pids = [
                int(entry) for entry in os.listdir("/proc")
                if entry.isdigit() and read_text(f"/proc/{entry}/comm") == "sing-box"
            ]
            return str(min(pids)) if pids else ""
        except OSError:
            return ""
    try:
        res = subprocess.run(["pgrep", "-x", "sing-box"], capture_output=True, text=True, timeout=2)
        if res.returncode == 0:
            lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
            return lines[0] if lines else ""
    except Exception:
        pass
    return ""


def _parse_geoip_payload(provider: str, kind: str, body: str) -> Optional[Dict[str, str]]:
    text = body.strip()
    if not text:
        return None
    if kind == "text":
        ip_line = text.splitlines()[0].strip()
        try:
            ipaddress.ip_address(ip_line)
        except ValueError:
            return None
        return {"ip": ip_line, "country": "", "org": "", "source": provider}
    payload = json.loads(text)
    if not isinstance(payload, dict) or payload.get("success") is False:
        return None
    ip = str(payload.get("ip") or "").strip()
    if not ip:
        return None
    country = str(payload.get("country_code") or payload.get("country") or "").strip()
    org = str(payload.get("organization") or payload.get("org") or "").strip()
    if not org and isinstance(payload.get("connection"), dict):
        conn = payload["connection"]
        org = str(conn.get("org") or conn.get("isp") or "").strip()
    if not org and payload.get("isp"):
        org = str(payload.get("isp") or "").strip()
    return {"ip": ip, "country": country, "org": org, "source": provider}


def _http_fetch(
    url: str,
    timeout: float = 2.0,
    accept_codes: Optional[Set[str]] = None,
    discard_body: bool = False,
    proxy_url: str = "",
    cancel_event: Optional[threading.Event] = None,
) -> Tuple[bool, str, str]:
    if cancel_event is not None and cancel_event.is_set():
        return False, "", "cancelled"
    eff_timeout = max(0.8, float(timeout))
    if _CURL_BIN:
        cmd = [_CURL_BIN, "-4", *(["--proxy", proxy_url] if proxy_url else ["--noproxy", "*"]), "--max-time", f"{eff_timeout:.1f}"]
        cmd += ["-sS", "-o", "/dev/null", "-w", "%{http_code}"] if discard_body else [
            "-fsS", "--max-filesize", str(_MAX_GEOIP_BYTES), "-H", "Accept: application/json, text/plain"
        ]
        cmd.append(url)
        proc: Optional[subprocess.Popen[str]] = None
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            deadline = time.monotonic() + eff_timeout + 0.6
            while proc.poll() is None:
                if cancel_event is not None and cancel_event.is_set():
                    proc.terminate()
                    try:
                        proc.wait(timeout=0.3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                    return False, "", "cancelled"
                if time.monotonic() >= deadline:
                    proc.kill()
                    proc.wait(timeout=0.5)
                    return False, "", f"egress/DNS probe timed out (>{eff_timeout:.1f}s)"
                time.sleep(0.05)
            out = (proc.stdout.read(_MAX_GEOIP_BYTES + 1) if proc.stdout else "") or ""
            err = (proc.stderr.read(4096) if proc.stderr else "") or ""
            if discard_body:
                code = out.strip()
                if proc.returncode == 0 and (accept_codes is None or code in accept_codes):
                    return True, "", ""
                err_msg = (err or f"HTTP {code or '000'}").strip()
            elif proc.returncode == 0:
                return (True, out, "") if len(out) <= _MAX_GEOIP_BYTES else (False, "", "response exceeded size cap")
            else:
                err_msg = (err or out or f"curl exit {proc.returncode}").strip()
            return False, "", err_msg.splitlines()[-1][:180] if err_msg else f"curl exit {proc.returncode}"
        except Exception as exc:
            if proc is not None and proc.poll() is None:
                proc.kill()
            return False, "", str(exc)[:180]

    opener = (
        urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}),
            _NoRedirectHandler(),
        )
        if proxy_url else _NO_PROXY_OPENER
    )
    try:
        req = urllib.request.Request(url, headers={} if discard_body else {"Accept": "application/json, text/plain"})
        with opener.open(req, timeout=eff_timeout) as resp:
            if discard_body:
                status = str(getattr(resp, "status", 200))
                return (True, "", "") if (accept_codes is None or status in accept_codes) else (False, "", f"HTTP {status}")
            raw = resp.read(_MAX_GEOIP_BYTES + 1)
            if len(raw) > _MAX_GEOIP_BYTES:
                return False, "", "response exceeded size cap"
            return True, raw.decode("utf-8", errors="ignore"), ""
    except Exception as exc:
        return False, "", str(exc)[:180]


def _probe_http_204(timeout: float = 1.5, proxy_url: str = "") -> Tuple[bool, str]:
    cancel_event = threading.Event()
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=len(CONNECTIVITY_204_URLS))
    pending = {
        pool.submit(_http_fetch, url, timeout, {"200", "204"}, True, proxy_url, cancel_event)
        for url in CONNECTIVITY_204_URLS
    }
    last_err = "no connectivity"
    try:
        while pending:
            done, pending = concurrent.futures.wait(pending, return_when=concurrent.futures.FIRST_COMPLETED)
            for fut in done:
                ok, _, err = fut.result()
                if ok:
                    cancel_event.set()
                    return True, ""
                if err and err != "cancelled":
                    last_err = err
    finally:
        cancel_event.set()
        pool.shutdown(wait=False, cancel_futures=True)
    return False, last_err


def _probe_egress_once(proxy_url: str = "") -> Dict[str, Any]:
    l7_ok, l7_err = _probe_http_204(timeout=1.5, proxy_url=proxy_url)
    if not l7_ok:
        return _egress_err(l7_err or "no egress")
    deadline = time.monotonic() + 2.8
    any_http_429 = False
    for provider, url, kind in GEOIP_PROVIDERS:
        remaining = deadline - time.monotonic()
        if remaining <= 0.4:
            break
        ok, body, err = _http_fetch(url, timeout=min(1.6, remaining), proxy_url=proxy_url)
        if ok:
            try:
                parsed = _parse_geoip_payload(provider, kind, body)
            except Exception:
                continue
            if parsed:
                return {"ok": True, **parsed}
        elif "429" in err:
            any_http_429 = True
    return {
        "ok": True,
        "ip": "verified (GeoIP rate-limited)" if any_http_429 else "verified (HTTP 204)",
        "country": "", "org": "", "source": "generate_204",
    }


def _shortcut_egress(mode: str, state: str, sb_pid: str, tun_up: bool) -> Tuple[Optional[Dict[str, Any]], str]:
    """Fail-closed egress gate: never allow direct probes in error, fallback, unknown, or down states."""
    norm_mode = (mode or "").strip().lower()
    norm_state = (state or "").strip().upper()
    if norm_state == "KILLSWITCH_ERROR":
        return _egress_err("kill-switch error (direct probe blocked)"), ""
    if norm_mode == "strict":
        if not sb_pid:
            return _egress_err("sing-box stopped (blocked by strict kill-switch)"), ""
        if not tun_up:
            return _egress_err(f"{TUN_IFACE} interface down (blocked by strict kill-switch)"), ""
        return None, ""
    if norm_mode == "direct":
        return _egress_err("direct mode (VPN bypassed; probe disabled)"), ""
    if norm_mode == "fallback":
        return _egress_err("fallback mode (direct probe disabled to prevent leak)"), ""
    if norm_mode == "proxy":
        if not sb_pid:
            return _egress_err("sing-box stopped (proxy mode)"), ""
        if not MIXED_PORT:
            return _egress_err("proxy mode (VPN_MIXED_PORT unset; direct probe skipped)"), ""
        return None, f"http://127.0.0.1:{MIXED_PORT}"
    return _egress_err(f"unknown mode '{norm_mode or 'unset'}' (direct probe blocked)"), ""


def _record_shortcut_egress(result: Dict[str, Any], sb_pid: str, mode: str, proxy_url: str) -> None:
    with _EGRESS_LOCK:
        _EGRESS_CACHE.update({"ts": time.monotonic(), "data": result, "sb_pid": sb_pid, "mode": mode, "proxy_url": proxy_url})
        _EGRESS_CACHE["gen"] += 1


def probe_egress(
    force: bool = False,
    active_node: str = "",
    bust_geoip: bool = False,
    sb_pid: str = "",
    mode: str = "",
    proxy_url: str = "",
    from_client: bool = False,
) -> Dict[str, Any]:
    now, waited = time.monotonic(), False
    while True:
        with _EGRESS_LOCK:
            if from_client:
                _EGRESS_CACHE["last_client_ts"] = now
            cached, cached_ts, geoip_ts = _EGRESS_CACHE["data"], _EGRESS_CACHE["ts"], _EGRESS_CACHE["geoip_ts"]
            same_session = (
                ((not active_node) or (_EGRESS_CACHE["node"] == active_node))
                and ((not sb_pid) or (_EGRESS_CACHE["sb_pid"] == sb_pid))
                and ((not mode) or (_EGRESS_CACHE["mode"] == mode))
                and (_EGRESS_CACHE["proxy_url"] == proxy_url)
            )
            # Enforce BUST_COOLDOWN on ?refresh=1 regardless of bust=1 (OBS-04).
            if (force or bust_geoip) and same_session and cached is not None and (now - _EGRESS_CACHE["last_bust_ts"]) < BUST_COOLDOWN:
                bust_geoip, force = False, False
            if not force and not bust_geoip and cached is not None and same_session and (now - cached_ts) < EGRESS_CACHE_TTL:
                return cached
            if _EGRESS_CACHE["inflight"]:
                ev = _EGRESS_CACHE["event"]
                if waited or ev is None:
                    return cached or _egress_err("egress probe in progress")
                start_gen = _EGRESS_CACHE["gen"]
            else:
                _EGRESS_CACHE["inflight"] = True
                ev = threading.Event()
                _EGRESS_CACHE["event"] = ev
                if bust_geoip or not same_session:
                    _EGRESS_CACHE["gen"] += 1
                if force or bust_geoip:
                    _EGRESS_CACHE["last_bust_ts"] = now
                my_gen = _EGRESS_CACHE["gen"]
                client_recent = from_client or (now - _EGRESS_CACHE["last_client_ts"]) <= CLIENT_ACTIVE_WINDOW
                break
        ev.wait(timeout=6.0)
        waited = True
        with _EGRESS_LOCK:
            if not bust_geoip and _EGRESS_CACHE["data"] is not None and (
                _EGRESS_CACHE["gen"] != start_gen or (time.monotonic() - _EGRESS_CACHE["ts"]) < EGRESS_CACHE_TTL
            ):
                return _EGRESS_CACHE["data"]
        now = time.monotonic()

    try:
        if not (from_client or client_recent):
            return cached or _egress_err("no active clients (probe paused)")
        has_fresh_geoip = (
            cached is not None and cached.get("ok") and cached.get("source") != "generate_204"
            and same_session and not bust_geoip and (now - geoip_ts) < GEOIP_CACHE_TTL
        )
        need_geoip = not has_fresh_geoip and (client_recent or bust_geoip or not same_session)
        if need_geoip:
            result = _probe_egress_once(proxy_url=proxy_url)
        else:
            l7_ok, l7_err = _probe_http_204(timeout=1.5, proxy_url=proxy_url)
            if l7_ok:
                result = dict(cached) if (cached is not None and cached.get("ok") and same_session) else {
                    "ok": True, "ip": "verified (HTTP 204)", "country": "", "org": "", "source": "generate_204",
                }
            else:
                result = _egress_err(l7_err or "no egress")

        now_after = time.monotonic()
        with _EGRESS_LOCK:
            if _EGRESS_CACHE["gen"] == my_gen:
                _EGRESS_CACHE.update({"ts": now_after, "data": result, "sb_pid": sb_pid, "mode": mode, "proxy_url": proxy_url})
                if need_geoip and result.get("ok") and result.get("source") != "generate_204":
                    _EGRESS_CACHE.update({"geoip_ts": now_after, "node": active_node})
                return result
            return _EGRESS_CACHE["data"] or result
    finally:
        with _EGRESS_LOCK:
            _EGRESS_CACHE.update({"inflight": False, "event": None})
            ev.set()


def _background_egress_refresher() -> None:
    while not _STOP_EVENT.is_set():
        t0 = time.monotonic()
        try:
            with _EGRESS_LOCK:
                client_recent = (t0 - _EGRESS_CACHE["last_client_ts"]) <= CLIENT_ACTIVE_WINDOW
            snap = read_snapshot()
            mode, state = snap["mode"], snap["state"]
            sb_pid, tun_up = get_singbox_pid(), is_tun_up()
            short_err, proxy_url = _shortcut_egress(mode, state, sb_pid, tun_up)
            if short_err is not None:
                _record_shortcut_egress(short_err, sb_pid, mode, proxy_url)
            elif client_recent:
                probe_egress(
                    force=True,
                    active_node=snap["active_node"],
                    sb_pid=sb_pid,
                    mode=mode,
                    proxy_url=proxy_url,
                    from_client=False,
                )
        except Exception:
            pass
        _STOP_EVENT.wait(timeout=max(2.0, EGRESS_CACHE_TTL - 3.0 - (time.monotonic() - t0)))


def _redact_log_line(line: str) -> str:
    cleaned = line.strip()
    for pat, repl in _REDACT_PATTERNS:
        cleaned = pat.sub(repl, cleaned)
    return cleaned


def _extract_error_lines(lines: List[str]) -> List[str]:
    return [_redact_log_line(ln) for ln in lines if ("ERROR" in ln or "FATAL" in ln or "WARN" in ln)][-200:]


def tail_singbox_errors(limit: int = 8) -> List[str]:
    """Read recent sing-box WARN/ERROR/FATAL lines strictly from /var/log/host-vpn/sing-box.log."""
    tail_slice = lambda xs: list(xs[-limit:]) if limit > 0 else []
    now = time.monotonic()
    try:
        st = os.stat(LOG_PATH)
        key = (st.st_mtime_ns, st.st_size)
        with _LOG_CACHE_LOCK:
            if _LOG_CACHE["key"] == key:
                return tail_slice(_LOG_CACHE["lines"])
        offset = max(0, st.st_size - _LOG_TAIL_BYTES)
        with open(LOG_PATH, "rb") as f:
            if offset:
                f.seek(offset)
            raw = f.read(_LOG_TAIL_BYTES).decode("utf-8", errors="ignore")
        lines = raw.splitlines()
        if offset:
            lines = lines[1:] if len(lines) > 1 else []
        errs = _extract_error_lines(lines[-200:])
        with _LOG_CACHE_LOCK:
            _LOG_CACHE.update({"key": key, "ts": now, "lines": errs})
        return tail_slice(errs)
    except OSError:
        with _LOG_CACHE_LOCK:
            if _LOG_CACHE["key"] == "err" and (now - _LOG_CACHE["ts"]) < _LOG_CACHE_TTL:
                return []
            _LOG_CACHE.update({"key": "err", "ts": now, "lines": []})
        return []


def collect_status(force_egress: bool = False, skip_egress: bool = False, bust_geoip: bool = False) -> Dict[str, Any]:
    snap = read_snapshot()
    mode, state = snap["mode"], snap["state"]
    agent_policy = snap["policy"]
    active_node = snap["active_node"]
    node_count = snap["node_count"]
    clash_ok = snap["clash_ok"]
    updated_at = snap["updated_at"]
    tun_up, sb_pid = is_tun_up(), get_singbox_pid()

    short_err, proxy_url = _shortcut_egress(mode, state, sb_pid, tun_up)
    if short_err is not None:
        _record_shortcut_egress(short_err, sb_pid, mode, proxy_url)
        egress = short_err
    elif skip_egress:
        with _EGRESS_LOCK:
            cached = _EGRESS_CACHE["data"]
        egress = cached or _egress_err("fast-mode (skipped)")
    else:
        egress = probe_egress(
            force=force_egress, active_node=active_node, bust_geoip=bust_geoip,
            sb_pid=sb_pid, mode=mode, proxy_url=proxy_url, from_client=True,
        )

    return {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "mode": mode, "state": state, "agent_policy": agent_policy,
        "tun_iface": TUN_IFACE, "tun_up": tun_up, "singbox_running": bool(sb_pid),
        "active_node": active_node, "node_count": node_count, "total_nodes": node_count,
        "clash_ok": clash_ok, "updated_at": updated_at,
        "egress": egress, "recent_errors": tail_singbox_errors(8),
    }


def render_html(st: Dict[str, Any]) -> str:
    state, egress = st["state"], st["egress"]
    if state == "UP" and egress.get("ok"):
        badge_bg, badge_fg, headline = "#14532d", "#86efac", "HOST VPN CONNECTED & VERIFIED"
    elif state in {"DEGRADED_NO_EGRESS", "DOWN_STRICT", "KILLSWITCH_ERROR", "UNKNOWN"} or (state == "UP" and not egress.get("ok")):
        badge_bg, badge_fg, headline = "#7f1d1d", "#fca5a5", f"ATTENTION: {state}"
    else:
        badge_bg, badge_fg, headline = "#78350f", "#fde68a", f"MODE: {st['mode'].upper()} ({state})"

    errs_html = "".join(f"<li>{html.escape(e)}</li>" for e in st["recent_errors"]) or "<li>No recent errors</li>"
    if egress.get("ok"):
        eg_parts = [html.escape(egress.get("ip") or "verified")]
        if egress.get("country"):
            eg_parts[0] += f" ({html.escape(egress['country'])})"
        if egress.get("org"):
            eg_parts.append(html.escape(egress["org"]))
        egress_str = " — ".join(eg_parts)
    else:
        egress_str = f"FAILED: {html.escape(egress.get('error') or 'no egress')}"

    ext_links = ""
    if st["mode"] == "strict" and state == "UP":
        ext_links = (
            '<a href="https://ipinfo.io/json" target="_blank" rel="noopener noreferrer">Open ipinfo.io/json</a>'
            '<a href="https://ipleak.net" target="_blank" rel="noopener noreferrer">DNS / WebRTC Leak Test</a>'
        )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta http-equiv="refresh" content="8;url=/" />
  <title>Host VPN Status — host-vpn</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }}
    .wrap {{ max-width: 820px; margin: 0 auto; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 20px; margin-bottom: 16px; }}
    .badge {{ display: inline-block; padding: 6px 12px; border-radius: 6px; font-weight: 700; font-size: 13px; background: {badge_bg}; color: {badge_fg}; }}
    h1 {{ margin: 12px 0 4px; font-size: 22px; }}
    .muted {{ color: #94a3b8; font-size: 13px; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin-top: 16px; }}
    .kv {{ background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 12px; }}
    .k {{ font-size: 11px; text-transform: uppercase; letter-spacing: .06em; color: #94a3b8; }}
    .v {{ font-size: 15px; font-weight: 600; margin-top: 4px; word-break: break-word; }}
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
        <div class="kv"><div class="k">sing-box / TUN</div><div class="v">{'RUNNING' if st['singbox_running'] else 'STOPPED'} / {'UP' if st['tun_up'] else 'DOWN'}</div></div>
        <div class="kv"><div class="k">Active Node</div><div class="v">{html.escape(st['active_node'])}</div></div>
        <div class="kv"><div class="k">Pool Size / Control</div><div class="v">{st['node_count']} nodes / {'OK' if st['clash_ok'] else 'DEGRADED'}</div></div>
        <div class="kv" style="grid-column: 1 / -1;"><div class="k">Egress Policy</div><div class="v">{html.escape(str(st.get('agent_policy', 'open')))}</div></div>
        <div class="kv" style="grid-column: 1 / -1;"><div class="k">Live Egress</div><div class="v">{egress_str}</div></div>
      </div>
      <div class="links">
        <a href="/?refresh=1&amp;bust=1">Refresh Now</a>
        {ext_links}
      </div>
    </div>
    <div class="card">
      <div class="k">Recent sing-box warnings / errors</div>
      <ul>{errs_html}</ul>
      <p class="muted" style="margin-top:12px;">
        Host CLI: <code>vpn-ctl status</code> &middot; <code>sudo vpn-ctl select</code> &middot; <code>sudo vpn-ctl strict / direct</code> &middot; <code>sudo vpn-ctl diag</code>
      </p>
    </div>
  </div>
</body>
</html>
"""


class _DaemonThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class StatusHandler(BaseHTTPRequestHandler):
    server_version = ""
    sys_version = ""
    timeout = 5.0

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def send_response(self, code: int, message: Optional[str] = None) -> None:
        self.send_response_only(code, message)
        self.send_header("Date", self.date_time_string())

    def _valid_host_header(self) -> bool:
        return validate_host_header(self.headers.get_all("Host"), self.server.server_port, self.request_version)

    def _valid_csrf(self) -> bool:
        hosts = self.headers.get_all("Host")
        host_hdr = hosts[0] if hosts else None
        return validate_csrf_headers(
            self.headers.get("Sec-Fetch-Site"),
            self.headers.get("Origin"),
            host_hdr,
            self.server.server_port,
        )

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
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass

    def do_GET(self) -> None:
        if not self._valid_host_header():
            self._send_bytes(403, "text/plain; charset=utf-8", b"Forbidden\n")
            return
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/healthz":
            self._send_bytes(200, "application/json; charset=utf-8", b'{"status":"ok"}\n')
            return
        if parsed.path not in {"/api/status", "/", "/index.html", "/status"}:
            self._send_bytes(404, "text/plain; charset=utf-8", b"Not Found\n")
            return
        if not self._valid_csrf():
            self._send_bytes(403, "text/plain; charset=utf-8", b"Forbidden\n")
            return

        q = urllib.parse.parse_qs(parsed.query)
        data = collect_status(
            force_egress=q.get("refresh", ["0"])[0] == "1",
            skip_egress=q.get("fast", ["0"])[0] == "1",
            bust_geoip=q.get("bust", ["0"])[0] == "1",
        )
        if parsed.path == "/api/status":
            self._send_bytes(200, "application/json; charset=utf-8", json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8"))
        else:
            self._send_bytes(200, "text/html; charset=utf-8", render_html(data).encode("utf-8"))


def main() -> None:
    if not _is_loopback_host(HOST):
        print(f"[host-vpn-status] ERROR: Refusing non-loopback bind host '{HOST}'.", file=sys.stderr, flush=True)
        raise SystemExit(1)

    bind_host = HOST.strip("[]")
    if ":" in bind_host:
        class _IPv6ThreadingHTTPServer(_DaemonThreadingHTTPServer):
            address_family = socket.AF_INET6

        server: ThreadingHTTPServer = _IPv6ThreadingHTTPServer((bind_host, PORT), StatusHandler)
    else:
        server = _DaemonThreadingHTTPServer((bind_host, PORT), StatusHandler)

    def _on_sigterm(_signum: int, _frame: Any) -> None:
        _STOP_EVENT.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _on_sigterm)
    threading.Thread(target=_background_egress_refresher, name="egress-refresher", daemon=True).start()
    print(f"[host-vpn-status] Listening on http://{HOST}:{PORT}", flush=True)
    try:
        server.serve_forever()
    finally:
        _STOP_EVENT.set()
        server.server_close()


if __name__ == "__main__":
    main()
