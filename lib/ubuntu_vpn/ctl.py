#!/usr/bin/env python3
"""
ubuntu-vpn lightweight control-plane helpers for `lib/vpn-ctl.sh` (stdlib only).

Replaces the former inline `python3 - <<'PYEOF'` heredocs in `vpn-ctl.sh` with one
explicit, testable module. Deliberately imports ONLY the standard library so each call
stays cheap (no subscription/builder stack is loaded for status/select helpers).

Security notes:
- The Clash API secret is read from its 0600/0640 file, never passed on argv.
- Invoke by absolute path with `python3 -E -s` (never `-m` from an untrusted CWD).
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import stat
import sys
import tempfile
import time
import urllib.parse

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Callable, Dict, List, Optional, Tuple  # noqa: F401

GENERATE_204_URLS = (
    "https://www.gstatic.com/generate_204",
    "https://cp.cloudflare.com/generate_204",
)
_ANSI_CTRL_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|[\x00-\x08\x0b-\x1f\x7f]")
_HTTP_200_RE = re.compile(r"^HTTP/1\.[01]\s+200(?:\s|$)")
_MAX_LOOPBACK_RESPONSE_BYTES = 1024 * 1024  # 1 MiB cap (V3-NEW-16)


def _strip_ansi(val: Any) -> str:
    return _ANSI_CTRL_RE.sub("", str(val or ""))


def _get_probe_urls() -> Tuple[str, ...]:
    raw = os.environ.get("VPN_PROBE_URLS", "").strip()
    if not raw:
        return GENERATE_204_URLS
    out: List[str] = []
    for tok in raw.split(","):
        u = tok.strip()
        if not u:
            continue
        p = urllib.parse.urlsplit(u)
        if p.scheme.lower() == "https" and p.hostname:
            out.append(u)
    return tuple(dict.fromkeys(out)) or GENERATE_204_URLS


def _get_bootstrap_dns() -> Tuple[str, ...]:
    raw = os.environ.get("VPN_BOOTSTRAP_DNS", "").strip()
    if not raw:
        return ("1.1.1.1", "8.8.8.8")
    out: List[str] = []
    for tok in raw.split(","):
        cand = tok.strip()
        try:
            ip = ipaddress.IPv4Address(cand)
            if not (ip.is_loopback or ip.is_unspecified or ip.is_multicast):
                out.append(str(ip))
        except ValueError:
            continue
    return tuple(dict.fromkeys(out)) or ("1.1.1.1", "8.8.8.8")


def _read_secret(secret_file: str) -> str:
    try:
        st = os.lstat(secret_file)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return ""
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(secret_file, flags)
        with os.fdopen(fd, "r", encoding="utf-8") as f:
            return "".join(f.read().split())
    except OSError:
        return ""


def _fsync_dir(dir_path: str) -> None:
    try:
        dfd = os.open(dir_path, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def _atomic_write_json(path: str, obj: Any, suffix: str = ".tmp") -> None:
    _ = suffix
    parent = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(parent, exist_ok=True)
    if os.path.lexists(path) and stat.S_ISLNK(os.lstat(path).st_mode):
        raise PermissionError(f"Refusing to overwrite symlink: {path}")
    data = (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    fd, tmp = tempfile.mkstemp(prefix=f".{os.path.basename(path)}.", dir=parent)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp, path)
        _fsync_dir(parent)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            if os.path.lexists(tmp):
                os.unlink(tmp)
        except OSError:
            pass
        raise


def _atomic_write_text(path: str, content: str, mode: int = 0o600) -> None:
    parent = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(parent, exist_ok=True)
    if os.path.lexists(path) and stat.S_ISLNK(os.lstat(path).st_mode):
        raise PermissionError(f"Refusing to overwrite symlink: {path}")
    data = content.encode("utf-8")
    fd, tmp = tempfile.mkstemp(prefix=f".{os.path.basename(path)}.", dir=parent)
    try:
        os.fchmod(fd, mode)
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp, path)
        _fsync_dir(parent)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            if os.path.lexists(tmp):
                os.unlink(tmp)
        except OSError:
            pass
        raise


def _read_stdin_json() -> Dict[str, Any]:
    try:
        data = json.loads(sys.stdin.read() or "{}")
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _curl_bin() -> str:
    import shutil

    return shutil.which("curl") or ""


# ------------------------------------------------------------------------------
# probe-egress: two-step parallel generate_204 check (absorbs cold-DNS jitter)
# ------------------------------------------------------------------------------
def cmd_probe_egress(_args: List[str]) -> int:
    import subprocess

    curl_bin = _curl_bin()
    if not curl_bin:
        return 1
    urls = _get_probe_urls()

    def _probe_wave(wave_urls: Tuple[str, ...], conn_to: int, max_to: int) -> bool:
        procs: List[subprocess.Popen[str]] = []
        try:
            for u in wave_urls:
                try:
                    procs.append(
                        subprocess.Popen(
                            [
                                curl_bin,
                                "-4",
                                "--noproxy",
                                "*",
                                "-sS",
                                "--connect-timeout",
                                str(conn_to),
                                "--max-time",
                                str(max_to),
                                "-o",
                                "/dev/null",
                                "-w",
                                "%{http_code}",
                                u,
                            ],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL,
                            text=True,
                        )
                    )
                except OSError:
                    continue
            if not procs:
                return False
            deadline = time.monotonic() + max_to + 1.0
            pending = list(procs)
            while pending and time.monotonic() < deadline:
                next_pending: List[subprocess.Popen[str]] = []
                for p in pending:
                    rc = p.poll()
                    if rc is None:
                        next_pending.append(p)
                        continue
                    out = (p.stdout.read() if p.stdout else "").strip()
                    # V3-NEW-10 / ADP-13: strict HTTP 204 only (rejects captive-portal 200)
                    if out == "204":
                        return True
                pending = next_pending
                if pending:
                    time.sleep(0.05)
            return False
        finally:
            # V3-NEW-16: terminate and reap any losing curl processes cleanly
            for p in procs:
                if p.poll() is None:
                    try:
                        p.terminate()
                        p.wait(timeout=0.3)
                    except Exception:
                        try:
                            p.kill()
                            p.wait(timeout=0.2)
                        except Exception:
                            pass
                if p.stdout is not None:
                    try:
                        p.stdout.close()
                    except OSError:
                        pass

    # Attempt 1: fast parallel HTTPS probe across configured endpoints
    if _probe_wave(urls[:2], 2, 4):
        return 0
    # Attempt 2: cold tunnel DNS / high-RTT grace retry across all HTTPS endpoints
    time.sleep(0.35)
    return 0 if _probe_wave(urls, 4, 6) else 1


# ------------------------------------------------------------------------------
# set-default-node <config.active.json> <tag>
# ------------------------------------------------------------------------------
def cmd_set_default_node(args: List[str]) -> int:
    if len(args) != 2:
        sys.stderr.write("usage: set-default-node <config.active.json> <tag>\n")
        return 64
    cfg_path, target = args
    if target.strip().lower() == "direct":
        sys.stderr.write("'direct' is blocked inside proxy-select; use 'sudo vpn-ctl direct'\n")
        return 2
    with open(cfg_path, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    direct_tags = {
        str(o.get("tag"))
        for o in (cfg.get("outbounds") or [])
        if isinstance(o, dict) and str(o.get("type") or "").lower() == "direct" and o.get("tag")
    }
    if target in direct_tags:
        sys.stderr.write(f"Outbound '{target}' has type=direct and is blocked inside proxy-select\n")
        return 2
    for ob in cfg.get("outbounds") or []:
        if isinstance(ob, dict) and ob.get("tag") == "proxy-select":
            if target not in list(ob.get("outbounds") or []):
                sys.stderr.write(f"Node '{target}' not found in proxy-select outbounds\n")
                return 2
            ob["default"] = target
            _atomic_write_json(cfg_path, cfg, ".sel.tmp")
            return 0
    sys.stderr.write("proxy-select outbound not found\n")
    return 3


# ------------------------------------------------------------------------------
# sync-runtime <config.active.json> <clash_secret path> <dns_port>
# ------------------------------------------------------------------------------
def cmd_sync_runtime(args: List[str]) -> int:
    if len(args) != 3:
        return 64
    cfg_path, secret_path, dns_port_s = args
    try:
        dns_port = int(dns_port_s)
        if not (1 <= dns_port <= 65535):
            dns_port = 1053
    except ValueError:
        dns_port = 1053

    with open(cfg_path, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    if not isinstance(cfg, dict):
        return 0

    # ST-G9: align stale dns-in listen_port (e.g. legacy 5353 -> 1053)
    modified = False
    for ib in cfg.get("inbounds") or []:
        if isinstance(ib, dict) and ib.get("tag") == "dns-in":
            if ib.get("listen_port") != dns_port or ib.get("listen") != "127.0.0.1":
                ib["listen"] = "127.0.0.1"
                ib["listen_port"] = dns_port
                modified = True
    if modified:
        _atomic_write_json(cfg_path, cfg, ".dns.tmp")

    # D4: restore clash_secret strictly 0600 root:root (never chown to vpnstatus / 0640)
    if not (os.path.isfile(secret_path) and os.path.getsize(secret_path) > 0):
        secret = str(((cfg.get("experimental") or {}).get("clash_api") or {}).get("secret") or "").strip()
        if secret:
            _atomic_write_text(secret_path, secret + "\n", mode=0o600)
    else:
        try:
            st = os.lstat(secret_path)
            if not stat.S_ISLNK(st.st_mode) and stat.S_IMODE(st.st_mode) != 0o600:
                os.chmod(secret_path, 0o600)
        except OSError:
            pass
    return 0


# ------------------------------------------------------------------------------
# Clash API helpers (secret read from file)
# ------------------------------------------------------------------------------
def _clash_proxies(api_url: str, secret: str, timeout: float) -> Dict[str, Any]:
    import urllib.request

    req = urllib.request.Request(f"{api_url}/proxies", headers={"Authorization": f"Bearer {secret}"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="ignore"))
    return data.get("proxies", {}) if isinstance(data, dict) else {}


def _configured_selector(active_cfg: str) -> Tuple[List[str], str]:
    with open(active_cfg, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    for ob in cfg.get("outbounds") or []:
        if isinstance(ob, dict) and ob.get("tag") == "proxy-select":
            return [n for n in (ob.get("outbounds") or []) if n != "direct"], str(ob.get("default", ""))
    return [], ""


def cmd_clash_list(args: List[str]) -> int:
    import urllib.error

    if len(args) != 4:
        return 64
    api_url, secret_file, cur_mode, active_cfg = args
    secret = _read_secret(secret_file)
    try:
        proxies = _clash_proxies(api_url, secret, timeout=3)
    except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
        if cur_mode == "direct":
            sys.stderr.write(
                "[vpn-ctl] NOTE: VPN is currently in DIRECT mode (sing-box stopped). "
                "Run 'sudo vpn-ctl strict' (or 'sudo vpn-ctl select <num>') to re-enable VPN.\n"
            )
            if os.path.isfile(active_cfg):
                try:
                    opts, dflt = _configured_selector(active_cfg)
                    if opts:
                        print(f"Configured nodes (VPN stopped; default: {dflt}):")
                        for idx, name in enumerate(opts, 1):
                            mark = "*" if name == dflt else " "
                            print(f" {mark} {idx:2d}. {_strip_ansi(name)}")
                        return 0
                except Exception:
                    pass
        sys.stderr.write(
            f"[vpn-ctl] ERROR: Clash API unreachable at {api_url} ({type(exc).__name__}). "
            "Check: sudo journalctl -u devinfra-sing-box -n 20 --no-pager\n"
        )
        return 1

    sel = proxies.get("proxy-select", {})
    now = sel.get("now", "")
    auto_now = (proxies.get("auto-proxy") or {}).get("now", "")
    options = [n for n in (sel.get("all") or []) if n != "direct"]
    print(f"Active selector: {_strip_ansi(now)}" + (f" -> {_strip_ansi(auto_now)}" if now == "auto-proxy" and auto_now else ""))
    for idx, name in enumerate(options, 1):
        hist = (proxies.get(name) or {}).get("history") or []
        delay = hist[-1].get("delay") if hist else None
        delay_str = f"{int(delay)} ms" if isinstance(delay, (int, float)) and delay > 0 else "n/a"
        mark = "*" if name == now else " "
        print(f" {mark} {idx:2d}. {_strip_ansi(name)} ({delay_str})")
    return 0


def cmd_resolve_index(args: List[str]) -> int:
    if len(args) != 4:
        return 64
    api_url, secret_file, active_cfg, idx_s = args
    try:
        idx = int(idx_s)
    except ValueError:
        return 1
    options: List[str] = []
    secret = _read_secret(secret_file)
    if secret:
        try:
            proxies = _clash_proxies(api_url, secret, timeout=2)
            options = [n for n in (proxies.get("proxy-select", {}).get("all") or []) if n != "direct"]
        except Exception:
            options = []
    if not options and os.path.isfile(active_cfg):
        try:
            options, _ = _configured_selector(active_cfg)
        except Exception:
            options = []
    if 1 <= idx <= len(options):
        print(options[idx - 1])
        return 0
    return 1


# ------------------------------------------------------------------------------
# select message formatters (JSON on stdin)
# ------------------------------------------------------------------------------
def cmd_preflight_msg(args: List[str]) -> int:
    kind = args[0] if args else "ok"
    prev = (args[1] if len(args) > 1 else "") or "previous server"
    d = _read_stdin_json()
    tag = d.get("tag") or ""
    if kind == "reject":
        err = d.get("error") or "unreachable"
        print(f"[vpn-ctl] REJECTED: '{tag or 'target'}' failed preflight ({err}).")
        print(f"[vpn-ctl] Active server '{prev}' kept running untouched (0ms downtime; marked TIMEOUT in catalog).")
        return 0
    ms = d.get("latency_ms")
    ms_s = f" ({int(ms)} ms)" if isinstance(ms, (int, float)) and ms > 0 else ""
    if tag:
        print(f"[vpn-ctl] Preflight OK: '{tag}'{ms_s} — switching cleanly...")
    return 0


def _fetch_json(curl_bin: str, url: str, timeout: int = 4, connect_timeout: int = 2) -> Tuple[Optional[Dict[str, Any]], str, int]:
    import subprocess

    proc = subprocess.run(
        [curl_bin, "-4", "--noproxy", "*", "-fsS", "--connect-timeout", str(connect_timeout), "--max-time", str(timeout), url],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None, (proc.stderr or f"curl exit {proc.returncode}").strip(), proc.returncode
    try:
        data = json.loads(proc.stdout)
        return (data if isinstance(data, dict) else None), "", 0
    except Exception as exc:
        return None, str(exc), -1


def _ipapi_is_fields(d: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    loc = d.get("location") if isinstance(d.get("location"), dict) else {}
    asn = d.get("asn") if isinstance(d.get("asn"), dict) else {}
    comp = d.get("company") if isinstance(d.get("company"), dict) else {}
    return loc, asn, comp


def cmd_live_metric(args: List[str]) -> int:
    """Measure live L7 latency + exit-IP reputation in parallel; print one JSON line."""
    import concurrent.futures
    import subprocess

    tag = args[0] if args else ""
    curl_bin = _curl_bin()
    if not curl_bin:
        return 0

    def measure_rtt() -> Optional[int]:
        probe_url = _get_probe_urls()[0]
        t0 = time.monotonic()
        probe = subprocess.run(
            [curl_bin, "-4", "--noproxy", "*", "-sS", "--connect-timeout", "2", "--max-time", "4",
             "-o", "/dev/null", "-w", "%{http_code}", probe_url],
            capture_output=True,
            text=True,
        )
        if probe.returncode == 0 and probe.stdout.strip() == "204":
            return max(1, int((time.monotonic() - t0) * 1000))
        return None

    # V3-NEW-10: HTTPS-only exit IP reputation (drops cleartext http://ip-api.com)
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        f_rtt = pool.submit(measure_rtt)
        f_ipapi_is = pool.submit(_fetch_json, curl_bin, "https://api.ipapi.is/", 4)
        f_ipinfo = pool.submit(_fetch_json, curl_bin, "https://ipinfo.io/json", 4)
        latency_ms = f_rtt.result()
        ipapi_is = f_ipapi_is.result()[0]
        ipinfo = f_ipinfo.result()[0]

    out: Dict[str, Any] = {
        "tag": tag, "latency_ms": latency_ms, "exit_ip": "", "country": "", "city": "", "org": "",
        "hosting": False, "proxy": False, "mobile": False, "is_vpn": False, "is_tor": False, "checked": False,
    }
    if isinstance(ipapi_is, dict) and ipapi_is.get("ip"):
        loc, asn, comp = _ipapi_is_fields(ipapi_is)
        out.update(
            checked=True,
            exit_ip=str(ipapi_is.get("ip") or ""),
            country=str(loc.get("country_code") or ""),
            city=str(loc.get("city") or ""),
            org=str(asn.get("org") or comp.get("name") or ""),
            is_vpn=bool(ipapi_is.get("is_vpn", False)),
            proxy=bool(ipapi_is.get("is_proxy", False)),
            hosting=bool(ipapi_is.get("is_datacenter", False)),
            is_tor=bool(ipapi_is.get("is_tor", False)),
            mobile=bool(ipapi_is.get("is_mobile", False)),
        )
    if isinstance(ipinfo, dict):
        out["exit_ip"] = out["exit_ip"] or str(ipinfo.get("ip") or "")
        out["country"] = out["country"] or str(ipinfo.get("country") or "")
        out["city"] = out["city"] or str(ipinfo.get("city") or "")
        out["org"] = out["org"] or str(ipinfo.get("org") or "")
    print(json.dumps(out))
    return 0


def _live_flag(d: Dict[str, Any]) -> str:
    if not d.get("checked"):
        return "n/a"
    if d.get("is_tor"):
        return "TOR/VPN*"
    if d.get("is_vpn") and d.get("proxy"):
        return "VPN/PROXY*"
    if d.get("is_vpn"):
        return "VPN*"
    if d.get("proxy"):
        return "PROXY/VPN*"
    if d.get("hosting"):
        return "VPN/HOSTING*"
    if d.get("mobile"):
        return "MOBILE/LTE*"
    return "CLEAN*"


def cmd_print_live_metric(_args: List[str]) -> int:
    d = _read_stdin_json()
    tag = _strip_ansi(d.get("tag", ""))
    lat = d.get("latency_ms")
    lat_str = f"{int(lat)} ms" if isinstance(lat, (int, float)) and lat > 0 else "n/a"
    flag = _live_flag(d)
    loc = ", ".join(p for p in (_strip_ansi(d.get("country")), _strip_ansi(d.get("city"))) if p)
    ip_desc = f"{_strip_ansi(d.get('exit_ip', 'n/a'))} ({loc}) {_strip_ansi(d.get('org', ''))}".strip()
    print(f"[vpn-ctl] Active Node   : {tag} | {lat_str} | {flag}")
    if d.get("exit_ip"):
        print(f"[vpn-ctl] Verified Exit : {ip_desc}")
    if d.get("checked") and flag != "CLEAN*":
        print("[vpn-ctl] Reputation    : WARN — explicit VPN/Proxy/Hosting IP flag detected (ipinfo.io / whoerip.com may flag it)")
    elif d.get("checked"):
        print("[vpn-ctl] Reputation    : CLEAN (no explicit VPN/Proxy/Hosting flags)")
    return 0


# ------------------------------------------------------------------------------
# check-ip <host_tz>  (V3-NEW-10: HTTPS-only, drops cleartext http://ip-api.com)
# ------------------------------------------------------------------------------
def cmd_check_ip(args: List[str]) -> int:
    import concurrent.futures

    host_tz = _strip_ansi((args[0] if args else "").strip())
    curl_bin = _curl_bin()
    if not curl_bin:
        sys.stderr.write("[vpn-ctl] ERROR: curl is required for check-ip\n")
        return 1

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f0 = pool.submit(_fetch_json, curl_bin, "https://api.ipapi.is/", 3, 2)
        f1 = pool.submit(_fetch_json, curl_bin, "https://ipinfo.io/json", 3, 2)
        ipapi_is, err0, _rc0 = f0.result()
        ipinfo, err1, _rc1 = f1.result()

    if not ipapi_is and not ipinfo:
        sys.stderr.write(f"[vpn-ctl] ERROR: Live IP check failed (ipapi.is: {err0}; ipinfo: {err1})\n")
        sys.stderr.write(
            "[vpn-ctl] Hint: Live tunnel egress appears down. Run 'sudo vpn-ctl urltest' and "
            "'sudo vpn-ctl select <num>' (or 'vpn-ctl diag').\n"
        )
        return 1

    loc_is, asn_is, comp_is = _ipapi_is_fields(ipapi_is or {})
    ipinfo = ipinfo or {}
    ip = _strip_ansi(ipinfo.get("ip") or (ipapi_is or {}).get("ip") or "n/a")
    country = _strip_ansi(ipinfo.get("country") or loc_is.get("country_code") or "")
    city = _strip_ansi(ipinfo.get("city") or loc_is.get("city") or "")
    org = _strip_ansi(ipinfo.get("org") or asn_is.get("org") or comp_is.get("name") or "")
    isp = _strip_ansi(comp_is.get("name") or "")
    ip_tz = _strip_ansi(ipinfo.get("timezone") or loc_is.get("timezone") or "")

    print(f"Exit IP         : {ip}")
    print(f"Location        : {', '.join(p for p in (country, city) if p) or 'n/a'}")
    print(f"ASN / Org       : {org or 'n/a'}")
    if isp and isp not in org:
        print(f"ISP             : {isp}")

    checked = False
    flags_state = {"VPN": False, "PROXY": False, "HOSTING/DATACENTER": False, "TOR": False, "MOBILE/LTE": False}
    sources: List[str] = []
    if isinstance(ipapi_is, dict) and ipapi_is.get("ip"):
        checked = True
        sources.append("ipapi.is")
        flags_state["VPN"] |= bool(ipapi_is.get("is_vpn", False))
        flags_state["PROXY"] |= bool(ipapi_is.get("is_proxy", False))
        flags_state["HOSTING/DATACENTER"] |= bool(ipapi_is.get("is_datacenter", False))
        flags_state["TOR"] |= bool(ipapi_is.get("is_tor", False))
        flags_state["MOBILE/LTE"] |= bool(ipapi_is.get("is_mobile", False))

    if checked:
        flags = [name for name, val in flags_state.items() if val]
        src_note = f" [{', '.join(sources)}]" if sources else ""
        if flags:
            print(f"IP Reputation   : WARN — FLAGGED ({', '.join(flags)}){src_note}")
            print("Privacy Verdict : Explicit VPN/Proxy/Datacenter IP (ipinfo.io / whoerip.com will likely flag it; NOT a kill-switch leak).")
        else:
            print(f"IP Reputation   : CLEAN (vpn=false, proxy=false, hosting=false, tor=false, mobile=false){src_note}")
            print("Privacy Verdict : CLEAN (residential/ISP ASN).")
    else:
        print(f"IP Reputation   : unavailable ({err0 or 'reputation API unreachable'})")

    if ip_tz:
        if host_tz:
            match = "MATCH" if ip_tz == host_tz else "MISMATCH (browser JS timezone differs from exit IP)"
            print(f"Timezone Check  : IP={ip_tz} | Host={host_tz} -> {match}")
        else:
            print(f"Timezone Check  : IP={ip_tz}")
    return 0


# ------------------------------------------------------------------------------
# status-card <status_port>  (dashboard /api/status JSON on stdin)
# ------------------------------------------------------------------------------
def _format_cached_rep_badge(cm: Dict[str, Any]) -> str:
    flag = str(cm.get("ip_flag") or "").strip().upper()
    if not flag:
        return ""
    star = "*" if cm.get("verified_exit") else ""
    return f"{flag}{star}"


def _render_status_dict(d: Dict[str, Any], status_port: str) -> int:
    ni = d.get("node_info") or {}
    eg = d.get("egress") or {}
    rep = eg.get("reputation") or {}
    cm = d.get("cached_metric") if isinstance(d.get("cached_metric"), dict) else {}

    if eg.get("ok"):
        country = str(eg.get("country") or "").strip()
        city = str(eg.get("city") or "").strip()
        loc = f"{country}, {city}" if (country and city) else (country or city)
        eg_str = (
            f"{eg.get('ip', 'n/a')} ({loc}) {eg.get('org', '')}".strip()
            if loc
            else f"{eg.get('ip', 'n/a')} {eg.get('org', '')}".strip()
        )
    elif cm.get("exit_ip") or cm.get("server_ip"):
        c_ip = str(cm.get("exit_ip") or cm.get("server_ip") or "")
        c_loc = str(cm.get("country") or "").strip()
        c_org = str(cm.get("org") or "").strip()
        c_kind = "verified exit cache" if cm.get("verified_exit") else "entry cache"
        loc_part = f" ({c_loc})" if c_loc else ""
        org_part = f" {c_org}" if c_org else ""
        eg_str = f"{c_ip}{loc_part}{org_part} [{c_kind}; run 'vpn-ctl status --refresh' for live check]"
    else:
        err_note = str(eg.get("error") or "offline cache (run 'vpn-ctl status --refresh' for live check)")
        eg_str = err_note if "offline cache" in err_note or "fast-mode" in err_note else f"FAILED: {err_note}"

    sb_up = d.get("singbox_running")
    sb_uptime = str(d.get("singbox_uptime") or "").strip()
    sb_state = f"RUNNING (up {sb_uptime})" if (sb_up and sb_uptime) else ("RUNNING" if sb_up else "STOPPED")
    tun_state = "UP" if d.get("tun_up") else "DOWN"
    tun_parts = [str(d.get("tun_iface") or "sing-tun")]
    if d.get("tun_ip"):
        tun_parts.append(str(d["tun_ip"]))
    if d.get("tun_mtu"):
        tun_parts.append(f"MTU {d['tun_mtu']}")
    if ni.get("tun_stack"):
        tun_parts.append(f"stack={ni['tun_stack']}")
    if ni.get("dns_listen_port"):
        tun_parts.append(f"dns :{ni['dns_listen_port']}")

    delay = d.get("delay_ms") or cm.get("latency_ms")
    delay_str = f"{int(delay)} ms" if isinstance(delay, (int, float)) and delay > 0 else "n/a"
    pin_mode = str(d.get("pin_mode") or ni.get("pin_mode") or "").strip()
    pin_suffix = ""
    if pin_mode:
        af = d.get("auto_failover") if "auto_failover" in d else ni.get("auto_failover", False)
        pin_suffix = f"  [Pinning: {pin_mode} | Auto-Failover: {'ON' if af else 'OFF'}]"

    cat_idx = ni.get("catalog_index") or 0
    cat_total = d.get("catalog_total") or ni.get("catalog_total") or 0
    idx_suffix = f"  [#{cat_idx}/{cat_total}]" if (cat_idx and cat_total) else ""
    lte_suffix = " [LTE]" if ni.get("is_lte") else ""
    src_val = str(d.get("source") or ni.get("source") or cm.get("source") or "").strip()
    src_suffix = f"  [{src_val}]" if (src_val and src_val != "default") else ""

    print(f"Mode / State    : {_strip_ansi(d.get('mode'))} / {_strip_ansi(d.get('state'))}{pin_suffix}")
    print(f"Active Node     : {_strip_ansi(d.get('active_node'))} ({delay_str}){idx_suffix}{lte_suffix}{_strip_ansi(src_suffix)}")

    proto_parts: List[str] = []
    if ni.get("type"):
        proto_parts.append(str(ni["type"]))
    if ni.get("flow"):
        proto_parts.append(f"flow={ni['flow']}")
    if ni.get("security") and ni.get("security") != "none":
        sec_s = str(ni["security"])
        if ni.get("utls"):
            sec_s += f" (uTLS={ni['utls']})"
        proto_parts.append(sec_s)
    if ni.get("sni"):
        proto_parts.append(f"SNI={ni['sni']}")
    if ni.get("transport"):
        proto_parts.append(f"transport={ni['transport']}")
    if proto_parts:
        print(f"Protocol        : {' | '.join(proto_parts)}")
    if ni.get("server") and ni.get("server_port"):
        print(f"Endpoint        : {ni['server']}:{ni['server_port']}")

    print(f"sing-box / TUN  : {sb_state} / {tun_state} ({' | '.join(tun_parts)})")
    if cat_total and cat_total > (d.get("total_nodes") or 0):
        print(f"Catalog / Pool  : {d.get('total_nodes', 1)} active in sing-box / {cat_total} total in catalog")
    elif d.get("total_nodes") is not None:
        print(f"Reachable Pool  : {d.get('reachable_nodes')}/{d.get('total_nodes')}")
    print(f"Live Egress     : {eg_str}")

    if rep.get("checked"):
        flags = [name for name in ("hosting", "proxy", "mobile") if rep.get(name)]
        if flags:
            print(f"IP Reputation   : FLAGGED ({', '.join(flags)}) — whoerip.com may mark VPN: Detected")
        else:
            print("IP Reputation   : CLEAN (no hosting/proxy/mobile flags)")
    else:
        badge = _format_cached_rep_badge(cm)
        if badge:
            print(f"IP Reputation   : {badge} (cached)")

    ip_tz = str(eg.get("timezone") or rep.get("timezone") or "").strip()
    host_tz = str(d.get("host_timezone") or "").strip()
    if ip_tz and host_tz:
        print(f"Timezone Check  : IP={ip_tz} | Host={host_tz} ({'MATCH' if ip_tz == host_tz else 'MISMATCH'})")
    print(f"Dashboard       : http://127.0.0.1:{status_port}")
    return 0


def cmd_status_card(args: List[str]) -> int:
    status_port = args[0] if args else "9099"
    raw = sys.stdin.read()
    try:
        d = json.loads(raw)
    except Exception:
        return 1
    if not isinstance(d, dict):
        return 1
    return _render_status_dict(d, status_port)


def _read_text_fast(path: str, default: str = "") -> str:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return default


def _read_json_fast(path: str) -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _is_host_singbox_pid(pid_s: str, self_pid_ns: Optional[int]) -> bool:
    if not (pid_s.isascii() and pid_s.isdigit()):
        return False
    # Reject container-namespaced sing-box processes (V3-NEW-16)
    if self_pid_ns is not None:
        try:
            if os.stat(f"/proc/{pid_s}/ns/pid").st_ino != self_pid_ns:
                return False
        except OSError:
            pass
    try:
        exe_target = os.readlink(f"/proc/{pid_s}/exe")
        if os.path.basename(exe_target.replace(" (deleted)", "")) == "sing-box":
            return True
        return False
    except PermissionError:
        pass
    except OSError:
        return False
    try:
        fd = os.open(f"/proc/{pid_s}/comm", os.O_RDONLY)
        try:
            return os.read(fd, 32).strip() == b"sing-box"
        finally:
            os.close(fd)
    except OSError:
        return False


def _detect_singbox_running_fast(run_dir: str = "") -> bool:
    try:
        self_pid_ns: Optional[int] = os.stat("/proc/self/ns/pid").st_ino
    except OSError:
        self_pid_ns = None
    if run_dir:
        pid_s = _read_text_fast(os.path.join(run_dir, "sing-box.pid"))
        if pid_s and _is_host_singbox_pid(pid_s, self_pid_ns):
            return True
    try:
        for entry in os.scandir("/proc"):
            name = entry.name
            if name and name[0].isascii() and name[0].isdigit() and _is_host_singbox_pid(name, self_pid_ns):
                return True
    except OSError:
        pass
    return False


def _load_cached_metric_fast(state_dir: str, tag: str, node_id: str) -> Dict[str, Any]:
    m_raw = _read_json_fast(os.path.join(state_dir, "nodes.metrics.json"))
    nodes_map = m_raw.get("nodes") if isinstance(m_raw.get("nodes"), dict) else m_raw
    entry = {}
    if isinstance(nodes_map, dict):
        cand = nodes_map.get(tag) or (nodes_map.get(node_id) if node_id else None)
        if isinstance(cand, dict):
            entry = dict(cand)
    ip_s = str(entry.get("exit_ip") or entry.get("server_ip") or "").strip()
    if ip_s and not entry.get("ip_flag"):
        rep_cache = _read_json_fast(os.path.join(state_dir, "ip_reputation_cache.json"))
        kind = "exit_ip" if entry.get("exit_ip") else "entry_ip"
        bucket = rep_cache.get(kind) if isinstance(rep_cache.get(kind), dict) else {}
        hit = bucket.get(ip_s)
        if isinstance(hit, dict) and hit.get("ip_flag"):
            entry["ip_flag"] = hit["ip_flag"]
            entry["verified_exit"] = (kind == "exit_ip")
    return entry


def _build_offline_status_dict(run_dir: str, state_dir: str, tun_iface: str) -> Dict[str, Any]:
    mode = _read_text_fast(os.path.join(run_dir, "mode"), "unknown")
    state = _read_text_fast(os.path.join(run_dir, "state"), "UNKNOWN")
    ni = _read_json_fast(os.path.join(run_dir, "active_node.json"))
    active_tag = (
        str(ni.get("tag") or "").strip()
        or _read_text_fast(os.path.join(run_dir, "selected_node"))
        or _read_text_fast(os.path.join(state_dir, "selected_node"), "n/a")
    )
    nid = str(ni.get("node_id") or "").strip()
    cm = _load_cached_metric_fast(state_dir, active_tag, nid)
    sys_net = f"/sys/class/net/{tun_iface}"
    tun_up = os.path.isdir(sys_net)
    mtu_s = _read_text_fast(f"{sys_net}/mtu")
    tun_mtu = int(mtu_s) if mtu_s.isdigit() else int(ni.get("mtu") or 0)
    sb_up = _detect_singbox_running_fast(run_dir)
    cat_total = int(ni.get("catalog_total") or 0)
    return {
        "mode": mode,
        "state": state,
        "pin_mode": str(ni.get("pin_mode") or ("AUTO" if active_tag == "auto-proxy" else "MANUAL")),
        "auto_failover": bool(ni.get("auto_failover", False)),
        "singbox_running": sb_up,
        "singbox_uptime": "",
        "tun_up": tun_up,
        "tun_iface": tun_iface,
        "tun_ip": str(ni.get("tun_address") or ""),
        "tun_mtu": tun_mtu,
        "active_node": active_tag,
        "source": str(ni.get("source") or cm.get("source") or ""),
        "node_id": nid,
        "delay_ms": cm.get("latency_ms"),
        "reachable_nodes": 1 if cm.get("reachable") else 0,
        "total_nodes": 1 if ni.get("single_node_mode", True) else 0,
        "catalog_total": cat_total,
        "node_info": ni,
        "cached_metric": cm,
        "egress": {"ok": False, "error": "offline cache (run 'vpn-ctl status --refresh' for live check)"},
    }


def _fast_loopback_http_json(status_url: str, path_and_query: str, timeout: float) -> Optional[Dict[str, Any]]:
    """
    Zero-urllib raw socket HTTP/1.0 GET strictly on loopback (IPv4 127.0.0.1 / IPv6 [::1])
    with 1 MiB response cap and strict HTTP/1.x 200 status regex (V3-NEW-16).
    """
    try:
        parsed = urllib.parse.urlsplit((status_url or "").strip())
    except ValueError:
        return None
    if parsed.scheme.lower() != "http":
        return None
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return None
    if host == "localhost":
        is_v6 = False
        connect_host = "127.0.0.1"
    else:
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return None
        if not ip.is_loopback:
            return None
        is_v6 = ip.version == 6
        connect_host = str(ip)
    try:
        port = 80 if parsed.port is None else parsed.port
    except ValueError:
        return None
    if not (1 <= port <= 65535):
        return None

    host_hdr = f"[{connect_host}]:{port}" if is_v6 else f"{connect_host}:{port}"
    sock = socket.socket(socket.AF_INET6 if is_v6 else socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect((connect_host, port))
        req = f"GET {path_and_query} HTTP/1.0\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n".encode("ascii")
        sock.sendall(req)
        chunks: List[bytes] = []
        total = 0
        while True:
            buf = sock.recv(16384)
            if not buf:
                break
            total += len(buf)
            if total > _MAX_LOOPBACK_RESPONSE_BYTES:
                return None
            chunks.append(buf)
    except OSError:
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass
    blob = b"".join(chunks)
    sep = b"\r\n\r\n" if b"\r\n\r\n" in blob else b"\n\n"
    if sep not in blob:
        return None
    hdr_b, body_b = blob.split(sep, 1)
    first_line = hdr_b.split(b"\n", 1)[0].rstrip(b"\r").decode("latin-1", errors="ignore")
    if not _HTTP_200_RE.match(first_line):
        return None
    try:
        parsed_body = json.loads(body_b.decode("utf-8", errors="ignore"))
        return parsed_body if isinstance(parsed_body, dict) else None
    except Exception:
        return None


def cmd_status(args: List[str]) -> int:
    """
    Fast status command:
    - Default (`refresh=0`): strictly offline (< 0.3s), querying loopback `/api/status?fast=1`
      via raw socket (0.10s timeout) or reading local state/cache files directly (0 external network calls).
    - `--refresh` (`refresh=1`): live parallel egress + IP reputation probe (<= 4.0s).
    """
    status_url = (args[0] if len(args) > 0 else "http://127.0.0.1:9099").rstrip("/")
    status_port = args[1] if len(args) > 1 else "9099"
    run_dir = args[2] if len(args) > 2 else "/run/devinfra-vpn"
    state_dir = args[3] if len(args) > 3 else "/var/lib/devinfra-vpn"
    tun_iface = args[4] if len(args) > 4 else "sing-tun"
    refresh = (args[5] if len(args) > 5 else "0") == "1"

    api_query = "refresh=1&bust=1" if refresh else "fast=1"
    http_timeout = 3.8 if refresh else 0.10
    d = _fast_loopback_http_json(status_url, f"/api/status?{api_query}", timeout=http_timeout)
    if isinstance(d, dict):
        ni = d.get("node_info") or {}
        tag = str(d.get("active_node") or ni.get("tag") or "")
        nid = str(d.get("node_id") or ni.get("node_id") or "")
        if not d.get("cached_metric") and tag:
            cm = _load_cached_metric_fast(state_dir, tag, nid)
            if cm:
                d["cached_metric"] = cm
        return _render_status_dict(d, status_port)

    d_local = _build_offline_status_dict(run_dir, state_dir, tun_iface)
    if refresh:
        # V3-NEW-10 / V3-NEW-16: NEVER fire direct --noproxy '*' probes unless tunnel is verified strict+UP
        if not (
            d_local.get("mode") == "strict"
            and d_local.get("state") == "UP"
            and d_local.get("singbox_running")
            and d_local.get("tun_up")
        ):
            d_local["egress"] = {
                "ok": False,
                "error": "tunnel not active (refusing direct egress probe)",
            }
            return _render_status_dict(d_local, status_port)
        import concurrent.futures

        curl_bin = _curl_bin()
        if curl_bin:
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                f_is = pool.submit(_fetch_json, curl_bin, "https://api.ipapi.is/", 3, 2)
                f_info = pool.submit(_fetch_json, curl_bin, "https://ipinfo.io/json", 3, 2)
                ipapi_is, err_is, _ = f_is.result()
                ipinfo, err_in, _ = f_info.result()
            if isinstance(ipapi_is, dict) and ipapi_is.get("ip"):
                loc, asn, comp = _ipapi_is_fields(ipapi_is)
                d_local["egress"] = {
                    "ok": True,
                    "ip": str(ipapi_is.get("ip") or ""),
                    "country": str(loc.get("country_code") or ""),
                    "city": str(loc.get("city") or ""),
                    "org": str(asn.get("org") or comp.get("name") or ""),
                    "timezone": str(loc.get("timezone") or ""),
                    "reputation": {
                        "checked": True,
                        "hosting": bool(ipapi_is.get("is_datacenter", False) or ipapi_is.get("is_vpn", False)),
                        "proxy": bool(ipapi_is.get("is_proxy", False)),
                        "mobile": bool(ipapi_is.get("is_mobile", False)),
                    },
                }
            elif isinstance(ipinfo, dict) and ipinfo.get("ip"):
                d_local["egress"] = {
                    "ok": True,
                    "ip": str(ipinfo.get("ip") or ""),
                    "country": str(ipinfo.get("country") or ""),
                    "city": str(ipinfo.get("city") or ""),
                    "org": str(ipinfo.get("org") or ""),
                    "timezone": str(ipinfo.get("timezone") or ""),
                    "reputation": {"checked": False},
                }
            else:
                d_local["egress"] = {"ok": False, "error": err_is or err_in or "live egress unreachable"}
    return _render_status_dict(d_local, status_port)


# ------------------------------------------------------------------------------
# resolve-marked <host>: A-record lookup via SO_MARK=255 UDP DNS (bypasses DEVINFRA_DNS_NAT)
# ------------------------------------------------------------------------------
def _skip_name(buf: bytes, o: int) -> int:
    while o < len(buf):
        ln = buf[o]
        if ln == 0:
            return o + 1
        if (ln & 0xC0) == 0xC0:
            return o + 2
        o += 1 + ln
    return len(buf)


def resolve_marked(host: str, servers: Optional[Tuple[str, ...]] = None, timeout: float = 2.0) -> List[str]:
    import random
    import struct

    host = host.strip()
    try:
        ipaddress.IPv4Address(host)
        return [host]
    except ValueError:
        pass
    so_mark = 36
    dns_servers = servers if servers is not None else _get_bootstrap_dns()
    for srv in dns_servers:
        txid = random.randint(1, 65534)
        try:
            labels = b"".join(bytes([len(p)]) + p.encode("idna") for p in host.strip(".").split(".") if p)
        except UnicodeError:
            return []
        pkt = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack("!HH", 1, 1)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.settimeout(timeout)
            try:
                s.setsockopt(socket.SOL_SOCKET, so_mark, 255)
            except OSError:
                pass
            s.sendto(pkt, (srv, 53))
            data, _ = s.recvfrom(1500)
            if len(data) < 12:
                continue
            r_txid, flags, qd, an, _, _ = struct.unpack("!HHHHHH", data[:12])
            # SUB-12: require QR=1, TC=0, RCODE=0
            if r_txid != txid or (flags & 0x8000) == 0 or (flags & 0x0200) != 0 or (flags & 0x000F) != 0:
                continue
            off = 12
            for _ in range(qd):
                off = _skip_name(data, off) + 4
            found: List[str] = []
            for _ in range(an):
                off = _skip_name(data, off)
                if off + 10 > len(data):
                    break
                rt, rc, _, rl = struct.unpack("!HHIH", data[off:off + 10])
                off += 10
                if rt == 1 and rc == 1 and rl == 4 and off + 4 <= len(data):
                    found.append(str(ipaddress.IPv4Address(data[off:off + 4])))
                off += rl
            if found:
                return sorted(set(found))
        except (OSError, struct.error, UnicodeError, ValueError):
            continue
        finally:
            s.close()
    return []


def cmd_resolve_marked(args: List[str]) -> int:
    for host in args:
        for ip in resolve_marked(host):
            print(ip)
    return 0


def cmd_locale_sync(args: List[str]) -> int:
    """Lazy-load ubuntu_vpn.locale_sync (compatible with python3 -E -s -S invocation)."""
    pkg_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if pkg_root not in sys.path:
        sys.path.insert(0, pkg_root)
    from ubuntu_vpn import locale_sync

    return int(locale_sync.main(args) or 0)


COMMANDS: Dict[str, Callable[[List[str]], int]] = {
    "probe-egress": cmd_probe_egress,
    "set-default-node": cmd_set_default_node,
    "sync-runtime": cmd_sync_runtime,
    "clash-list": cmd_clash_list,
    "resolve-index": cmd_resolve_index,
    "preflight-msg": cmd_preflight_msg,
    "live-metric": cmd_live_metric,
    "print-live-metric": cmd_print_live_metric,
    "check-ip": cmd_check_ip,
    "status": cmd_status,
    "status-card": cmd_status_card,
    "resolve-marked": cmd_resolve_marked,
    "locale-sync": cmd_locale_sync,
}


def main(argv: Optional[List[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in {"-h", "--help"}:
        print("usage: ctl.py <command> [args]\ncommands: " + ", ".join(sorted(COMMANDS)))
        return 0
    handler = COMMANDS.get(args[0])
    if handler is None:
        sys.stderr.write(f"[vpn-ctl] Unknown helper command: {args[0]}\n")
        return 64
    try:
        return int(handler(args[1:]) or 0)
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
